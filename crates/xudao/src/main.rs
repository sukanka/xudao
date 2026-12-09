#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::Context;
use clap::{Parser, Subcommand};
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::mpsc;
use xudao_common::init_logging;
use xudao_core::{Engine, ReloadNotifier, prepare_config};

#[derive(Debug, Parser)]
#[command(name = "xudao", version, about = "High-performance transparent proxy")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run the proxy daemon.
    Run {
        /// Data directory for relative provider paths (mihomo `-d`).
        #[arg(short = 'd', long = "directory")]
        directory: Option<PathBuf>,
        /// Path to a TOML or mihomo YAML configuration file.
        #[arg(short = 'f', long = "config")]
        config: PathBuf,
    },
    /// Validate a configuration file without starting listeners.
    Check {
        /// Data directory for relative provider paths (mihomo `-d`).
        #[arg(short = 'd', long = "directory")]
        directory: Option<PathBuf>,
        /// Path to a TOML or mihomo YAML configuration file.
        #[arg(short = 'f', long = "config")]
        config: PathBuf,
    },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Run { directory, config } => run(config, directory).await,
        Command::Check { directory, config } => check(config, directory).await,
    }
}

fn base_directory(config: &Path, directory: Option<PathBuf>) -> PathBuf {
    directory.unwrap_or_else(|| {
        config
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf()
    })
}

#[derive(Debug, Clone, Copy)]
enum ReloadCause {
    Signal,
    ProviderRefresh,
}

impl ReloadCause {
    fn as_str(self) -> &'static str {
        match self {
            Self::Signal => "signal",
            Self::ProviderRefresh => "provider-refresh",
        }
    }
}

async fn run(path: PathBuf, directory: Option<PathBuf>) -> anyhow::Result<()> {
    let base = base_directory(&path, directory);
    let prepared = prepare_config(path.clone(), base.clone())
        .await
        .with_context(|| format!("failed to load config {}", path.display()))?;
    let loaded = &prepared.loaded;
    init_logging(loaded.config.log_level.as_filter()).context("failed to initialize logging")?;
    for warning in &loaded.warnings {
        tracing::warn!("{warning}");
    }

    let api_config = loaded.config.api.clone();
    let mut configured_log_level = loaded.config.log_level;
    let engine = Arc::new(Engine::new(loaded.config.clone()).context("failed to build engine")?);
    prepared
        .publish()
        .context("failed to publish provider seeds")?;
    let (reload_tx, mut reload_rx) = mpsc::channel(1);
    let mut server = Arc::clone(&engine)
        .start_with_reload(ReloadNotifier::new(move || {
            let _ = reload_tx.try_send(());
        }))
        .await
        .context("failed to start listeners")?;

    for (name, address) in server.addresses() {
        tracing::info!(inbound = %name, %address, "listening");
    }
    let api = if let Some(config) = api_config.clone() {
        let api = xudao_api::start(Arc::clone(&engine), config)
            .await
            .context("failed to start API server")?;
        tracing::info!(address = %api.address(), "API listening");
        Some(api)
    } else {
        None
    };
    tracing::info!("xudao is running; press Ctrl-C to stop");

    let mut terminate =
        signal(SignalKind::terminate()).context("failed to install SIGTERM handler")?;
    let mut hangup = signal(SignalKind::hangup()).context("failed to install SIGHUP handler")?;
    let period = std::time::Duration::from_secs(10);
    let mut datapath_check = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
    datapath_check.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        let cause = tokio::select! {
            _ = datapath_check.tick(), if server.monitors_fast_path() => {
                server.check_fast_path().context("lost fast-path delivery prerequisites")?;
                continue;
            }
            result = tokio::signal::ctrl_c() => {
                result.context("failed to wait for shutdown signal")?;
                break;
            }
            _ = terminate.recv() => break,
            _ = hangup.recv() => ReloadCause::Signal,
            Some(()) = reload_rx.recv() => ReloadCause::ProviderRefresh,
        };
        match prepare_config(path.clone(), base.clone()).await {
            Ok(prepared) => {
                let loaded = &prepared.loaded;
                if loaded.config.api != api_config {
                    tracing::error!(
                        cause = cause.as_str(),
                        "configuration reload failed; keeping current config: \
                         API changes require a process restart"
                    );
                    continue;
                }
                for warning in &loaded.warnings {
                    tracing::warn!("{warning}");
                }
                let next_log_level = loaded.config.log_level;
                match server.reload_prepared(prepared) {
                    Ok(()) => {
                        tracing::info!(cause = cause.as_str(), "configuration reloaded");
                        if next_log_level != configured_log_level {
                            tracing::warn!(
                                "log-level changes require a process restart; keeping the \
                                 current filter"
                            );
                            configured_log_level = next_log_level;
                        }
                    }
                    Err(error) => {
                        tracing::error!(
                            cause = cause.as_str(),
                            %error,
                            "configuration reload failed; keeping current config"
                        );
                    }
                }
            }
            Err(error) => {
                tracing::error!(
                    cause = cause.as_str(),
                    %error,
                    "configuration reload failed; keeping current config"
                );
            }
        }
    }
    tracing::info!("shutting down");
    drop(api);
    server.shutdown();
    Ok(())
}

async fn check(path: PathBuf, directory: Option<PathBuf>) -> anyhow::Result<()> {
    let base = base_directory(&path, directory);
    let prepared = prepare_config(path.clone(), base)
        .await
        .with_context(|| format!("failed to load config {}", path.display()))?;
    let loaded = &prepared.loaded;
    init_logging(loaded.config.log_level.as_filter()).context("failed to initialize logging")?;
    for warning in &loaded.warnings {
        tracing::warn!("{warning}");
    }
    Engine::new(loaded.config.clone()).context("failed to validate engine configuration")?;
    prepared
        .publish()
        .context("failed to publish provider seeds")?;
    println!("configuration is valid");
    Ok(())
}
