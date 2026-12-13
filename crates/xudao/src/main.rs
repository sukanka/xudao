#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use anyhow::Context;
use clap::{Parser, Subcommand};
use tokio::signal::unix::{SignalKind, signal};
use xudao_common::init_logging;
use xudao_core::{
    CoreError, ProfileStore, prepare_config, prepare_config_for_run, prepare_config_offline,
};

#[derive(Debug, Parser)]
#[command(name = "xudao", version, about = "High-performance transparent proxy")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Serve the systemd-activated local process observer for one login user.
    #[cfg(target_os = "linux")]
    ProcessHelper,
    /// Inspect transparent capture in the current network namespace.
    #[cfg(target_os = "linux")]
    Status {
        /// Print the snapshot as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Run the proxy daemon.
    Run {
        /// Data directory for providers and CLI profile state (mihomo `-d`).
        #[arg(short = 'd', long = "directory")]
        directory: Option<PathBuf>,
        /// Path to a TOML or mihomo YAML configuration file.
        #[arg(short = 'f', long = "config")]
        config: PathBuf,
    },
    /// Validate a configuration file without starting listeners.
    Check {
        /// Use only local files and existing caches, without downloading or writing data.
        #[arg(long)]
        offline: bool,
        /// Fail on configuration warnings, even when logging is silent.
        #[arg(long)]
        strict: bool,
        /// Data directory for providers and CLI profile state (mihomo `-d`).
        #[arg(short = 'd', long = "directory")]
        directory: Option<PathBuf>,
        /// Path to a TOML or mihomo YAML configuration file.
        #[arg(short = 'f', long = "config")]
        config: PathBuf,
    },
}

fn main() -> anyhow::Result<ExitCode> {
    match Cli::parse().command {
        #[cfg(target_os = "linux")]
        Command::ProcessHelper => xudao_datapath::process::serve_process_observer()?,
        #[cfg(target_os = "linux")]
        Command::Status { json } => return Ok(status(json)),
        Command::Run { directory, config } => run(config, directory)?,
        Command::Check {
            directory,
            config,
            offline,
            strict,
        } => check(config, directory, offline, strict)?,
    }
    Ok(ExitCode::SUCCESS)
}

#[cfg(target_os = "linux")]
fn status(json: bool) -> ExitCode {
    use std::io::{self, Write};

    let fail = |message: &'static str| {
        let _ = writeln!(io::stderr().lock(), "Error: {message}");
        ExitCode::FAILURE
    };
    let snapshot = xudao_datapath::nft::capture_status();
    let output = if json {
        match serde_json::to_string(&snapshot) {
            Ok(text) => text,
            Err(_) => return fail("failed to encode capture status [status-json]"),
        }
    } else {
        snapshot.to_string()
    };
    if let Err(error) = writeln!(io::stdout().lock(), "{}", output.trim_end_matches('\n'))
        && error.kind() != io::ErrorKind::BrokenPipe
    {
        return fail("failed to write capture status [status-write]");
    }
    if snapshot.inspection_failed() {
        return fail("failed to inspect nftables capture [status-nft]");
    }
    ExitCode::SUCCESS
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

#[tokio::main]
async fn run(path: PathBuf, directory: Option<PathBuf>) -> anyhow::Result<()> {
    let base = base_directory(&path, directory);
    let prepared = prepare_config_for_run(path.clone(), base.clone())
        .await
        .with_context(|| format!("failed to load config {}", path.display()))?;
    let loaded = &prepared.loaded;
    init_logging(loaded.config.log_level.as_filter()).context("failed to initialize logging")?;
    for warning in &loaded.warnings {
        tracing::warn!("{warning}");
    }

    let api_config = loaded.config.api.clone();
    let mut configured_log_level = loaded.config.log_level;
    let profile = ProfileStore::new(&base);
    let engine = Arc::new(
        profile
            .build_engine(&prepared)
            .context("failed to build engine")?,
    );
    prepared
        .publish()
        .context("failed to publish configuration caches")?;
    let mut terminate =
        signal(SignalKind::terminate()).context("failed to install SIGTERM handler")?;
    let mut hangup = signal(SignalKind::hangup()).context("failed to install SIGHUP handler")?;
    let mut server = Arc::clone(&engine)
        .start()
        .await
        .context("failed to start listeners")?;

    let mut writer = engine
        .start_profile_writer()
        .context("failed to start profile worker")?;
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

    let period = std::time::Duration::from_secs(10);
    let mut datapath_check = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
    datapath_check.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            _ = datapath_check.tick(), if server.monitors_datapath() => {
                server.check_datapath().await.context("lost datapath delivery prerequisites")?;
                continue;
            }
            result = tokio::signal::ctrl_c() => {
                result.context("failed to wait for shutdown signal")?;
                break;
            }
            _ = terminate.recv() => break,
            _ = hangup.recv() => {},
        };
        let next = tokio::select! {
            biased;
            result = tokio::signal::ctrl_c() => {
                result.context("failed to wait for shutdown signal")?;
                break;
            }
            _ = terminate.recv() => break,
            next = engine.prepare_config_for_reload(path.clone(), base.clone()) => next,
        };
        match next {
            Ok(prepared) => {
                let loaded = &prepared.loaded;
                if loaded.config.api != api_config {
                    tracing::error!(
                        cause = "signal",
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
                        if writer.is_none() {
                            writer = engine
                                .start_profile_writer()
                                .context("failed to start profile worker")?;
                        }
                        if let Err(error) = engine.checkpoint_profile().await {
                            tracing::warn!(%error, "cannot save reloaded profile [profile-write-failed]");
                        }
                        tracing::info!(cause = "signal", "configuration reloaded");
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
                            cause = "signal",
                            %error,
                            "configuration reload failed; keeping current config"
                        );
                    }
                }
            }
            Err(error) => {
                tracing::error!(
                    cause = "signal",
                    %error,
                    "configuration reload failed; keeping current config"
                );
            }
        }
    }
    tracing::info!("shutting down");
    drop(api);
    server.shutdown();
    drop(writer);
    Ok(())
}

#[tokio::main]
async fn check(
    path: PathBuf,
    directory: Option<PathBuf>,
    offline: bool,
    strict: bool,
) -> anyhow::Result<()> {
    let base = base_directory(&path, directory);
    let profile = ProfileStore::new(&base);
    let prepared = if offline {
        prepare_config_offline(path.clone(), base).await
    } else {
        prepare_config(path.clone(), base).await
    }
    .map_err(|error| match error {
        CoreError::Config(error) if offline || strict => {
            CoreError::Config(error.without_parse_values())
        }
        other => other,
    })
    .with_context(|| format!("failed to load config {}", path.display()))?;
    let loaded = &prepared.loaded;
    if strict && !loaded.warnings.is_empty() {
        for warning in &loaded.warnings {
            eprintln!("warning: {warning}");
        }
        anyhow::bail!("--strict rejects configuration warnings [config-warnings]");
    }
    init_logging(loaded.config.log_level.as_filter()).context("failed to initialize logging")?;
    for warning in &loaded.warnings {
        tracing::warn!("{warning}");
    }
    profile
        .build_engine(&prepared)
        .context("failed to validate engine configuration")?;
    if !offline {
        prepared
            .publish()
            .context("failed to publish configuration caches")?;
    }
    println!("configuration is valid");
    Ok(())
}
