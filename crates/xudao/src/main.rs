#![forbid(unsafe_code)]

use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::Context;
use clap::{Parser, Subcommand};
use tokio::signal::unix::{SignalKind, signal};
use xudao_common::init_logging;
use xudao_config::load_from_path;
use xudao_core::Engine;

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
        /// Path to a TOML or mihomo YAML configuration file.
        #[arg(short, long)]
        config: PathBuf,
    },
    /// Validate a configuration file without starting listeners.
    Check {
        /// Path to a TOML or mihomo YAML configuration file.
        #[arg(short, long)]
        config: PathBuf,
    },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Run { config } => run(config).await,
        Command::Check { config } => check(config),
    }
}

async fn run(path: PathBuf) -> anyhow::Result<()> {
    let loaded = load_from_path(&path)
        .with_context(|| format!("failed to load config {}", path.display()))?;
    init_logging(loaded.config.log_level.as_filter()).context("failed to initialize logging")?;
    for warning in &loaded.warnings {
        tracing::warn!("{warning}");
    }

    let api_config = loaded.config.api.clone();
    let engine = Arc::new(Engine::new(loaded.config).context("failed to build engine")?);
    let server = Arc::clone(&engine)
        .start()
        .await
        .context("failed to start listeners")?;

    for (name, address) in server.addresses() {
        tracing::info!(inbound = %name, %address, "listening");
    }
    let api = if let Some(config) = api_config {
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
    loop {
        tokio::select! {
            result = tokio::signal::ctrl_c() => {
                result.context("failed to wait for shutdown signal")?;
                break;
            }
            _ = terminate.recv() => break,
            _ = hangup.recv() => {
                match load_from_path(&path) {
                    Ok(_) => {
                        tracing::info!("configuration is valid; restarting for reload");
                        drop(api);
                        server.shutdown();
                        let executable = std::env::current_exe()
                            .context("failed to resolve current executable")?;
                        let args: Vec<_> = std::env::args_os().skip(1).collect();
                        let error = std::process::Command::new(executable).args(args).exec();
                        return Err(anyhow::Error::from(error)
                            .context("failed to exec for reload"));
                    }
                    Err(error) => {
                        tracing::error!(%error, "configuration reload failed; keeping current config");
                    }
                }
            }
        }
    }
    tracing::info!("shutting down");
    drop(api);
    server.shutdown();
    Ok(())
}

fn check(path: PathBuf) -> anyhow::Result<()> {
    let loaded = load_from_path(&path)
        .with_context(|| format!("failed to load config {}", path.display()))?;
    init_logging(loaded.config.log_level.as_filter()).context("failed to initialize logging")?;
    for warning in &loaded.warnings {
        tracing::warn!("{warning}");
    }
    Engine::new(loaded.config).context("failed to validate engine configuration")?;
    println!("configuration is valid");
    Ok(())
}
