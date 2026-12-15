#![forbid(unsafe_code)]

#[cfg(target_os = "linux")]
use std::ffi::OsString;
#[cfg(target_os = "linux")]
use std::net::IpAddr;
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
    /// Run a program in a private network namespace through one proxy.
    #[cfg(target_os = "linux")]
    Exec {
        /// Path to a TOML or mihomo YAML configuration file.
        #[arg(short = 'f', long = "config", value_name = "FILE")]
        config: PathBuf,
        /// Data directory for cached providers and saved proxy selections.
        #[arg(short = 'd', long = "directory", value_name = "DATA")]
        directory: Option<PathBuf>,
        /// Proxy or select group to pin for this invocation.
        #[arg(long = "proxy", value_name = "NAME")]
        selector: String,
        /// DNS server IP (defaults to the first usable plain nameserver).
        #[arg(long, value_name = "IP")]
        dns: Option<IpAddr>,
        /// Program and arguments to run after `--`.
        #[arg(last = true, required = true, value_name = "PROGRAM")]
        command: Vec<OsString>,
    },
    #[cfg(target_os = "linux")]
    #[command(name = "__exec-child", hide = true)]
    ExecChild {
        #[arg(long, value_name = "IP")]
        dns: IpAddr,
        #[arg(last = true, required = true, value_name = "PROGRAM")]
        command: Vec<OsString>,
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

fn cli_error(error: clap::Error) -> ! {
    // Clap can quote a sensitive value or a program supplied without `--`.
    #[cfg(target_os = "linux")]
    if error.use_stderr()
        && let Some(name) = std::env::args_os().nth(1)
        && (name == "exec" || name == "__exec-child")
    {
        use clap::CommandFactory;
        use clap::error::{ContextKind, ErrorKind};

        let mut cli = Cli::command();
        cli.build();
        if let Some(cmd) = cli.find_subcommand_mut(name) {
            let kind = error.kind();
            let message = match (kind, error.get(ContextKind::InvalidArg)) {
                (ErrorKind::MissingRequiredArgument, Some(args)) => format!("missing {args}"),
                (ErrorKind::InvalidValue | ErrorKind::ValueValidation, Some(arg)) => {
                    format!("invalid or missing value for {arg}")
                }
                (ErrorKind::UnknownArgument, _) => {
                    "unexpected argument, use -- before the program".into()
                }
                _ => kind.to_string(),
            };
            cmd.error(kind, format!("{message} [exec-usage]")).exit();
        }
    }
    error.exit()
}

fn main() -> anyhow::Result<ExitCode> {
    let cli = Cli::try_parse().unwrap_or_else(|error| cli_error(error));
    match cli.command {
        #[cfg(target_os = "linux")]
        Command::ProcessHelper => xudao_datapath::process::serve_process_observer()?,
        #[cfg(target_os = "linux")]
        Command::Status { json } => return Ok(status(json)),
        #[cfg(target_os = "linux")]
        Command::Exec { command, .. } | Command::ExecChild { command, .. }
            if command.first().is_none_or(|program| program.is_empty()) =>
        {
            anyhow::bail!("expected a nonempty program after -- [exec-program]");
        }
        #[cfg(target_os = "linux")]
        Command::ExecChild { dns, command } => {
            // Namespace setup must run before any runtime or worker threads exist.
            xudao_datapath::isolation::child(dns, command)
                .context("failed to launch isolated program [exec-child]")?;
        }
        #[cfg(target_os = "linux")]
        Command::Exec {
            config,
            directory,
            selector,
            dns,
            command,
        } => return exec(config, directory, selector, dns, command),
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

fn config_load_error(error: CoreError, redact: bool) -> CoreError {
    match error {
        CoreError::Config(error) if redact => CoreError::Config(error.without_parse_values()),
        other => other,
    }
}

#[cfg(target_os = "linux")]
#[tokio::main]
async fn exec(
    path: PathBuf,
    directory: Option<PathBuf>,
    selector: String,
    dns: Option<IpAddr>,
    command: Vec<OsString>,
) -> anyhow::Result<ExitCode> {
    let (handler, dns) = {
        let base = base_directory(&path, directory);
        let profile = ProfileStore::new(&base);
        let prepared = prepare_config_offline(path, base)
            .await
            .map_err(|error| config_load_error(error, true))
            .context("failed to load offline configuration [exec-config]")?;
        profile
            .build_isolated(&prepared, &selector, dns)
            .context("failed to prepare isolated networking [exec-prepare]")?
    };
    drop(selector);

    let status = xudao_datapath::isolation::run(dns, command, move |file| {
        xudao_datapath::tun::start_isolated(file, handler)
    })
    .await
    .context("failed to run isolated program [exec-run]")?;
    Ok(command_exit_code(status))
}

#[cfg(target_os = "linux")]
fn command_exit_code(status: std::process::ExitStatus) -> ExitCode {
    use std::os::unix::process::ExitStatusExt;

    match (status.code(), status.signal()) {
        (Some(code), _) => ExitCode::from(code as u8),
        (_, Some(signal)) => ExitCode::from((128 + signal) as u8),
        _ => ExitCode::FAILURE,
    }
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
    .map_err(|error| config_load_error(error, offline || strict))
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

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::os::unix::ffi::OsStringExt;
    use std::os::unix::process::ExitStatusExt;
    use std::process::ExitStatus;

    use super::*;

    const EXEC: &[&str] = &["xudao", "exec", "-f", "config.yaml", "--proxy", "Edge"];
    const CHILD: &[&str] = &["xudao", "__exec-child", "--dns", "192.0.2.53"];

    #[test]
    fn exec_and_child_require_a_program_after_the_separator() {
        for prefix in [EXEC, CHILD] {
            for suffix in [&[][..], &["--"], &["program"]] {
                assert!(Cli::try_parse_from(prefix.iter().chain(suffix)).is_err());
            }
        }
    }

    #[test]
    fn exec_and_child_preserve_program_bytes_and_arguments() {
        let expected = [
            OsString::from_vec(b"program\xff".to_vec()),
            "--help".into(),
            "--".into(),
            "".into(),
            OsString::from_vec(vec![0xfe]),
        ];
        for prefix in [EXEC, CHILD] {
            let args = prefix
                .iter()
                .copied()
                .chain(["--"])
                .map(OsString::from)
                .chain(expected.iter().cloned());
            let cli = Cli::try_parse_from(args).unwrap();
            let (Command::Exec { command, .. } | Command::ExecChild { command, .. }) = cli.command
            else {
                panic!("unexpected subcommand");
            };
            assert_eq!(command, expected);
        }
    }

    #[test]
    fn exec_propagates_exit_codes_and_signals() {
        for (raw, expected) in [(0, 0), (37 << 8, 37), (255 << 8, 255), (15, 143)] {
            assert_eq!(
                command_exit_code(ExitStatus::from_raw(raw)),
                ExitCode::from(expected)
            );
        }
    }
}
