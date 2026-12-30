#![forbid(unsafe_code)]

#[cfg(target_os = "linux")]
use std::ffi::OsString;
#[cfg(target_os = "linux")]
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use anyhow::Context;
#[cfg(target_os = "linux")]
use clap::{Args, builder::NonEmptyStringValueParser};
use clap::{Parser, Subcommand};
use tokio::signal::unix::{SignalKind, signal};
use xudao_common::init_logging;
use xudao_core::{
    CoreError, ProfileStore, prepare_config, prepare_config_for_run, prepare_config_offline,
};
#[cfg(target_os = "linux")]
use xudao_datapath::{
    isolation::{self, named, session},
    tun,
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
    /// Manage named private network namespaces.
    #[cfg(target_os = "linux")]
    #[command(subcommand)]
    Netns(Netns),
    #[cfg(target_os = "linux")]
    #[command(name = "__netns-serve", hide = true, disable_help_flag = true)]
    NetnsServe(NamedProfile),
    #[cfg(target_os = "linux")]
    #[command(name = "__netns-seed", hide = true)]
    NetnsSeed {
        #[arg(long, value_name = "IP")]
        dns: IpAddr,
    },
    /// Run a program in a new or named private network namespace.
    #[cfg(target_os = "linux")]
    #[command(
        override_usage = "xudao exec -f FILE [-d DATA] (--proxy NAME | --policy NAME) [--dns IP] -- PROGRAM [ARGS]...\n       xudao exec --netns NAME -- PROGRAM [ARGS]..."
    )]
    Exec {
        /// Join a named namespace with its existing egress and DNS settings.
        #[arg(long, value_name = "NAME", conflicts_with = "profile", value_parser = NonEmptyStringValueParser::new())]
        netns: Option<String>,
        #[command(flatten)]
        profile: Option<IsolatedProfile>,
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
        /// Read-only on its own. Use only local files and existing caches without downloading or writing data.
        #[arg(long)]
        offline: bool,
        /// Fail on configuration warnings even when logging is silent. May download data. Publishes caches only on success.
        #[arg(long)]
        strict: bool,
        /// Print configuration counts and load warnings on stderr after a successful check.
        #[arg(long)]
        summary: bool,
        /// Data directory for providers, geo discovery and CLI profiles (default: the config file's parent).
        #[arg(short = 'd', long = "directory")]
        directory: Option<PathBuf>,
        /// Path to a TOML or mihomo YAML configuration file (for example, examples/minimal.toml).
        #[arg(short = 'f', long = "config")]
        config: PathBuf,
    },
}

#[cfg(target_os = "linux")]
#[derive(Debug, Subcommand)]
enum Netns {
    /// Start a namespace with a fixed offline profile.
    Create(NamedProfile),
    /// Print live namespace names, one per line.
    List,
    /// Disconnect a namespace and release its name.
    Delete { name: String },
}

#[cfg(target_os = "linux")]
#[derive(Debug, Args)]
struct NamedProfile {
    name: String,
    #[command(flatten)]
    profile: IsolatedProfile,
}

#[cfg(target_os = "linux")]
#[derive(Debug, Args)]
#[group(id = "profile")]
struct IsolatedProfile {
    /// Path to a TOML or mihomo YAML configuration file.
    #[arg(short = 'f', long, value_name = "FILE", requires = "egress")]
    config: PathBuf,
    /// Data directory for cached providers and saved proxy selections.
    #[arg(short = 'd', long, value_name = "DATA")]
    directory: Option<PathBuf>,
    /// Proxy or select group to pin.
    #[arg(long, value_name = "NAME", group = "egress", value_parser = NonEmptyStringValueParser::new())]
    proxy: Option<String>,
    /// Named policy for selecting an eligible proxy per flow.
    #[arg(long, value_name = "NAME", group = "egress", value_parser = NonEmptyStringValueParser::new())]
    policy: Option<String>,
    /// DNS server IP (defaults to the first usable plain nameserver).
    #[arg(long, value_name = "IP")]
    dns: Option<IpAddr>,
}

fn cli_error(error: clap::Error) -> ! {
    #[cfg(target_os = "linux")]
    if error.use_stderr()
        && let Some(redacted) = isolation_error(&error, std::env::args_os().skip(1))
    {
        redacted.exit();
    }
    error.exit()
}

// Clap can quote a sensitive value or a program supplied without `--`.
#[cfg(target_os = "linux")]
fn isolation_error(
    error: &clap::Error,
    mut args: impl Iterator<Item = OsString>,
) -> Option<clap::Error> {
    use clap::CommandFactory;
    use clap::error::{ContextKind, ErrorKind};

    let name = args.next()?;
    let code = match name.to_str()? {
        "exec" | "__exec-child" => "exec-usage",
        "netns" | "__netns-seed" | "__netns-serve" => "netns-usage",
        _ => return None,
    };
    let kind = error.kind();
    let message = match (kind, error.get(ContextKind::InvalidArg)) {
        (ErrorKind::MissingRequiredArgument, Some(args)) => format!("missing {args}"),
        (ErrorKind::InvalidValue | ErrorKind::ValueValidation, Some(arg)) => {
            format!("invalid or missing value for {arg}")
        }
        (ErrorKind::UnknownArgument, _) if code == "exec-usage" => {
            "unexpected argument, use -- before the program".into()
        }
        _ => kind.to_string(),
    };
    let mut cli = Cli::command();
    cli.build();
    let cmd = cli.find_subcommand_mut(&name)?;
    let message = format!("{message} [{code}]");
    if name == "netns"
        && let Some(action) = args.next().and_then(|arg| cmd.find_subcommand_mut(arg))
    {
        return Some(action.error(kind, message));
    }
    Some(cmd.error(kind, message))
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
        // Set up or enter namespaces before any runtime or worker threads exist.
        Command::ExecChild { dns, command } => {
            isolation::child(dns, command)
                .context("failed to launch isolated program [exec-child]")?;
        }
        #[cfg(target_os = "linux")]
        Command::NetnsSeed { dns } => {
            session::seed(dns).context("failed to initialize namespace [netns-seed]")?;
        }
        #[cfg(target_os = "linux")]
        Command::Netns(action) => match action {
            Netns::Create(_) => {
                let exe = std::env::current_exe().context("failed to locate xudao [netns-exe]")?;
                let mut server = std::process::Command::new(exe);
                // Both entry points parse NamedProfile. Replay only the validated
                // arguments after `xudao netns create`, preserving raw path bytes.
                server
                    .arg("__netns-serve")
                    .args(std::env::args_os().skip(3));
                named::create(server).context("failed to create namespace [netns-create]")?;
            }
            Netns::List => {
                use std::io::{self, Write};

                let mut stdout = io::stdout().lock();
                for name in named::list().context("failed to list namespaces [netns-list]")? {
                    writeln!(stdout, "{name}")
                        .context("failed to write namespace name [netns-write]")?;
                }
            }
            Netns::Delete { name } => {
                named::delete(&name).context("failed to delete namespace [netns-delete]")?;
            }
        },
        #[cfg(target_os = "linux")]
        Command::NetnsServe(NamedProfile { name, profile }) => {
            return isolated(profile, Launch::Serve(name));
        }
        #[cfg(target_os = "linux")]
        Command::Exec {
            netns,
            profile,
            command,
        } => match (netns, profile) {
            (Some(name), None) => {
                named::join(&name, command).context("failed to join namespace [netns-join]")?;
            }
            (None, Some(profile)) => return isolated(profile, Launch::Exec(command)),
            _ => anyhow::bail!("expected a profile or --netns [exec-usage]"),
        },
        Command::Run { directory, config } => run(config, directory)?,
        Command::Check {
            directory,
            config,
            offline,
            strict,
            summary,
        } => check(config, directory, offline, strict, summary)?,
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

fn config_load_error(error: CoreError) -> CoreError {
    match error {
        CoreError::Config(error) => CoreError::Config(error.without_parse_values()),
        other => other,
    }
}

#[cfg(target_os = "linux")]
enum Launch {
    Exec(Vec<OsString>),
    Serve(String),
}

#[cfg(target_os = "linux")]
#[tokio::main]
async fn isolated(profile: IsolatedProfile, launch: Launch) -> anyhow::Result<ExitCode> {
    // The supervisor's stdout belongs to named::serve. Preparation failures
    // close the readiness pipe without publishing the name or emitting logs.
    let (handler, dns) = {
        let base = base_directory(&profile.config, profile.directory);
        let store = ProfileStore::new(&base);
        let prepared = prepare_config_offline(profile.config, base)
            .await
            .map_err(config_load_error)
            .context("failed to load offline configuration [exec-config]")?;
        match (profile.proxy, profile.policy) {
            (Some(name), None) => store.build_isolated(&prepared, &name, profile.dns),
            (None, Some(name)) => store.build_isolated_policy(&prepared, &name, profile.dns),
            _ => anyhow::bail!("expected exactly one of --proxy or --policy [exec-usage]"),
        }
        .context("failed to prepare isolated networking [exec-prepare]")?
    };
    let start = move |file| tun::start_isolated(file, handler);
    match launch {
        Launch::Exec(command) => {
            let status = isolation::run(dns, command, start)
                .await
                .context("failed to run isolated program [exec-run]")?;
            Ok(command_exit_code(status))
        }
        Launch::Serve(name) => {
            named::serve(&name, dns, start)
                .await
                .context("failed to serve namespace [netns-serve]")?;
            Ok(ExitCode::SUCCESS)
        }
    }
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
        .map_err(config_load_error)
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
    // Keep the receiver alive while startup, health checks and reloads own
    // kernel state. An interrupt during that work is handled after it finishes.
    let mut interrupt =
        signal(SignalKind::interrupt()).context("failed to install SIGINT handler")?;
    let mut terminate =
        signal(SignalKind::terminate()).context("failed to install SIGTERM handler")?;
    let mut hangup = signal(SignalKind::hangup()).context("failed to install SIGHUP handler")?;
    let mut server = Arc::clone(&engine)
        .start()
        .await
        .context("failed to start listeners")?;

    for (name, address) in server.addresses() {
        tracing::info!(inbound = %name, %address, "listening");
    }
    engine
        .install_dashboard(path.clone(), base.clone(), api_config.clone())
        .context("failed to install dashboard controller")?;
    let api = if let Some(config) = api_config.clone() {
        let api = xudao_api::start(Arc::clone(&engine), config)
            .await
            .context("failed to start API server")?;
        tracing::info!(address = %api.address(), "API listening");
        Some(api)
    } else {
        None
    };
    // Dropping the writer checkpoints this profile, so bind every listener first.
    let mut writer = engine
        .start_profile_writer()
        .context("failed to start profile worker")?;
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
            _ = interrupt.recv() => break,
            _ = terminate.recv() => break,
            _ = hangup.recv() => {},
        };
        let next = tokio::select! {
            biased;
            _ = interrupt.recv() => break,
            _ = terminate.recv() => break,
            next = engine.prepare_config_for_reload_with_token(path.clone(), base.clone()) => next,
        };
        match next.map_err(config_load_error) {
            Ok((prepared, reload_token)) => {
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
                match server.reload_prepared_from(prepared, &reload_token) {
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
    summary: bool,
) -> anyhow::Result<()> {
    let base = base_directory(&path, directory);
    let profile = ProfileStore::new(&base);
    let prepared = if offline {
        prepare_config_offline(path.clone(), base).await
    } else {
        prepare_config(path.clone(), base).await
    }
    .map_err(config_load_error)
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
    let summary_counts = summary.then(|| {
        let config = &loaded.config;
        (
            config.rules.len(),
            config.outbounds.len(),
            config.groups.len(),
            config.proxy_providers.len(),
            config.rule_providers.len(),
            loaded.warnings.len(),
        )
    });
    if !offline {
        prepared
            .publish()
            .context("failed to publish configuration caches")?;
    }
    if let Some((rules, outbounds, groups, proxy_providers, rule_providers, warnings)) =
        summary_counts
    {
        let status = if offline { "Offline" } else { "Online" };
        eprintln!(
            "{status} check  rules={rules}  outbounds={outbounds}  groups={groups}  proxy-providers={proxy_providers}  rule-providers={rule_providers}  warnings={warnings}"
        );
        if warnings > 0 {
            eprintln!("Use --strict to fail on warnings.");
        }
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
    const POLICY: &[&str] = &["xudao", "exec", "-f", "config.toml", "--policy", "work"];
    const JOIN: &[&str] = &["xudao", "exec", "--netns", "blue"];
    const CHILD: &[&str] = &["xudao", "__exec-child", "--dns", "192.0.2.53"];

    #[test]
    fn profile_requires_a_config_and_exactly_one_selector() {
        for (prefix, suffix) in [
            (&["xudao", "exec"][..], &["--", "program"][..]),
            (&["xudao", "netns", "create", "blue"], &[]),
            (&["xudao", "__netns-serve", "blue"], &[]),
        ] {
            let parse =
                |args: &[&str]| Cli::try_parse_from(prefix.iter().chain(args).chain(suffix));
            for selector in ["--proxy", "--policy"] {
                assert!(parse(&[selector, "work"]).is_err());
                assert!(parse(&["-f", "file", selector, ""]).is_err());
                parse(&[
                    "-f",
                    "file",
                    "-d",
                    "data",
                    selector,
                    "work",
                    "--dns",
                    "2001:db8::1",
                ])
                .unwrap();
            }
            assert!(parse(&[]).is_err());
            assert!(parse(&["-f", "file"]).is_err());
            assert!(parse(&["-f", "file", "--proxy", "Edge", "--policy", "work"]).is_err());
        }
    }

    #[test]
    fn join_rejects_all_profile_options() {
        for option in [
            ["-f", "file"],
            ["-d", "data"],
            ["--proxy", "Edge"],
            ["--policy", "work"],
            ["--dns", "192.0.2.53"],
        ] {
            let args = JOIN.iter().chain(&option).chain(&["--", "program"]);
            assert!(Cli::try_parse_from(args).is_err(), "{option:?}");
        }
    }

    #[test]
    fn isolation_errors_omit_unexpected_programs_and_values() {
        for prefix in [
            EXEC,
            POLICY,
            JOIN,
            CHILD,
            &["xudao", "exec", "--dns"],
            &[
                "xudao", "netns", "create", "blue", "-f", "file", "--proxy", "Edge", "--",
            ],
            &["xudao", "__netns-seed", "--dns"],
        ] {
            let args = prefix
                .iter()
                .copied()
                .chain(["private-marker"])
                .map(OsString::from);
            let error = Cli::try_parse_from(args.clone()).unwrap_err();
            let diagnostic = isolation_error(&error, args.skip(1)).unwrap().to_string();
            assert!(!diagnostic.contains("private-marker"), "{diagnostic}");
        }
    }

    #[test]
    fn exec_and_child_require_a_program_after_the_separator() {
        for prefix in [EXEC, POLICY, JOIN, CHILD] {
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
        for prefix in [EXEC, POLICY, JOIN, CHILD] {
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
