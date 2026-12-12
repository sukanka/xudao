//! Repository automation for xudao.
//!
//! The eBPF object is built by this tool for both the CLI and
//! `crates/xudao-ebpf/build-ebpf.sh`.
//!
//! ```sh
//! cargo xtask ebpf build
//! cargo xtask ebpf build --gki
//! ```
//!
//! The CLI uses only `std` and parses arguments by hand.

#![forbid(unsafe_code)]

use std::env;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Output, Stdio};

const USAGE: &str = "\
Usage: cargo xtask <command>

Commands:
    ebpf build [--release] [--gki]    Build the eBPF classifier object
    ebpf verify [--gki]               Verify eBPF sections and BTF for the selected build
    compat --suite <suite>            Run a configuration compatibility corpus
    bench [--no-run]                  Run or compile the criterion microbenchmarks
    help                              Show this help

The eBPF build requires a nightly cargo/rustc with rust-src, and bpf-linker.
--release is accepted for compatibility; eBPF objects are always built in
release mode. --gki selects the Android GKI 6.1 variant.

The linker is taken from CARGO_TARGET_BPFEL_UNKNOWN_NONE_LINKER, then
`bpf-linker` in PATH, then ~/.cargo/bin/bpf-linker.

Supported compatibility suites: mihomo. The corpus needs no network, root, or
eBPF support. The benchmark command needs no network, root, or kernel features;
--no-run compiles the benchmark targets without executing them.";

const EBPF_USAGE: &str = "\
Usage: cargo xtask ebpf <build|verify> [--release] [--gki]

    build    Build the eBPF object with -Z build-std=core
    verify   Check the classifier and BTF, including both socket ELFs on generic Linux

Options:
    --release  Accepted for compatibility; builds are always release
    --gki      Use the Android GKI 6.1 variant (xudao-ebpf-gki.o)";

const COMPAT_USAGE: &str = "\
Usage: cargo xtask compat --suite <suite>

    --suite mihomo   Run the mihomo configuration compatibility corpus

The corpus lives in tests/compat/mihomo and runs through the `xudao-config`
integration test. It needs no network, root, or eBPF support.";

const BENCH_USAGE: &str = "\
Usage: cargo xtask bench [--no-run]

    --no-run   Compile the benchmark targets without running them

Runs the criterion microbenchmarks for rule matching, fast-path compilation,
configuration parsing, and relay primitives (`cargo bench --workspace`). The
benchmarks are deterministic and need no network, root, or eBPF support.";

const EBPF_MANIFEST: &str = "crates/xudao-ebpf/Cargo.toml";
const EBPF_TARGET: &str = "bpfel-unknown-none";
const EBPF_ARTIFACT: &str = "libxudao_ebpf.so";
const EBPF_OUTPUT_DIR: &str = "target/ebpf";
const GENERIC_OBJECT: &str = "xudao-ebpf.o";
const GKI_OBJECT: &str = "xudao-ebpf-gki.o";
const UDP_SECTION: &str = "xudao_udp_elf";
const TCP_SECTION: &str = "xudao_tcp_elf";
const SOCKET_SECTIONS: [(&str, &str); 2] = [
    (UDP_SECTION, "xudao_udp_abi"),
    (TCP_SECTION, "xudao_tcp_abi"),
];
const LINKER_ENV: &str = "CARGO_TARGET_BPFEL_UNKNOWN_NONE_LINKER";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct EbpfOptions {
    gki: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CompatSuite {
    Mihomo,
}

impl CompatSuite {
    fn parse(value: &str) -> Option<Self> {
        if value.eq_ignore_ascii_case("mihomo") {
            Some(Self::Mihomo)
        } else {
            None
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Mihomo => "mihomo",
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct BenchOptions {
    no_run: bool,
}

#[derive(Debug, PartialEq, Eq)]
enum Action {
    Help(&'static str),
    Build(EbpfOptions),
    Verify(EbpfOptions),
    Compat(CompatSuite),
    Bench(BenchOptions),
}

fn main() -> ExitCode {
    let args: Vec<OsString> = env::args_os().skip(1).collect();
    match parse_args(&args) {
        Ok(Action::Help(text)) => {
            println!("{text}");
            ExitCode::SUCCESS
        }
        Ok(Action::Build(options)) => match build(options) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => fail(&error),
        },
        Ok(Action::Verify(options)) => match verify(options) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => fail(&error),
        },
        Ok(Action::Compat(suite)) => match run_compat(suite) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => fail(&error),
        },
        Ok(Action::Bench(options)) => match run_bench(options) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => fail(&error),
        },
        Err(error) => {
            eprintln!("error: {error}");
            eprintln!();
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
    }
}

fn fail(error: &str) -> ExitCode {
    eprintln!("error: {error}");
    ExitCode::FAILURE
}

fn parse_args(args: &[OsString]) -> Result<Action, String> {
    let Some(first) = args.first() else {
        return Err("missing command".to_string());
    };
    match first.to_str() {
        Some("help" | "-h" | "--help") => Ok(Action::Help(USAGE)),
        Some("ebpf") => parse_ebpf(&args[1..]),
        Some("compat") => parse_compat(&args[1..]),
        Some("bench") => parse_bench(&args[1..]),
        Some(other) => Err(format!("unknown command `{other}`")),
        None => Err(format!("unknown argument `{}`", first.to_string_lossy())),
    }
}

fn parse_ebpf(args: &[OsString]) -> Result<Action, String> {
    let Some(command) = args.first() else {
        return Err("missing `ebpf` subcommand".to_string());
    };
    match command.to_str() {
        Some("help" | "-h" | "--help") => Ok(Action::Help(EBPF_USAGE)),
        Some("build") => parse_ebpf_options(&args[1..], true, "build"),
        Some("verify") => parse_ebpf_options(&args[1..], false, "verify"),
        Some(other) => Err(format!("unknown `ebpf` subcommand `{other}`")),
        None => Err(format!(
            "unknown `ebpf` argument `{}`",
            command.to_string_lossy()
        )),
    }
}

fn parse_ebpf_options(
    args: &[OsString],
    allow_release: bool,
    command: &str,
) -> Result<Action, String> {
    let mut gki = false;
    for arg in args {
        match arg.to_str() {
            Some("--gki") => gki = true,
            Some("--release") if allow_release => {}
            Some("--release") => {
                return Err(format!(
                    "`--release` is not accepted by `ebpf {command}`; \
                     objects are always built in release mode"
                ));
            }
            Some("-h" | "--help") => return Ok(Action::Help(EBPF_USAGE)),
            Some(other) => {
                return Err(format!(
                    "unknown argument `{other}` for `cargo xtask ebpf {command}`"
                ));
            }
            None => {
                return Err(format!(
                    "unknown argument `{}` for `cargo xtask ebpf {command}`",
                    arg.to_string_lossy()
                ));
            }
        }
    }
    let options = EbpfOptions { gki };
    if command == "build" {
        Ok(Action::Build(options))
    } else {
        Ok(Action::Verify(options))
    }
}

fn parse_compat(args: &[OsString]) -> Result<Action, String> {
    let mut suite = None;
    let mut index = 0;
    while index < args.len() {
        let arg = &args[index];
        match arg.to_str() {
            Some("-h" | "--help") => return Ok(Action::Help(COMPAT_USAGE)),
            Some("--suite") => {
                let value = args.get(index + 1).ok_or_else(|| {
                    "`--suite` requires a value; supported suites: mihomo".to_string()
                })?;
                let value = value.to_str().ok_or_else(|| {
                    format!(
                        "unknown `--suite` value `{}`; supported suites: mihomo",
                        value.to_string_lossy()
                    )
                })?;
                record_suite(&mut suite, value)?;
                index += 2;
                continue;
            }
            Some(value) if value.starts_with("--suite=") => {
                record_suite(&mut suite, value.trim_start_matches("--suite="))?;
            }
            Some(other) => {
                return Err(format!(
                    "unknown argument `{other}` for `cargo xtask compat`"
                ));
            }
            None => {
                return Err(format!(
                    "unknown argument `{}` for `cargo xtask compat`",
                    arg.to_string_lossy()
                ));
            }
        }
        index += 1;
    }
    let suite = suite.ok_or_else(|| {
        "`cargo xtask compat` requires `--suite`; supported suites: mihomo".to_string()
    })?;
    Ok(Action::Compat(suite))
}

fn record_suite(suite: &mut Option<CompatSuite>, value: &str) -> Result<(), String> {
    let parsed = CompatSuite::parse(value).ok_or_else(|| {
        format!("unknown compatibility suite `{value}`; supported suites: mihomo")
    })?;
    if suite.replace(parsed).is_some() {
        return Err("`--suite` was given more than once".to_string());
    }
    Ok(())
}

fn parse_bench(args: &[OsString]) -> Result<Action, String> {
    let mut no_run = false;
    for arg in args {
        match arg.to_str() {
            Some("--no-run") => no_run = true,
            Some("-h" | "--help") => return Ok(Action::Help(BENCH_USAGE)),
            Some(other) => {
                return Err(format!(
                    "unknown argument `{other}` for `cargo xtask bench`"
                ));
            }
            None => {
                return Err(format!(
                    "unknown argument `{}` for `cargo xtask bench`",
                    arg.to_string_lossy()
                ));
            }
        }
    }
    Ok(Action::Bench(BenchOptions { no_run }))
}

fn workspace_root() -> Result<PathBuf, String> {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    manifest_dir.parent().map(Path::to_path_buf).ok_or_else(|| {
        format!(
            "cannot determine the workspace root from `{}`",
            manifest_dir.display()
        )
    })
}

fn object_path(workspace_root: &Path, gki: bool) -> PathBuf {
    workspace_root
        .join(EBPF_OUTPUT_DIR)
        .join(if gki { GKI_OBJECT } else { GENERIC_OBJECT })
}

#[derive(Debug)]
struct Toolchain {
    cargo: PathBuf,
    cargo_version: String,
    rustc: PathBuf,
    rustc_version: String,
    rust_src: PathBuf,
    bpf_linker: PathBuf,
    bpf_linker_version: String,
}

fn detect_toolchain(workspace_root: &Path) -> Result<Toolchain, String> {
    let mut problems = Vec::new();

    let cargo = match detect_cargo() {
        Ok(path) => match inspect_cargo(&path) {
            Ok(version) => Some((path, version)),
            Err(error) => {
                problems.push(error);
                None
            }
        },
        Err(error) => {
            problems.push(error);
            None
        }
    };

    let rustc = match cargo.as_ref() {
        Some((cargo, _)) => detect_rustc(cargo),
        None => detect_rustc_from_path(),
    };
    let rustc = match rustc {
        Ok(path) => match inspect_rustc(&path) {
            Ok((version, rust_src)) => Some((path, version, rust_src)),
            Err(error) => {
                problems.push(error);
                None
            }
        },
        Err(error) => {
            problems.push(error);
            None
        }
    };

    let bpf_linker = match detect_bpf_linker(workspace_root) {
        Ok(path) => match inspect_bpf_linker(&path) {
            Ok(version) => Some((path, version)),
            Err(error) => {
                problems.push(error);
                None
            }
        },
        Err(error) => {
            problems.push(error);
            None
        }
    };

    if !problems.is_empty() {
        return Err(format!(
            "eBPF toolchain is incomplete:\n  - {}",
            problems.join("\n  - ")
        ));
    }

    let (
        Some((cargo, cargo_version)),
        Some((rustc, rustc_version, rust_src)),
        Some((bpf_linker, bpf_linker_version)),
    ) = (cargo, rustc, bpf_linker)
    else {
        return Err("eBPF toolchain is incomplete".to_string());
    };

    Ok(Toolchain {
        cargo,
        cargo_version,
        rustc,
        rustc_version,
        rust_src,
        bpf_linker,
        bpf_linker_version,
    })
}

fn detect_cargo() -> Result<PathBuf, String> {
    if let Some(value) = env::var_os("CARGO").filter(|value| !value.is_empty()) {
        let candidate = PathBuf::from(value);
        if is_bare_name(&candidate) {
            return find_in_path(candidate.as_os_str()).ok_or_else(|| {
                format!(
                    "cargo: `{}` from CARGO was not found in PATH",
                    candidate.display()
                )
            });
        }
        return Ok(candidate);
    }
    find_in_path(OsStr::new("cargo"))
        .ok_or_else(|| "cargo: not found in PATH and CARGO is unset".to_string())
}

fn detect_rustc(cargo: &Path) -> Result<PathBuf, String> {
    // A sibling rustc belongs to the same toolchain as the selected cargo.
    if let Some(parent) = cargo.parent() {
        let sibling = parent.join("rustc");
        if is_executable(&sibling) {
            return Ok(sibling);
        }
    }
    detect_rustc_from_path()
}

fn detect_rustc_from_path() -> Result<PathBuf, String> {
    if let Some(value) = env::var_os("RUSTC").filter(|value| !value.is_empty()) {
        let candidate = PathBuf::from(value);
        if is_bare_name(&candidate) {
            return find_in_path(candidate.as_os_str()).ok_or_else(|| {
                format!(
                    "rustc: `{}` from RUSTC was not found in PATH",
                    candidate.display()
                )
            });
        }
        return Ok(candidate);
    }
    find_in_path(OsStr::new("rustc"))
        .ok_or_else(|| "rustc: not found next to cargo or in PATH".to_string())
}

fn inspect_cargo(cargo: &Path) -> Result<String, String> {
    let output = capture(
        Command::new(cargo).arg("--version"),
        &format!("`{} --version`", cargo.display()),
    )?;
    let version = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if !version.contains("nightly") {
        return Err(format!(
            "cargo: `{}` is not nightly (`{version}`); `-Z build-std` requires nightly",
            cargo.display()
        ));
    }

    let output = capture(
        Command::new(cargo).args(["-Z", "help"]),
        &format!("`{} -Z help`", cargo.display()),
    )?;
    let mut help = String::from_utf8_lossy(&output.stdout).into_owned();
    help.push_str(&String::from_utf8_lossy(&output.stderr));
    if !help.contains("build-std") {
        return Err(format!(
            "cargo: `{}` does not advertise `-Z build-std`",
            cargo.display()
        ));
    }
    Ok(version)
}

fn inspect_rustc(rustc: &Path) -> Result<(String, PathBuf), String> {
    let output = capture(
        Command::new(rustc).arg("-vV"),
        &format!("`{} -vV`", rustc.display()),
    )?;
    let verbose = String::from_utf8_lossy(&output.stdout);
    let release = verbose
        .lines()
        .find_map(|line| line.strip_prefix("release: "))
        .filter(|release| !release.is_empty())
        .ok_or_else(|| {
            format!(
                "rustc: `{} -vV` did not report a release version",
                rustc.display()
            )
        })?
        .to_string();
    if !release.contains("nightly") {
        return Err(format!(
            "rustc: `{}` is not nightly ({release}); `-Z build-std` requires nightly",
            rustc.display()
        ));
    }

    let output = capture(
        Command::new(rustc).args(["--print", "sysroot"]),
        &format!("`{} --print sysroot`", rustc.display()),
    )?;
    let sysroot = PathBuf::from(String::from_utf8_lossy(&output.stdout).trim());
    if sysroot.as_os_str().is_empty() {
        return Err(format!(
            "rustc: `{} --print sysroot` returned an empty path",
            rustc.display()
        ));
    }

    // `-Z build-std` resolves the library sources from the selected rustc's
    // sysroot, so checking here also validates that rust-src matches the
    // toolchain that will run the build.
    let rust_src = sysroot.join("lib/rustlib/src/rust");
    let core_manifest = rust_src.join("library/core/Cargo.toml");
    if !core_manifest.is_file() {
        return Err(format!(
            "rust-src: `{}` is missing (looked for `{}`); install the rust-src \
             component for the selected nightly",
            rust_src.display(),
            core_manifest.display()
        ));
    }
    Ok((release, rust_src))
}

fn detect_bpf_linker(workspace_root: &Path) -> Result<PathBuf, String> {
    if let Some(value) = env::var_os(LINKER_ENV).filter(|value| !value.is_empty()) {
        let candidate = PathBuf::from(value);
        if is_bare_name(&candidate) {
            return find_in_path(candidate.as_os_str()).ok_or_else(|| {
                format!(
                    "bpf-linker: `{}` from {LINKER_ENV} was not found in PATH",
                    candidate.display()
                )
            });
        }
        let candidate = if candidate.is_absolute() {
            candidate
        } else {
            workspace_root.join(candidate)
        };
        return Ok(candidate);
    }

    if let Some(path) = find_in_path(OsStr::new("bpf-linker")) {
        return Ok(path);
    }

    if let Some(home) = home_dir() {
        let candidate = home.join(".cargo").join("bin").join("bpf-linker");
        if is_executable(&candidate) {
            return Ok(candidate);
        }
    }

    Err(format!(
        "bpf-linker: not found; set {LINKER_ENV} to a bpf-linker binary, add \
         `bpf-linker` to PATH, or install it at ~/.cargo/bin/bpf-linker"
    ))
}

fn inspect_bpf_linker(linker: &Path) -> Result<String, String> {
    if !is_executable(linker) {
        return Err(format!(
            "bpf-linker: `{}` is not an executable file",
            linker.display()
        ));
    }
    let output = capture(
        Command::new(linker).arg("--version"),
        &format!("`{} --version`", linker.display()),
    )?;
    let version = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if version.is_empty() {
        return Err(format!(
            "bpf-linker: `{} --version` produced no output",
            linker.display()
        ));
    }
    Ok(version)
}

fn build(options: EbpfOptions) -> Result<(), String> {
    let workspace_root = workspace_root()?;
    let toolchain = detect_toolchain(&workspace_root)?;
    println!(
        "eBPF toolchain: {}; rustc {}; {}",
        toolchain.cargo_version, toolchain.rustc_version, toolchain.bpf_linker_version
    );
    println!("rust-src: {}", toolchain.rust_src.display());

    let manifest = workspace_root.join(EBPF_MANIFEST);
    if !manifest.is_file() {
        return Err(format!(
            "cargo manifest `{}` does not exist",
            manifest.display()
        ));
    }

    let output_dir = workspace_root.join(EBPF_OUTPUT_DIR);
    fs::create_dir_all(&output_dir)
        .map_err(|error| format!("cannot create `{}`: {error}", output_dir.display()))?;

    let target_dir = workspace_root.join("target");
    let artifact = target_dir
        .join(EBPF_TARGET)
        .join("release")
        .join(EBPF_ARTIFACT);
    let compile = || {
        let mut command = Command::new(&toolchain.cargo);
        command
            .current_dir(&workspace_root)
            .arg("build")
            .arg("--manifest-path")
            .arg(&manifest)
            .arg("--locked")
            .arg("--release")
            .arg("--target")
            .arg(EBPF_TARGET)
            .arg("-Z")
            .arg("build-std=core")
            .arg("--config")
            .arg("profile.release.panic=\"abort\"")
            .arg("--config")
            .arg("profile.release.opt-level=3")
            .arg("--config")
            .arg("profile.release.lto=true")
            .arg("--config")
            .arg("profile.release.codegen-units=1")
            .arg("--target-dir")
            .arg(&target_dir)
            .env(LINKER_ENV, &toolchain.bpf_linker)
            .env("RUSTC", &toolchain.rustc)
            .env("RUSTFLAGS", "-C debuginfo=2 -C link-arg=--btf")
            .env_remove("CARGO_ENCODED_RUSTFLAGS");
        command
    };
    if options.gki {
        run_ebpf_build(compile().args(["--features", "gki"]))?;
    } else {
        // Each pass writes the same cdylib. Save each socket ELF beside Cargo's
        // intermediate files before embedding both in the generic classifier.
        let mut classifier = compile();
        for (feature, name, variable) in [
            (
                "udp-socket-object",
                "xudao-udp-socket.o",
                "XUDAO_UDP_SOCKET_ELF",
            ),
            (
                "tcp-socket-object",
                "xudao-tcp-socket.o",
                "XUDAO_TCP_SOCKET_ELF",
            ),
        ] {
            run_ebpf_build(compile().args(["--features", feature]))?;
            let socket = artifact.with_file_name(name);
            install_object(&artifact, &socket)?;
            classifier.env(variable, socket);
        }
        run_ebpf_build(&mut classifier)?;
    }
    let output = object_path(&workspace_root, options.gki);
    let size = install_object(&artifact, &output)?;
    verify_object(&output, options)?;
    println!("wrote {} ({} bytes, .BTF present)", output.display(), size);
    Ok(())
}

fn run_ebpf_build(command: &mut Command) -> Result<(), String> {
    let status = command.status().map_err(|error| {
        format!(
            "cannot execute `{}` for the eBPF build: {error}",
            command.get_program().to_string_lossy()
        )
    })?;
    if !status.success() {
        return Err(format!(
            "eBPF build failed ({status}); see the cargo output above"
        ));
    }
    Ok(())
}

fn install_object(artifact: &Path, output: &Path) -> Result<u64, String> {
    let metadata = fs::metadata(artifact).map_err(|error| {
        format!(
            "cannot inspect eBPF artifact `{}`: {error}",
            artifact.display()
        )
    })?;
    if !metadata.is_file() {
        return Err(format!(
            "eBPF artifact `{}` is not a regular file",
            artifact.display()
        ));
    }
    if metadata.len() == 0 {
        return Err(format!("eBPF artifact `{}` is empty", artifact.display()));
    }

    if let Some(parent) = output.parent() {
        fs::create_dir_all(parent)
            .map_err(|error| format!("cannot create `{}`: {error}", parent.display()))?;
    }
    fs::copy(artifact, output).map_err(|error| {
        format!(
            "cannot copy `{}` to `{}`: {error}",
            artifact.display(),
            output.display()
        )
    })?;

    let copied = fs::metadata(output)
        .map_err(|error| format!("cannot inspect `{}`: {error}", output.display()))?;
    if !copied.is_file() {
        return Err(format!("`{}` is not a regular file", output.display()));
    }
    if copied.len() == 0 {
        return Err(format!("`{}` is empty", output.display()));
    }
    if copied.len() != metadata.len() {
        return Err(format!(
            "`{}` is {} bytes but the artifact is {} bytes",
            output.display(),
            copied.len(),
            metadata.len()
        ));
    }

    Ok(copied.len())
}

fn verify(options: EbpfOptions) -> Result<(), String> {
    let workspace_root = workspace_root()?;
    let output = object_path(&workspace_root, options.gki);
    let metadata = fs::metadata(&output).map_err(|error| {
        format!(
            "cannot inspect `{}`: {error}; run `{}` first",
            output.display(),
            if options.gki {
                "cargo xtask ebpf build --gki"
            } else {
                "cargo xtask ebpf build"
            }
        )
    })?;
    if !metadata.is_file() {
        return Err(format!("`{}` is not a regular file", output.display()));
    }
    if metadata.len() == 0 {
        return Err(format!("`{}` is empty", output.display()));
    }

    verify_object(&output, options)?;
    println!(
        "verified {} ({} bytes, .BTF present)",
        output.display(),
        metadata.len()
    );
    Ok(())
}

fn run_compat(suite: CompatSuite) -> Result<(), String> {
    let workspace_root = workspace_root()?;
    let cargo = detect_cargo()?;
    println!(
        "running {} compatibility corpus from {}",
        suite.as_str(),
        workspace_root.join("tests/compat/mihomo").display()
    );
    let status = Command::new(&cargo)
        .current_dir(&workspace_root)
        .arg("test")
        .arg("--locked")
        .arg("-p")
        .arg("xudao-config")
        .arg("--test")
        .arg("mihomo_corpus")
        .status()
        .map_err(|error| {
            format!(
                "cannot execute `{}` for the compatibility corpus: {error}",
                cargo.display()
            )
        })?;
    if !status.success() {
        return Err(format!(
            "{} compatibility corpus failed ({status})",
            suite.as_str()
        ));
    }
    println!("{} compatibility corpus passed", suite.as_str());
    Ok(())
}

fn run_bench(options: BenchOptions) -> Result<(), String> {
    let workspace_root = workspace_root()?;
    let cargo = detect_cargo()?;
    println!(
        "{} criterion microbenchmarks from {}",
        if options.no_run {
            "compiling"
        } else {
            "running"
        },
        workspace_root.display()
    );
    let mut command = Command::new(&cargo);
    command
        .current_dir(&workspace_root)
        .arg("bench")
        .arg("--workspace")
        .arg("--locked");
    if options.no_run {
        command.arg("--no-run");
    }
    let status = command.status().map_err(|error| {
        format!(
            "cannot execute `{}` for the benchmark suite: {error}",
            cargo.display()
        )
    })?;
    if !status.success() {
        return Err(format!("benchmark suite failed ({status})"));
    }
    if options.no_run {
        println!("benchmark targets compiled");
    } else {
        println!("criterion microbenchmarks passed");
    }
    Ok(())
}

fn verify_object(path: &Path, options: EbpfOptions) -> Result<(), String> {
    if let Some(readelf) = find_in_path(OsStr::new("llvm-readelf")) {
        capture(
            Command::new(&readelf).arg("-S").arg(path),
            &format!("`{} -S {}`", readelf.display(), path.display()),
        )?;
    }
    let bytes =
        fs::read(path).map_err(|error| format!("cannot read `{}`: {error}", path.display()))?;
    verify_sections(&bytes, options).map_err(|error| format!("`{}`: {error}", path.display()))
}

fn verify_sections(bytes: &[u8], options: EbpfOptions) -> Result<(), String> {
    verify_program_sections(bytes, "xudao_abi", 3)?;
    match (options.gki, elf_section(bytes, "socket")) {
        (true, Some(_)) => return Err("GKI must contain only the LAN classifier".into()),
        (false, None) => return Err("missing local TCP `socket` section".into()),
        _ => {}
    }
    for (section, abi) in SOCKET_SECTIONS {
        if elf_section(bytes, abi).is_some() {
            return Err(format!("`{abi}` must be confined to `{section}`"));
        }
        let nested = elf_section(bytes, section);
        if options.gki {
            if nested.is_some() {
                return Err(format!("GKI must not contain `{section}`"));
            }
            continue;
        }
        let nested = nested
            .ok_or_else(|| format!("missing `{section}` section; run `cargo xtask ebpf build`"))?;
        verify_program_sections(nested, abi, 1).map_err(|error| format!("`{section}`: {error}"))?;
        if elf_section(nested, "xudao_abi").is_some()
            || SOCKET_SECTIONS
                .iter()
                .any(|&(_, other)| other != abi && elf_section(nested, other).is_some())
        {
            return Err(format!("`{section}` must contain only `{abi}`"));
        }
    }
    Ok(())
}

fn verify_program_sections(bytes: &[u8], abi: &str, version: u32) -> Result<(), String> {
    if !elf_section(bytes, ".BTF")
        .is_some_and(|btf| btf.len() >= 24 && btf.starts_with(b"\x9f\xeb\x01"))
    {
        return Err("missing or invalid `.BTF` section; rebuild with `-C link-arg=--btf`".into());
    }
    if elf_section(bytes, abi) != Some(version.to_le_bytes().as_slice()) {
        return Err(format!("missing or invalid `{abi}` section"));
    }
    for section in ["classifier", ".maps"] {
        if elf_section(bytes, section).is_none() {
            return Err(format!("missing `{section}` section"));
        }
    }
    Ok(())
}

// Read only the ELF64 little-endian section table emitted by bpf-linker.
// A string search can mistake the nested ELF's .BTF for the outer one.
fn elf_section<'a>(bytes: &'a [u8], name: &str) -> Option<&'a [u8]> {
    fn read_size(bytes: &[u8]) -> Option<usize> {
        u64::from_le_bytes(*bytes.first_chunk()?).try_into().ok()
    }

    // ET_REL, EM_BPF and a 64-byte Elf64_Shdr. The linker never emits
    // extended section numbering for these small objects.
    let header = bytes.first_chunk::<64>()?;
    if !header.starts_with(b"\x7fELF\x02\x01")
        || header[16..20] != [1, 0, 247, 0]
        || header[58..60] != [64, 0]
    {
        return None;
    }
    let offset = read_size(&header[40..])?;
    let count = usize::from(u16::from_le_bytes([header[60], header[61]]));
    let names = usize::from(u16::from_le_bytes([header[62], header[63]]));
    let (sections, _) = bytes.get(offset..)?.get(..count * 64)?.as_chunks::<64>();
    let data = |section: &[u8; 64]| {
        let offset = read_size(&section[24..])?;
        let size = read_size(&section[32..])?;
        bytes.get(offset..)?.get(..size)
    };
    let strings = data(sections.get(names)?)?;
    let mut found = None;
    for section in sections {
        let index = u32::from_le_bytes(*section.first_chunk()?) as usize;
        let Some(suffix) = strings.get(index..)?.strip_prefix(name.as_bytes()) else {
            continue;
        };
        if suffix.starts_with(&[0]) {
            // Each required section must be a single nonempty SHT_PROGBITS.
            if found.is_some() || section[4..8] != [1, 0, 0, 0] {
                return None;
            }
            found = Some(data(section)?);
        }
    }
    found.filter(|bytes| !bytes.is_empty())
}

fn capture(command: &mut Command, description: &str) -> Result<Output, String> {
    let output = command
        .stdin(Stdio::null())
        .output()
        .map_err(|error| format!("cannot run {description}: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "{description} failed ({}): {}",
            output.status,
            output_text(&output)
        ));
    }
    Ok(output)
}

fn output_text(output: &Output) -> String {
    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let text = if stderr.trim().is_empty() {
        stdout
    } else {
        stderr
    };
    text.trim().to_string()
}

fn find_in_path(name: &OsStr) -> Option<PathBuf> {
    let path = env::var_os("PATH")?;
    for directory in env::split_paths(&path) {
        let candidate = directory.join(name);
        if is_executable(&candidate) {
            return Some(fs::canonicalize(&candidate).unwrap_or(candidate));
        }
    }
    None
}

fn is_bare_name(path: &Path) -> bool {
    path.parent()
        .is_none_or(|parent| parent.as_os_str().is_empty())
}

fn home_dir() -> Option<PathBuf> {
    let variable = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
    env::var_os(variable)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

fn is_executable(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        fs::metadata(path)
            .is_ok_and(|metadata| metadata.is_file() && metadata.permissions().mode() & 0o111 != 0)
    }
    #[cfg(not(unix))]
    {
        path.is_file()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(values: &[&str]) -> Vec<OsString> {
        values.iter().map(OsString::from).collect()
    }

    #[test]
    fn build_defaults_to_the_generic_object() {
        assert_eq!(
            parse_args(&args(&["ebpf", "build"])),
            Ok(Action::Build(EbpfOptions { gki: false }))
        );
    }

    #[test]
    fn build_accepts_release_and_gki() {
        assert_eq!(
            parse_args(&args(&["ebpf", "build", "--release", "--gki"])),
            Ok(Action::Build(EbpfOptions { gki: true }))
        );
    }

    #[test]
    fn verify_selects_the_gki_object() {
        assert_eq!(
            parse_args(&args(&["ebpf", "verify", "--gki"])),
            Ok(Action::Verify(EbpfOptions { gki: true }))
        );
    }

    #[test]
    fn verify_rejects_release() {
        let error = parse_args(&args(&["ebpf", "verify", "--release"]))
            .expect_err("verify must reject --release");
        assert!(error.contains("--release"), "unexpected error: {error}");
    }

    #[test]
    fn unknown_arguments_are_rejected() {
        let error = parse_args(&args(&["ebpf", "build", "--bogus"]))
            .expect_err("unknown flag must be rejected");
        assert!(error.contains("--bogus"), "unexpected error: {error}");

        let error =
            parse_args(&args(&["frobnicate"])).expect_err("unknown command must be rejected");
        assert!(error.contains("frobnicate"), "unexpected error: {error}");

        let error = parse_args(&args(&["ebpf", "deploy"]))
            .expect_err("unknown subcommand must be rejected");
        assert!(error.contains("deploy"), "unexpected error: {error}");
    }

    #[test]
    fn help_is_available_at_each_level() {
        assert_eq!(parse_args(&args(&["--help"])), Ok(Action::Help(USAGE)));
        assert_eq!(
            parse_args(&args(&["ebpf", "--help"])),
            Ok(Action::Help(EBPF_USAGE))
        );
        assert_eq!(
            parse_args(&args(&["ebpf", "build", "--help"])),
            Ok(Action::Help(EBPF_USAGE))
        );
    }

    #[test]
    fn compat_requires_a_supported_suite() {
        assert_eq!(
            parse_args(&args(&["compat", "--suite", "mihomo"])),
            Ok(Action::Compat(CompatSuite::Mihomo))
        );
        assert_eq!(
            parse_args(&args(&["compat", "--suite=mihomo"])),
            Ok(Action::Compat(CompatSuite::Mihomo))
        );

        let error = parse_args(&args(&["compat"])).expect_err("suite is required");
        assert!(error.contains("--suite"), "unexpected error: {error}");

        let error = parse_args(&args(&["compat", "--suite", "sing-box"]))
            .expect_err("unknown suite must be rejected");
        assert!(error.contains("sing-box"), "unexpected error: {error}");

        let error = parse_args(&args(&["compat", "--suite", "mihomo", "--suite", "mihomo"]))
            .expect_err("duplicate suite must be rejected");
        assert!(
            error.contains("more than once"),
            "unexpected error: {error}"
        );

        assert_eq!(
            parse_args(&args(&["compat", "--help"])),
            Ok(Action::Help(COMPAT_USAGE))
        );
    }

    #[test]
    fn bench_defaults_to_running_the_workspace_suite() {
        assert_eq!(
            parse_args(&args(&["bench"])),
            Ok(Action::Bench(BenchOptions { no_run: false }))
        );
    }

    #[test]
    fn bench_accepts_no_run_and_rejects_unknown_arguments() {
        assert_eq!(
            parse_args(&args(&["bench", "--no-run"])),
            Ok(Action::Bench(BenchOptions { no_run: true }))
        );
        assert_eq!(
            parse_args(&args(&["bench", "--help"])),
            Ok(Action::Help(BENCH_USAGE))
        );

        let error =
            parse_args(&args(&["bench", "--bogus"])).expect_err("unknown flag must be rejected");
        assert!(error.contains("--bogus"), "unexpected error: {error}");
    }

    #[test]
    fn object_names_distinguish_the_gki_variant() {
        let root = Path::new("/workspace");
        assert_eq!(
            object_path(root, false),
            root.join("target/ebpf/xudao-ebpf.o")
        );
        assert_eq!(
            object_path(root, true),
            root.join("target/ebpf/xudao-ebpf-gki.o")
        );
    }

    // Minimal ELF64 section tables let the verifier run in host-only CI.
    fn elf_fixture(sections: &[(&str, &[u8])]) -> Vec<u8> {
        let count = sections.len() + 2;
        let mut elf = vec![0; 64 + count * 64];
        elf[..6].copy_from_slice(b"\x7fELF\x02\x01");
        elf[16..20].copy_from_slice(&[1, 0, 247, 0]);
        elf[40] = 64;
        elf[58] = 64;
        elf[60] = count as u8;
        elf[62] = 1;
        let mut names = vec![0];
        for (i, (name, bytes)) in sections.iter().enumerate() {
            let start = 64 + (i + 2) * 64;
            let offset = elf.len() as u64;
            let header = &mut elf[start..start + 64];
            header[..4].copy_from_slice(&(names.len() as u32).to_le_bytes());
            header[4] = 1;
            header[24..32].copy_from_slice(&offset.to_le_bytes());
            header[32..40].copy_from_slice(&(bytes.len() as u64).to_le_bytes());
            names.extend_from_slice(name.as_bytes());
            names.push(0);
            elf.extend_from_slice(bytes);
        }
        let offset = elf.len() as u64;
        let strings = &mut elf[128..192];
        strings[4] = 3;
        strings[24..32].copy_from_slice(&offset.to_le_bytes());
        strings[32..40].copy_from_slice(&(names.len() as u64).to_le_bytes());
        elf.extend(names);
        elf
    }

    #[test]
    fn generic_verification_requires_separate_versioned_socket_elfs_and_btf() {
        let generic = EbpfOptions { gki: false };
        let gki = EbpfOptions { gki: true };
        let mut btf = [0u8; 24];
        btf[..3].copy_from_slice(b"\x9f\xeb\x01");
        let mut sections: Vec<(&str, &[u8])> = vec![
            (".BTF", &btf),
            ("classifier", &[1]),
            (".maps", &[1]),
            ("xudao_abi", &[3, 0, 0, 0]),
        ];
        verify_sections(&elf_fixture(&sections), gki).expect("GKI classifier");
        sections.push(("socket", &[1]));
        let legacy = elf_fixture(&sections);
        assert!(
            verify_sections(&legacy, generic)
                .unwrap_err()
                .contains(UDP_SECTION)
        );
        assert!(verify_sections(&legacy, gki).is_err());

        let mut udp = sections[..3].to_vec();
        udp.push(("xudao_udp_abi", &[1, 0, 0, 0]));
        let udp_elf = elf_fixture(&udp);
        sections.push((UDP_SECTION, &udp_elf));
        assert!(
            verify_sections(&elf_fixture(&sections), generic)
                .unwrap_err()
                .contains(TCP_SECTION)
        );
        let mut tcp = sections[..3].to_vec();
        tcp.push(("xudao_tcp_abi", &[1, 0, 0, 0]));
        let tcp_elf = elf_fixture(&tcp);
        sections.push((TCP_SECTION, &tcp_elf));
        let full = elf_fixture(&sections);
        verify_sections(&full, generic).expect("generic classifier with UDP and TCP");
        assert!(verify_sections(&full, gki).is_err());
        assert!(verify_sections(&elf_fixture(&sections[1..]), generic).is_err());
        for (index, nested, swapped) in [(5, &udp, &tcp_elf), (6, &tcp, &udp_elf)] {
            let (name, _) = sections[index];
            let mut gki_sections = sections[..4].to_vec();
            gki_sections.push(sections[index]);
            assert!(verify_sections(&elf_fixture(&gki_sections), gki).is_err());
            let mut wrong_version = nested.clone();
            wrong_version[3].1 = &[2, 0, 0, 0];
            for invalid in [
                elf_fixture(&nested[1..]),
                elf_fixture(&wrong_version),
                swapped.clone(),
            ] {
                let mut broken = sections.clone();
                broken[index] = (name, &invalid);
                assert!(
                    verify_sections(&elf_fixture(&broken), generic)
                        .unwrap_err()
                        .contains(name)
                );
            }
        }
        for end in 0..full.len() {
            assert!(verify_sections(&full[..end], generic).is_err());
        }
    }

    #[test]
    fn bare_program_names_are_resolved_through_path() {
        assert!(is_bare_name(Path::new("cargo")));
        assert!(!is_bare_name(Path::new("/usr/bin/cargo")));
        assert!(!is_bare_name(Path::new("./cargo")));
    }
}
