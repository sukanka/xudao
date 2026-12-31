//! A table-scoped control-plane snapshot. Only deserialize identity and rule
//! handles, even when nft expands large anonymous prefix sets in expressions.

use std::io::{self, Read, Write};
use std::net::IpAddr;
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use serde::Deserialize;

use super::{
    Capture, DataPathError, NFT_PROGRAM, Routing, TABLE_NAME, TABLE_OWNER, is_missing_object,
};

pub(super) const TABLE_ARGS: &[&str] = &["-j", "-a", "-t", "list", "table", "inet", TABLE_NAME];
pub(super) const MAX_LISTING: usize = 16 * 1024 * 1024;
const LIST_TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Deserialize)]
pub(super) struct Table {
    family: String,
    name: String,
    pub handle: u64,
    comment: Option<String>,
    #[serde(default)]
    flags: Vec<String>,
}

impl Table {
    pub(super) fn is_xudao(&self) -> bool {
        self.family == "inet" && self.name == TABLE_NAME
    }

    pub(super) fn dormant(&self) -> bool {
        self.flags.iter().any(|flag| flag == "dormant")
    }

    pub fn routing(&self) -> Routing {
        match self
            .comment
            .as_deref()
            .and_then(|text| text.split_once(" routes="))
        {
            Some((_, "tun")) => Routing::Tun,
            Some((_, "manual")) => Routing::Manual { local_tcp: false },
            Some((_, "manual-local")) => Routing::Manual { local_tcp: true },
            _ => Routing::Hybrid,
        }
    }

    pub fn owner(&self) -> Option<(u32, &str)> {
        let record = self
            .comment
            .as_deref()?
            .strip_prefix(TABLE_OWNER)?
            .strip_prefix(" pid=")?;
        let (pid, tun) = record.split_once(" tun=")?;
        let tun = match tun.split_once(" routes=") {
            Some((name, "tun" | "manual" | "manual-local")) if !name.is_empty() => name,
            Some(_) => return None,
            None => tun,
        };
        if pid.starts_with(['+', '0'])
            || (!tun.is_empty() && crate::tun::validate_device_name(tun).is_err())
        {
            return None;
        }
        Some((pid.parse().ok()?, tun))
    }

    pub fn owned_by(&self, owner: &str, handle: Option<u64>) -> bool {
        self.comment.as_deref() == Some(owner) && handle.is_none_or(|id| id == self.handle)
    }
}

#[derive(Deserialize, PartialEq, Eq)]
pub(super) struct Rule {
    chain: String,
    handle: u64,
}

pub(super) struct Listing {
    pub table: Table,
    rules: Vec<Rule>,
}

impl Listing {
    pub fn parse(text: &str) -> Result<Self, DataPathError> {
        #[derive(Deserialize)]
        struct Dump {
            nftables: Vec<Entry>,
        }
        #[derive(Deserialize)]
        struct Entry {
            table: Option<Table>,
            rule: Option<Rule>,
        }
        let dump: Dump = serde_json::from_str(text)
            .map_err(|_| DataPathError::NftCapture("invalid nft table listing"))?;
        let mut table = None;
        let mut rules = Vec::new();
        for entry in dump.nftables {
            if let Some(item) = entry.table {
                if !item.is_xudao() || table.is_some() {
                    return Err(DataPathError::NftCapture("unexpected nft table identity"));
                }
                table = Some(item);
            }
            if let Some(rule) = entry.rule
                && matches!(
                    rule.chain.as_str(),
                    "prerouting"
                        | "output_nat"
                        | "dns_zone"
                        | "dns_guard"
                        | "output_udp"
                        | "output_filter"
                        | "input_udp"
                        | "postrouting_udp"
                        | "output_tcp"
                        | "input_tcp"
                        | "postrouting_tcp"
                        | "tcp_socket_owner"
                        | "stale_tcp"
                        | "strict_output"
                        | "strict_egress"
                        | "direct"
                )
            {
                rules.push(rule);
            }
        }
        // Only TCP socket delivery depends on the DIRECT loopback guard for
        // this snapshot. Preserve the legacy private-chain health policy.
        if !rules.iter().any(|rule| rule.chain == "output_tcp") {
            rules.retain(|rule| rule.chain != "direct");
        }
        Ok(Self {
            table: table.ok_or(DataPathError::NftCapture("missing nft table metadata"))?,
            rules,
        })
    }

    pub fn capture_rules(
        self,
        capture: Capture<'_>,
        output_filter: bool,
        strict_output: bool,
        tcp_socket: bool,
        stale_guard: bool,
    ) -> Result<Vec<Rule>, DataPathError> {
        let socket = match capture {
            #[cfg(feature = "ebpf")]
            Capture::Socket(_) => true,
            Capture::Tcp | Capture::Tun(_) => false,
        };
        let routing = self.table.routing();
        for (chain, required) in [
            ("prerouting", routing.auto_route()),
            (
                "output_nat",
                routing.auto_route() || routing.redirect_local(),
            ),
            (
                "output_udp",
                routing.auto_route() && !matches!(capture, Capture::Tcp),
            ),
            ("input_udp", socket),
            ("postrouting_udp", socket),
            ("output_filter", output_filter),
            ("strict_output", strict_output || !routing.auto_route()),
            ("strict_egress", strict_output || routing != Routing::Hybrid),
            ("output_tcp", tcp_socket),
            ("input_tcp", tcp_socket),
            ("postrouting_tcp", tcp_socket),
            ("tcp_socket_owner", tcp_socket),
            ("direct", tcp_socket),
            ("stale_tcp", stale_guard),
        ] {
            if required && !self.rules.iter().any(|rule| rule.chain == chain) {
                return Err(DataPathError::NftCapture(
                    "missing capture rules during setup",
                ));
            }
        }
        Ok(self.rules)
    }

    pub fn check_dormant(
        &self,
        owner: &str,
        handle: Option<u64>,
        rules: &[Rule],
    ) -> Result<(), DataPathError> {
        if !self.table.owned_by(owner, handle) {
            return Err(DataPathError::NftOwnership(
                "inet xudao changed during setup".into(),
            ));
        }
        if !self.table.dormant() || self.rules != rules {
            return Err(DataPathError::NftCapture(
                "dormant socket reservation changed",
            ));
        }
        Ok(())
    }

    pub fn check(
        &self,
        owner: &str,
        handle: Option<u64>,
        rules: &[Rule],
    ) -> Result<(), DataPathError> {
        if !self.table.owned_by(owner, handle) {
            return Err(DataPathError::NftCapture(
                "table ownership or handle changed",
            ));
        }
        if self.table.dormant() {
            return Err(DataPathError::NftCapture("table is dormant"));
        }
        // TC and local-output eBPF may insert jumps into the base chains.
        // Their private rules have an independent revalidation policy.
        if rules.iter().any(|rule| !self.rules.contains(rule)) {
            return Err(DataPathError::NftCapture(
                "capture chain or rule disappeared",
            ));
        }
        Ok(())
    }
}

pub(super) fn deadline() -> Instant {
    Instant::now() + LIST_TIMEOUT
}

pub(super) fn table_listing(deadline: Instant) -> Result<Option<String>, DataPathError> {
    match listing(NFT_PROGRAM, TABLE_ARGS, None, MAX_LISTING, deadline) {
        Ok(bytes) => String::from_utf8(bytes)
            .map(Some)
            .map_err(|_| DataPathError::NftCapture("invalid nft table encoding")),
        Err(DataPathError::CommandFailed { stderr, .. }) if is_missing_object(&stderr) => Ok(None),
        Err(error) => Err(error),
    }
}

// A terse table listing proves ownership and rule identity but omits set
// elements. Query only the small sets on which the current generation relies.
type SetElement = (u128, u128, Option<u64>);

pub(super) fn fake_ip_elements(
    name: &str,
    v6: bool,
    timed: bool,
    deadline: Instant,
) -> Result<Vec<SetElement>, DataPathError> {
    let bytes = listing(
        NFT_PROGRAM,
        &["-j", "list", "set", "inet", TABLE_NAME, name],
        None,
        64 * 1024,
        deadline,
    )?;
    let invalid = || DataPathError::NftCapture("invalid Fake-IP set listing");
    let data: serde_json::Value = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
    let set = data["nftables"]
        .as_array()
        .ok_or_else(invalid)?
        .iter()
        .filter_map(|entry| entry.get("set"))
        .find(|set| set["family"] == "inet" && set["table"] == TABLE_NAME && set["name"] == name)
        .ok_or_else(invalid)?;
    let addr = |value: &serde_json::Value| {
        value
            .as_str()
            .and_then(|ip| ip.parse::<IpAddr>().ok())
            .filter(|ip| ip.is_ipv6() == v6)
            .ok_or_else(invalid)
    };
    let mut elements = Vec::new();
    if let Some(values) = set.get("elem") {
        for value in values.as_array().ok_or_else(invalid)? {
            let (value, expires) = if timed {
                let entry = &value["elem"];
                (
                    &entry["val"],
                    Some(entry["expires"].as_u64().ok_or_else(invalid)?),
                )
            } else {
                (value, None)
            };
            let (start, end) = if let Some(prefix) = value.get("prefix") {
                let prefix_len = u8::try_from(prefix["len"].as_u64().ok_or_else(invalid)?)
                    .map_err(|_| invalid())?;
                let net =
                    ipnet::IpNet::new(addr(&prefix["addr"])?, prefix_len).map_err(|_| invalid())?;
                (net.network(), net.broadcast())
            } else if let Some(range) = value.get("range") {
                (addr(&range[0])?, addr(&range[1])?)
            } else {
                let ip = addr(value)?;
                (ip, ip)
            };
            elements.push((
                super::fake_ip::bits(start),
                super::fake_ip::bits(end),
                expires,
            ));
        }
    }
    Ok(elements)
}

pub(super) fn listing(
    program: &'static str,
    args: &[&str],
    batch: Option<&str>,
    limit: usize,
    deadline: Instant,
) -> Result<Vec<u8>, DataPathError> {
    run_listing(Command::new(program), program, args, batch, limit, deadline)
}

// A standalone status command may be run with elevated privileges in a user's
// shell. Keep its executable search and child environment independent of it.
pub(super) fn inspect(
    program: &'static str,
    args: &[&str],
    limit: usize,
    deadline: Instant,
) -> Result<Vec<u8>, DataPathError> {
    let mut command = Command::new(program);
    command
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin");
    run_listing(command, program, args, None, limit, deadline)
}

fn run_listing(
    mut command: Command,
    program: &'static str,
    args: &[&str],
    batch: Option<&str>,
    limit: usize,
    deadline: Instant,
) -> Result<Vec<u8>, DataPathError> {
    let command_error = |source| DataPathError::Command {
        program,
        args: args.join(" "),
        source,
    };
    if Instant::now() >= deadline {
        return Err(command_error(io::ErrorKind::TimedOut.into()));
    }
    let mut child = command
        .args(args)
        .env("LC_ALL", "C")
        .stdin(if batch.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(command_error)?;
    let output = read_listing(&mut child, batch, limit, deadline).map_err(|source| {
        let _ = child.kill();
        let _ = child.wait();
        command_error(source)
    })?;
    if !output.status.success() {
        return Err(DataPathError::CommandFailed {
            program,
            args: args.join(" "),
            stderr: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
        });
    }
    Ok(output.stdout)
}

// Startup, the blocking health worker and synchronous Drop share this bound.
// Drain both pipes so a warning (e.g. nft_compat) cannot stall the listing.
fn read_listing(
    child: &mut Child,
    batch: Option<&str>,
    limit: usize,
    deadline: Instant,
) -> io::Result<Output> {
    if let Some(batch) = batch {
        // At most four fixed ip queries fit in an empty pipe. Close it before reading.
        child
            .stdin
            .take()
            .ok_or_else(|| io::Error::other("missing stdin"))?
            .write_all(batch.as_bytes())?;
    }
    let mut out = child
        .stdout
        .take()
        .ok_or_else(|| io::Error::other("missing stdout"))?;
    let mut err = child
        .stderr
        .take()
        .ok_or_else(|| io::Error::other("missing stderr"))?;
    rustix::io::ioctl_fionbio(&out, true)?;
    rustix::io::ioctl_fionbio(&err, true)?;
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    while Instant::now() < deadline {
        let before = stdout.len() + stderr.len();
        let out_done = drain(&mut out, &mut stdout, limit)?;
        let err_done = drain(&mut err, &mut stderr, 16 * 1024)?;
        if out_done
            && err_done
            && let Some(status) = child.try_wait()?
        {
            return Ok(Output {
                status,
                stdout,
                stderr,
            });
        }
        if stdout.len() + stderr.len() == before {
            std::thread::sleep(Duration::from_millis(2));
        }
    }
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        "capture listing timed out",
    ))
}

fn drain(pipe: &mut impl Read, bytes: &mut Vec<u8>, limit: usize) -> io::Result<bool> {
    match pipe
        .take((limit + 1 - bytes.len()) as u64)
        .read_to_end(bytes)
    {
        Ok(_) if bytes.len() > limit => Err(io::Error::other("capture listing exceeds size limit")),
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(false),
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    const OWNER: &str = "xudao-datapath pid=23 tun=xu0";

    fn hybrid() -> Capture<'static> {
        Capture::Tun(super::super::UdpCapture {
            device: "xu0",
            ipv6: true,
            dns_targets: Default::default(),
            route_exclude: &[],
        })
    }

    fn listing() -> Value {
        json!({"nftables": [
            {"metainfo": {"json_schema_version": 1}},
            {"table": {"family": "inet", "name": "xudao", "handle": 17, "comment": OWNER}},
            {"chain": {"name": "prerouting", "hook": "prerouting", "comment": OWNER}},
            {"rule": {"chain": "prerouting", "handle": 10, "expr": [{"tproxy": {"port":7893}}]}},
            {"rule": {"chain": "output_nat", "handle": 11, "comment": "xudao local tcp redirect"}},
            {"rule": {"chain": "output_udp", "handle": 12}},
        ]})
    }

    fn parse(json: &Value) -> Listing {
        Listing::parse(&json.to_string()).expect("nft listing")
    }

    #[test]
    fn only_the_table_record_proves_ownership() {
        let mut json = listing();
        assert_eq!(parse(&json).table.owner(), Some((23, "xu0")));
        json["nftables"][4]["rule"]["comment"] = json!(OWNER);
        for comment in [
            Value::Null,
            json!("xudao-datapath pid=+23 tun=xu0"),
            json!("xudao-datapath pid=23 tun=xu0 extra"),
        ] {
            json["nftables"][1]["table"]["comment"] = comment;
            let table = parse(&json).table;
            assert_eq!(table.owner(), None);
            assert!(!table.owned_by(OWNER, Some(17)));
        }
        json["nftables"][1]["table"]["comment"] = json!("xudao-datapath pid=23 tun=");
        assert_eq!(parse(&json).table.owner(), Some((23, "")));
        json["nftables"][1]["table"]["family"] = json!("ip");
        assert!(Listing::parse(&json.to_string()).is_err());
        assert!(Listing::parse(r#"{"nftables":[]}"#).is_err());
    }

    #[test]
    fn a_replacement_or_dormant_table_loses_capture() {
        let mut json = listing();
        let rules = parse(&json)
            .capture_rules(hybrid(), false, false, false, false)
            .expect("rules");
        assert!(parse(&json).check(OWNER, Some(18), &rules).is_err());
        assert!(!parse(&json).table.owned_by(OWNER, Some(18)));
        json["nftables"][1]["table"]["flags"] = json!(["dormant"]);
        let dormant = parse(&json);
        assert!(dormant.check(OWNER, Some(17), &rules).is_err());
        assert!(
            dormant.table.owned_by(OWNER, Some(17)),
            "still ours to remove"
        );
    }

    #[test]
    fn extra_ebpf_rules_are_valid_but_cannot_mask_flushed_capture() {
        let mut json = listing();
        let rules = parse(&json)
            .capture_rules(hybrid(), false, false, false, false)
            .expect("hybrid");
        let entries = json["nftables"].as_array_mut().expect("entries");
        entries.extend([
            json!({"rule": {"chain": "prerouting", "handle": 20, "comment": "xudao eBPF direct"}}),
            json!({"rule": {"chain": "output_nat", "handle": 21, "comment": "xudao local tcp direct v4"}}),
            json!({"rule": {"chain": "local_tcp_direct", "handle": 22, "expr": [{"xt": {"name": "bpf"}}]}}),
        ]);
        parse(&json)
            .check(OWNER, Some(17), &rules)
            .expect("accelerated");
        for rule in &rules {
            let mut flushed = json.clone();
            flushed["nftables"]
                .as_array_mut()
                .expect("entries")
                .retain(|entry| entry["rule"]["handle"] != rule.handle);
            assert!(parse(&flushed).check(OWNER, Some(17), &rules).is_err());
        }
    }

    #[test]
    fn standalone_does_not_require_udp_or_quic_filter() {
        let mut json = listing();
        json["nftables"].as_array_mut().expect("entries").pop();
        assert!(
            parse(&json)
                .capture_rules(Capture::Tcp, false, false, false, false)
                .is_ok()
        );
        assert!(
            parse(&json)
                .capture_rules(hybrid(), false, false, false, false)
                .is_err()
        );
        assert!(
            parse(&json)
                .capture_rules(Capture::Tcp, false, false, false, true)
                .is_err()
        );
        assert!(
            parse(&json)
                .capture_rules(Capture::Tcp, true, false, false, false)
                .is_err()
        );
    }

    #[test]
    fn oversized_output_stops_at_the_limit_plus_one() {
        let mut bytes = Vec::new();
        assert!(drain(&mut &b"123456789"[..], &mut bytes, 4).is_err());
        assert_eq!(bytes, b"12345");
    }
}
