# xudao

English | [简体中文](README.zh-CN.md)

xudao is a high-performance transparent proxy for Linux and Android, written in
Rust.

**Status: early bootstrap.** The userspace proxy pipeline works; transparent
datapaths, DNS server, proxy groups, the control API, and the Android app are
still under development.

## What works

- Native TOML configuration and a mihomo-compatible YAML frontend for the
  documented subset.
- Mixed inbound listener with SOCKS5 `CONNECT` and HTTP `CONNECT`.
- Outbounds: `DIRECT`, `REJECT`, SOCKS5, HTTP, Shadowsocks (AEAD and 2022), Trojan
  (TLS), and VLESS (TCP/TLS).
- Rules: `DOMAIN`, `DOMAIN-SUFFIX`, `DOMAIN-KEYWORD`, `IP-CIDR`, `DST-PORT`,
  `NETWORK`, and `MATCH`.
- Structured logging, configuration validation, and end-to-end tests for the
  SOCKS5/HTTP direct path.

## Not implemented yet

- TUN, TPROXY, and eBPF datapaths.
- DNS server, fake-IP, and sniffing.
- Proxy groups, subscriptions, and GEO data.
- VMess, Hysteria2, TUIC, Reality/uTLS, and multiplexed transports.
- Android `VpnService` integration.
- Hot reload and the Clash-compatible control API.

## Build

```sh
cargo build --workspace
cargo test --workspace
```

## Run

```sh
cargo run -p xudao -- run --config examples/minimal.toml
```

Validate a configuration without starting listeners:

```sh
cargo run -p xudao -- check --config examples/minimal.yaml
```

The example listens on `127.0.0.1:7890` and allows both SOCKS5 and HTTP CONNECT:

```sh
curl --socks5-hostname 127.0.0.1:7890 https://example.com
curl --proxy http://127.0.0.1:7890 https://example.com
```

The inbound has no authentication and binds to loopback. Do not expose it to an
untrusted network.

## Configuration

- `examples/minimal.toml` uses the native TOML format.
- `examples/minimal.yaml` uses the mihomo-compatible YAML frontend.
- Schema and compatibility notes: [`docs/config.md`](docs/config.md).

## Documentation

- [Architecture](docs/architecture.md)
- [Engineering](docs/engineering.md)
- [Configuration](docs/config.md)
- [Internationalization](docs/i18n.md)
- [Licensing](docs/licensing.md)

## License

GPL-3.0-only. See [`LICENSE`](LICENSE).
