# Licensing

Status: project license is **GPL-3.0-only**. The full text is in `LICENSE`.

## 1. Project license

- Source is licensed under GPL-3.0-only.
- Do not relicense, dual-license, or add an alternative license without owner
  approval and an ADR.
- Keep `LICENSE` and third-party notices with distributions.
- Source distributions must include the corresponding source and build scripts.
- New files may carry `SPDX-License-Identifier: GPL-3.0-only`; this is encouraged
  but not a substitute for `LICENSE`.

## 2. Reference projects

| Project  | License      | Policy                                                                                      |
| -------- | ------------ | ------------------------------------------------------------------------------------------- |
| mihomo   | GPL-3.0      | Behavioral reference; code may be adapted only with attribution and full GPL-3.0 compliance |
| sing-box | GPL-3.0      | Same as mihomo                                                                              |
| dae      | AGPL-3.0     | Behavioral reference only; do not copy code unless the project relicenses to AGPL-3.0       |
| lwIP     | BSD-3-Clause | Vendored C dependency; retain copyright and license notice                                  |
| gVisor   | Apache-2.0   | Evaluation candidate; retain notices if used                                                |
| smoltcp  | 0BSD         | Bring-up/test dependency; verify version license before use                                 |

Protocol behavior and wire formats are facts, not copyrightable expression.
Implement from public specifications and RFCs. When an algorithm or quirk comes
from a reference implementation, document the source without copying prose.

## 3. Dependency policy

`cargo-deny` is the source of truth; the machine-readable policy is
`deny.toml` at the repository root. The allowlist should include at least:

- GPL-3.0-only, GPL-3.0-or-later;
- LGPL-3.0-only, LGPL-3.0-or-later;
- Apache-2.0, MIT, BSD-2-Clause, BSD-3-Clause, ISC, 0BSD;
- MPL-2.0 with review;
- Unicode-3.0, CDLA-Permissive-2.0 (the `webpki-roots` CA bundle), and similar
  data licenses with review.

Rejected by default:

- AGPL-3.0 (would impose network-source obligations);
- GPL-2.0-only (incompatible with GPL-3.0-only);
- SSPL, Commons Clause, and other non-free or field-of-use restrictions;
- unknown or missing licenses.

If a dependency's license is unclear, do not add it. Ask for an ADR.

VLESS uses the pinned crates.io release of `shaped-rustls`. Hysteria2 uses a
private path dependency on the reviewed `rsteria2` source in this repository.
Its MIT verifier hook is required for pinned QUIC handshakes. The source
inventory records the release archive checksum, upstream revision, local
changes and license texts for vendored and adapted code. [Third-party inventory](../third_party/README.md) · [TLS dependency decision](adr/0036-vless-reality-client.md)

## 4. Vendored and generated code

- Vendor only what is necessary; pin the version and record the upstream commit.
- Keep upstream license files under `third_party/<name>/`.
- Patch files must be documented and remain under the upstream license.
- Generated protocol tables and geo data must record their source and license.
- Do not commit large geo databases to Git; download or package them separately.

## 5. Attribution

- Maintain a `NOTICE` or `third_party/README.md` listing vendored projects,
  versions, licenses, and modifications.
- Preserve copyright headers in adapted files.
- Do not remove license notices from dependencies.

## 6. Compliance checks

- `cargo deny check` runs in CI using `deny.toml`; it checks advisories,
  licenses, bans, and sources for the complete graph, including optional eBPF
  dependencies.
- `cargo audit` runs as a separate CI job and fails on vulnerabilities.
  Unmaintained-crate warnings are reported but do not fail the job.
- Release artifacts include `LICENSE` and third-party notices.
- Container images and Android APKs include the license texts in an accessible
  location.
- The web dashboard is a separate distribution; verify its asset licenses before
  bundling.
