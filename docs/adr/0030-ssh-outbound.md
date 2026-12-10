# 0030: SSH outbound with pinned host keys

- Status: accepted
- Date: 2026-12-10
- Provenance: recovered from the uncommitted manifests and staged ADR in
  `.worktrees/ssh-outbound` (`feat/ssh-outbound`, base `e1237f4`).
  The original ADR is Git blob `5221a88367d36fe3f37e459c6ee79666a0ad777a`.
  The recovery branch starts at `9b1001b`.

## Context

The Phase 4 roadmap calls for an SSH outbound. An SSH server can read or
redirect forwarded traffic, so the client needs to verify the server before
sending credentials or a destination. Mihomo permits an empty host-key list.

## Decision

Use russh `=0.66.1` with `ring`, Ed25519, ECDSA, RSA SHA-2, OpenSSH key
decryption, and modern AES ciphers. Workspace Rust 1.89 is required by russh.
The same dependency parses and verifies keys in both configuration frontends.

Require OpenSSH public-key pins and compare key data during key exchange.
Limit negotiation to algorithms matching a pin and the operator's optional
allowlist. The `rsa` alias expands to both RSA SHA-2 algorithms. Credentials
and paths are omitted from diagnostics. The supported key formats and
configuration options are listed in the [configuration reference](../config.md#ssh-outbound).

Use the outbound dialer for the SSH endpoint. Open exactly one `direct-tcpip`
channel per connection and send the original target host and port. Apply
separate deadlines to dialing (including DNS), key exchange, authentication,
and channel open. Cap live and pending sessions per outbound at 32. A socket
shutdown guard ties the connection to the flow, including cancelled handshakes
and channel opens. UDP returns an explicit unsupported error.

## Consequences

A new flow pays the cost of a new SSH connection. Independent sessions keep
socket policy specific to each dial and isolate failed opens and cancellations.
The originator endpoint in the SSH channel request is the unspecified IPv4
address and port zero because the outbound API receives only the destination.
Operators must obtain the pins through a trusted channel.
