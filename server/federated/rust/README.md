# MHGU hub server — Rust (MHGF v3)

This directory is a from-scratch Rust rewrite based on the Go/Python implementations.
It targets **MHGF v3** first: TLS 1.3 control plane, Ed25519 identities, origin-signed hub
advertisements, `PEERS3` introductions, cross-server direct UDP (including transitive
chains) and automatic mesh membership. The game-facing protocol is the same as
[`../../original/`](../../original/).

The old `mhgu-hub/` tree was removed; this implementation is the only Rust server.

> Implementation is in progress. See the module layout and `docs/FEDERATION-V3.md`.
