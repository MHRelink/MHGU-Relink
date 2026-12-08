# Federated hub servers

The same MHGF federation protocol implemented three times, next to the original Go server:

| Directory | Language | State |
|---|---|---|
| [`go/`](go/) | Go | **MHGF v3** (TLS control, signed ads, PEERS3, direct/punch, auto mesh) |
| [`python/`](python/) | Python 3.10+ / asyncio | **MHGF v3** (same feature set) |
| [`rust/`](rust/) | Rust / tokio | **MHGF v3** (same feature set, web/admin/LAN included) |

Shared documents:

- [`../../docs/FEDERATION.md`](../../docs/FEDERATION.md) — current MHGF v3 wire format
- [`../../docs/FEDERATION-V3.md`](../../docs/FEDERATION-V3.md) — v3 design and migration checklist

All implementations keep the game-facing protocol identical to
[`../original/`](../original/).

## License

The servers in this directory are licensed under the GNU General Public License,
version 3 only (`GPL-3.0-only`), not MIT: see [`LICENSE`](LICENSE) and
[`NOTICE.md`](NOTICE.md). They were MIT until 2026-12-08; the original server in
[`../original/`](../original/) and the rest of MHGU Recomp stay MIT. All three
implementations follow the original Go server, so the MIT notice covers the parts
of `go/`, `python/` and `rust/` taken from or modelled on it; it is kept in
[`LICENSE-MIT`](LICENSE-MIT) and repeated in the source headers.
