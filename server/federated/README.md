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

The whole directory is distributed under the GNU General Public License, version
3 only (`GPL-3.0-only`), not MIT: see [`LICENSE`](LICENSE) and
[`NOTICE.md`](NOTICE.md). These servers are based on the original hub server in
[`../original/`](../original/), Copyright (c) 2026 Rokk, and the MIT notice
required for that code is kept in [`LICENSE-MIT`](LICENSE-MIT) as attribution.
The original server and the rest of MHGU Recomp stay MIT.
