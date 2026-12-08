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

## Both games on one port

Every implementation accepts Monster Hunter Generations Ultimate and Monster
Hunter XX on the same game port, and tells them apart by the lobby protocol in
the request header:

| Game | Lobby protocol | Link protocol | List answer |
|---|---|---|---|
| MHGU 1.4.0 | 1 (24-byte header) | 3 / 4 | HUBS4 (link protocol 4 and later) |
| MHXX 1.5.1 | 2 (40-byte header, 16-byte port id) | 0x5802 | HUBS (the old form) |

Hubs of the two games are kept in separate link-protocol groups, so neither
appears in the other's list. The MHXX protocol details were checked against
[SDK1175/MHXXRecomp](https://github.com/SDK1175/MHXXRecomp) (MIT); no code from
it is used here — see [`NOTICE.md`](NOTICE.md).

## License

The whole directory is distributed under the GNU General Public License, version
3 only (`GPL-3.0-only`), not MIT: see [`LICENSE`](LICENSE) and
[`NOTICE.md`](NOTICE.md). These servers are based on the original hub server in
[`../original/`](../original/), Copyright (c) 2026 Rokk, and the MIT notice
required for that code is kept in [`LICENSE-MIT`](LICENSE-MIT) as attribution.
The original server and the rest of MHGU Recomp stay MIT.
