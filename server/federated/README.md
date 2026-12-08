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

## Five games on one port

Every implementation accepts Monster Hunter Generations Ultimate, Monster Hunter
XX, Monster Hunter Rise, MH3U (3G) and MH4U (4G) on the same game port, and tells
them apart by the lobby and link protocols in the request header:

| Game | Lobby protocol | Link protocol | List answer |
|---|---|---|---|
| MHGU 1.4.0 | 1 (24-byte header) | 3 / 4 | HUBS4 (link protocol 4 and later) |
| MHXX 1.5.1 | 2 (40-byte header, 16-byte port id) | 0x5802 | HUBS (the old form) |
| MH Rise | 1 (24-byte header) | 0x5201 / 0x5202 | HUBS (the old form) |
| MH3U (3G) | 1 (24-byte header) | 0x3501 / 0x3502 (USA / Europe) | HUBS (the old form) |
| MH4U (4G) | 1 (24-byte header) | 0x3401 / 0x3402 (USA / Europe) | HUBS (the old form) |

Hubs of each game and region are kept in their own link-protocol groups, so none
appears in another's list. MH Rise hosts and searches under both of its link
protocols itself; the server needs no pool for them. The MHXX, MH Rise, MH3U and MH4U protocol details were checked against
[SDK1175/MHXXRecomp](https://github.com/SDK1175/MHXXRecomp) (MIT),
[MHRelink/MHRise-Relink](https://github.com/MHRelink/MHRise-Relink),
[MHRelink/MH3G-Relink](https://github.com/MHRelink/MH3G-Relink) and
[MHRelink/MH4G-Relink](https://github.com/MHRelink/MH4G-Relink) (GPL-3.0); no
code from them is used here — see [`NOTICE.md`](NOTICE.md).

## License

The whole directory is distributed under the GNU General Public License, version
3 only (`GPL-3.0-only`), not MIT: see [`LICENSE`](LICENSE) and
[`NOTICE.md`](NOTICE.md). These servers are based on the original hub server in
[`../original/`](../original/), Copyright (c) 2026 Rokk, and the MIT notice
required for that code is kept in [`LICENSE-MIT`](LICENSE-MIT) as attribution.
The original server and the rest of MHGU Recomp stay MIT.
