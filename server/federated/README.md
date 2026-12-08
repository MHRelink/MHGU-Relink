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

## Three games on one port

Every implementation accepts Monster Hunter Generations Ultimate, Monster Hunter
XX and Monster Hunter Rise on the same game port, and tells them apart by the
lobby and link protocols in the request header:

| Game | Lobby protocol | Link protocol | List answer |
|---|---|---|---|
| MHGU 1.4.0 | 1 (24-byte header) | 3 / 4 | HUBS4 (link protocol 4 and later) |
| MHXX 1.5.1 | 2 (40-byte header, 16-byte port id) | 0x5802 | HUBS (the old form) |
| MH Rise | 1 (24-byte header) | 0x5201 / 0x5202 | HUBS (the old form) |

Hubs of each game are kept in their own link-protocol groups, so none appears in
another game's list. MH Rise hosts and searches under both of its link protocols
itself; the server needs no pool for them. The MHXX and MH Rise protocol details were checked against
[SDK1175/MHXXRecomp](https://github.com/SDK1175/MHXXRecomp) (MIT) and
[MHRelink/MHRise-Relink](https://github.com/MHRelink/MHRise-Relink) (GPL-3.0);
no code from either is used here — see [`NOTICE.md`](NOTICE.md).

## License

The whole directory is distributed under the GNU General Public License, version
3 only (`GPL-3.0-only`), not MIT: see [`LICENSE`](LICENSE) and
[`NOTICE.md`](NOTICE.md). These servers are based on the original hub server in
[`../original/`](../original/), Copyright (c) 2026 Rokk, and the MIT notice
required for that code is kept in [`LICENSE-MIT`](LICENSE-MIT) as attribution.
The original server and the rest of MHGU Recomp stay MIT.
