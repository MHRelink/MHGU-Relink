# MHGU hub servers

All hub / relay servers live here. The game-facing protocol is exactly the original Go
implementation; federation implementations share that base and differ only in MHGF.

| Directory | What |
|---|---|
| [`original/`](original/) | the original Go hub server (client protocol reference, no federation) |
| [`federated/go/`](federated/go/) | Go federation implementation (MHGF v3) |
| [`federated/python/`](federated/python/) | Python/asyncio federation implementation (MHGF v3) |
| [`federated/rust/`](federated/rust/) | Rust/tokio federation implementation (MHGF v3) |

- Federation wire format (current): [`../docs/FEDERATION.md`](../docs/FEDERATION.md)
- MHGF v3 design: [`../docs/FEDERATION-V3.md`](../docs/FEDERATION-V3.md)

The original client protocol never changes with the federation version: `MHGS`, `MHGR`,
LIST/HOST/JOIN/ATTACH, HUBS4, session codes, PRESENCE, TCP splice and UDP relay stay as in
`original/server.go`.
