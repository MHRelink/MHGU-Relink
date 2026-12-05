# Federated hub servers

The same MHGF federation protocol implemented three times, next to the original Go server:

| Directory | Language | State |
|---|---|---|
| [`go/`](go/) | Go | **MHGF v3** (TLS control, signed ads, PEERS3, direct/punch, auto mesh) |
| [`python/`](python/) | Python 3.10+ / asyncio | **MHGF v3** (same feature set) |
| [`rust/`](rust/) | Rust / tokio | MHGF v3 core + TLS control, signed LIST/FIND, federated JOIN, PEERS3 |

Shared documents:

- [`../../docs/FEDERATION.md`](../../docs/FEDERATION.md) — current v2 wire format
- [`../../docs/FEDERATION-V3.md`](../../docs/FEDERATION-V3.md) — v3 design (TLS control
  plane, signed advertisements, v3-only default)

All implementations keep the game-facing protocol identical to
[`../original/`](../original/).
