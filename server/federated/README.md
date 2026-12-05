# Federated hub servers

The same MHGF federation protocol implemented three times, next to the original Go server:

| Directory | Language | State |
|---|---|---|
| [`go/`](go/) | Go | MHGF v2 (cross-server direct UDP, transitive direct, auto mesh) |
| [`python/`](python/) | Python 3.10+ / asyncio | MHGF v2 (same feature set) |
| [`rust/`](rust/) | Rust / tokio | rewritten from Go/Python, targets **MHGF v3** first |

Shared documents:

- [`../../docs/FEDERATION.md`](../../docs/FEDERATION.md) — current v2 wire format
- [`../../docs/FEDERATION-V3.md`](../../docs/FEDERATION-V3.md) — v3 design (TLS control
  plane, signed advertisements, v3-only default)

All implementations keep the game-facing protocol identical to
[`../original/`](../original/).
