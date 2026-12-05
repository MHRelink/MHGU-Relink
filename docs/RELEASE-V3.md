# MHGF v3 release notes

## v3.1.0 — Rust operations parity and seed fixes

**Protocol version:** MHGF v3  
**Tag:** `v3.1.0`

- Rust now matches Go/Python operations: web UI, `/api/hubs`, `/.well-known/mhgu-federation`,
  `/admin`, `/admin/log`, `/admin/approve`, optional `-web-dir`, `-web-token`.
- Rust LAN discovery: signed `MHGFDISC` beacons on UDP 39513, candidates require approval.
- Rust `-federation-state` persists approvals/interfaces with Go/Python state files.
- Rust HELLO3 now advertises game and control endpoints; `-federation-auto` learns inbound
  members, so a Rust seed works with zero pre-configuration.
- PEERS3 wire format aligned across all three servers: PeerAd carries the 32-byte public key,
  the signed envelope has no body-length prefix, and Go accepts both request types 55 and 62.
- Fixes found by the seed-propagation test:
  - Go returned `ERR_BAD_REQ` to Python/Rust `T_FED_PEERS3`, so a Go seed never introduced
    peers; Go now accepts 55 and 62.
  - Rust emitted a non-canonical PeerAd/envelope and was skipped by Python; both formats
    now match Go/Python.

Verified topologies with stable identities:

| Seed | Members | Result |
|---|---|---|
| Go | Python A, Python C | A and C discover each other; both directions host/list/join with TCP + UDP |
| Python | Rust A, Python C | Rust A learns C; both directions host/list/join |
| Rust | Python A, Python C | Rust learns both inbound; A learns C; both directions host/list/join |
| Go | Rust A, Python C | Rust A learns C; both directions host/list/join |

Test suites: Go 37 (`go test -race`), Python 33 (`unittest`), Rust 18 (`cargo test`).

---

## v3.0.0 — first v3 release

**Protocol version:** MHGF v3  
**Tag:** `v3.0.0`  
**Servers:** `server/federated/go`, `server/federated/python`, `server/federated/rust`

## Highlights

- **TLS 1.3 control plane** on `-control-addr` (default `:39514`).
  Ed25519 identity is still proven by the MHGF handshake; TLS provides confidentiality.
- **HELLO3 / CHALLENGE3 / AUTH3** with the `MHGU federation auth v3` transcript.
- **Origin-signed hub advertisements** (`HUBS3` / `HUBS_EXT3`): id, public key, room,
  hub, link protocol, code, NetworkInfo, issued_at, signature. Middle servers forward
  the signature unchanged.
- **Signed PEERS3 introductions** with game/control endpoints and a 30 s gossip loop.
- **`-federation-auto`** adds introduced peers and identities up to
  `-federation-auto-max` and persists them; a zero-config seed learns inbound members
  from HELLO3 endpoints.
- **Cross-server direct UDP**, including transitive `A→B→C` chains via
  `PUNCH_ASK_EXT` / `PUNCH_ADDR_EXT`; relay remains the fallback.
- **v1 removed**; v2 is accepted only with `-federation-min-version 2` and is marked
  `degraded` in logs/admin/API.

## Compatibility

| Peer | v3 default | `-federation-min-version 2` |
|---|---|---|
| v3 | ✅ TLS control + signed ads | ✅ |
| v2 | ❌ `ERR_VERSION` | ✅ plaintext, unsigned ads, degraded |
| v1 | ❌ | ❌ |

The game-facing protocol is unchanged from `server/original`: `MHGS`, `MHGR`,
LIST/HOST/JOIN/ATTACH, HUBS4, session codes, PRESENCE, TCP splice, UDP relay.

## Upgrade

1. Upgrade all servers to this release.
2. Open the control port (`39514/tcp` by default) in the firewall.
3. During a mixed rollout set `-federation-min-version 2` on upgraded servers.
4. When every peer is v3, remove the flag and `-federation-token`.
5. Optionally enable `-federation-auto` with one seed per server and keep
   `-federation-auto-max` bounded.

## Security notes

- TLS covers the control plane only. Game links still need WireGuard/VPN or an
  external tunnel.
- Self-signed certificates are not a PKI; identity comes from Ed25519 handshakes.
- Signed ads prevent tampering by intermediate servers, not denial of service.
- Auto mesh is transitive trust: enable only inside a trusted federation.

## Implementations

| Directory | Language | Status |
|---|---|---|
| `server/federated/go` | Go | v3 complete |
| `server/federated/python` | Python 3.10+ / asyncio | v3 complete |
| `server/federated/rust` | Rust / tokio | v3.1 complete (web/admin/LAN included) |

Interoperability was verified live: Go↔Python, Go↔Rust and Python↔Rust all
complete v3 LIST/JOIN and cross-server direct UDP; three-way run passed before tagging.
