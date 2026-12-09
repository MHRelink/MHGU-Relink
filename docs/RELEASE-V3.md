# MHGF v3 release notes

## v3.2.0 — five games on one port, load guards

**Protocol version:** MHGF v3  
**Tag:** `v3.2.0`  
**Servers:** `server/federated/go`, `server/federated/python`, `server/federated/rust`

- One port serves **MHGU, MHXX, MH Rise, MH3U and MH4U**: lobby protocol 1/2, link protocols
  3/4, 0x5802, 0x5201/0x5202 and 0x3401/0x3402/0x3501/0x3502; each game and region keeps its
  own group, so no list mixes them.
- **Load guards:** per-room singleflight refresh with a 5 s cache, a client search waits at
  most 250 ms, at most 16 federation queries in flight, and at most 8 peers per extension hop
  (transitive fallback only, full-mesh direct links are unaffected).
- **Query id:** `LIST_EXT` / `FIND_EXT` carry an optional 8-byte id with a 10 s seen set, so a
  full mesh does not fan one query out along several paths. Older peers ignore the field.
- **Kept connections:** one control connection per peer (60 s idle, TCP_NODELAY), and the server
  keeps it open between list/find/ext/peer requests instead of closing after one.
- **Control-port fallback:** a peer whose control port is closed is remembered for 5 minutes and
  the control dial is capped at 700 ms, so HELLO3 on the game port costs one round trip.
- **Python and Rust at parity:** async refresh / 5 s cache + singleflight, query id, kept
  control connections.

Measured between two hosts 29 ms apart: a federated list 145 ms → 31 ms one way and 81 ms →
41 ms the other (TCP_NODELAY); a third peer still on an older build that closes after one
request answers 140 ms / 21 ms until it is upgraded.

Tests: full Go suite, Python 36, Rust suite.

---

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
