# MHGU hub server — Rust (MHGF v3)

A from-scratch Rust rewrite based on the Go/Python servers. The game-facing protocol is the
same as [`../../original/`](../../original/); the federation layer targets **MHGF v3**.

## Implemented

- async tokio hub server: LIST / HOST / JOIN / ATTACH / UPDATE / PING, HUBS4, FIND
- TCP splice and UDP relay with `MHGQ`/`MHGP` local hole punching
- Ed25519 identity, control-frame codec, MHGS header parsing, room/friend helpers
- **MHGF v3 control port**: TLS 1.3, HELLO3/CHALLENGE3/AUTH3, signed `HUBS3` LIST
- **v3 origin-signed HubAd** encode/decode/verify with timestamp window and tests
- remote signed hubs merged into the local list
- **federated JOIN proxy** over a plaintext v3 game connection: remote hub alias,
  INCOMING/ATTACH/SPLICED, TCP splice and UDP prefix bridge
- federated FIND: local code first, then signed `HUBS3` from peers
- signed `PEERS3` introductions and `-federation-auto` automatic peer/mesh join
- **cross-server direct UDP**: `PUNCH_ASK`/`PUNCH_ADDR` over TLS control, with `_EXT` hop
  budgets for transitive chains; the origin pair id is reused on every leg and the relay
  bridge stays as fallback
- **transitive federation**: `HUBS_EXT3` `LIST_EXT`/`FIND_EXT` and `JOIN_EXT`
- **JOIN by session code across servers**: the code is proxied with `has_code`
- **presence/friends**: game `PRESENCE`/`FRIENDS` plus a duplex `FED_PRESENCE_EXT` stream
  (snapshot, updates, 20s heartbeat, TTL tombstones) merged into local answers
- tests: local host/list/join, v3 TLS signed list, federated join, JOIN by code, direct and
  transitive punch, and cross-server presence with expiry

## Flags

```
-addr :39510 -control :39514 -identity FILE
-federate ADDR,ID[,NAME] -federation-allow ID -federation-auto
-federation-transitive N   advertise/join/punch up to N extra hops (default 0)
-federation-presence on|off
-advertise HOST:PORT
```

## Not implemented

- web UI, `/api/hubs` and `/.well-known/mhgu-federation` (out of scope for this release)
- plain (non-extended) v2 presence streams; v3 `FED_PRESENCE_EXT` only
- auto-adding inbound peers from HELLO3 for zero-config transitive chains (configure the
  middle server with the joining peer's id, as the tests do)
