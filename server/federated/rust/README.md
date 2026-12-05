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
- **zero-config seed**: HELLO3 carries game/control endpoints, so `-federation-auto` learns
  inbound members without pre-configuring their ids or addresses
- **web/admin**: `/api/hubs`, `/.well-known/mhgu-federation`, `/admin`, `/admin/log`,
  `/admin/approve`, optional `-web-dir` static files
- **LAN discovery**: signed `MHGFDISC` beacons on UDP 39513; candidates need approval
- **persistent approvals**: `-federation-state` stores allow/peer entries shared with Go/Python
- tests: local host/list/join, v3 TLS signed list, federated join, JOIN by code, direct and
  transitive punch, cross-server presence, web/admin, LAN beacon and approvals

## Flags

```
-addr :39510 -control :39514 -identity FILE
-federate ADDR,ID[,NAME] -federation-allow ID -federation-auto
-federation-auto-max N     introduced-peer limit (default 64)
-federation-transitive N   advertise/join/punch up to N extra hops (default 0)
-federation-presence on|off
-advertise HOST:PORT
-web :39511 -web-token TOKEN -web-dir DIR
-discover-lan
-federation-state FILE      persisted allow/peer approvals (default mhgu-hub.federation)
```

`-federation-auto` is transitive trust: enable it only inside a trusted federation.

## Not implemented

- plain (non-extended) v2 presence streams; v3 `FED_PRESENCE_EXT` only
- v2 fallback is not offered: this server is v3-only, like Go/Python defaults
- `-federate` takes `ADDR,ID[,NAME]`, not a well-known URL; the control port is derived
  from the game host (`:39514`) or can be supplied by persisted peer state
