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
- tests: local host/list/join, v3 TLS signed list, and a full federated join

## In progress

- `PEERS3` introductions and `-federation-auto`
- federated FIND, transitive direct UDP, cross-server punch
- presence/friends list and web/well-known page

## Build / test

```sh
cargo build --release
cargo test
./target/release/mhgu-hub -addr :39510 -identity mhgu-hub.identity
```

The original Go server remains the normative client-protocol implementation.
