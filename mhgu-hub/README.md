# mhgu-hub — MHGU Local Play hub server

A from-scratch Rust hub server for **Monster Hunter Generations Ultimate** Local Play over the internet,
wire-compatible with [MHGU Recomp](https://github.com/morerokk/MHGURecomp). It speaks the game's own hub protocol
(`HUBS`/`HUBS4`, join codes, TCP + UDP relay), so unmodified clients can list, host and join rooms through it.

This is an independent Rust implementation: it lives next to (not on top of) the original Go server in
[`../server`](../server), and adds hub federation on top of the same wire protocol.

It also implements **hub federation (MHGF v2)**: several `mhgu-hub` instances can share rooms with each other over
Ed25519 identities, so players still connect only to their own server. The wire protocol is specified in
[`../docs/FEDERATION.md`](../docs/FEDERATION.md); the Go implementation in
[`../server-federated`](../server-federated) and the Python implementation in
[`../server-federated-py`](../server-federated-py) speak the same protocol (v1/v2, LIST/FIND/JOIN, UDP, presence,
transitive advertisements), and the two implementations are tested against each other. A shorter Rust-focused
summary is in [`docs/FEDERATION.md`](docs/FEDERATION.md).

## Layout

| Path | What |
|---|---|
| `crates/mhgu-hub` | the server binary and library (`mhgu-hub`) |
| `crates/mhgu-hub/src/server.rs` | TCP/UDP hub protocol, relay, room state |
| `crates/mhgu-hub/src/federation.rs` | peer list/find/join, transitive advertisements, presence sync |
| `crates/mhgu-hub/src/web.rs` | admin/list web page and `/.well-known/mhgu-federation` |
| `crates/mhgu-hub/tests/` | protocol interop, federation and v4 tests |
| `crates/mhgu-protocol` | shared wire formats (`HUBS`, `HUBS4`, frames, hashes) |

## Build

```sh
cargo build --release      # target/release/mhgu-hub
```

No external services or game files are needed; the server is standalone.

## Run

```sh
# plain public hub on TCP+UDP :39510, web page on :39511
./mhgu-hub

# pick ports, keep a stable identity, allow one peer
./mhgu-hub -addr :39510 -web :39511 \
           -identity /var/lib/mhgu-hub/identity \
           -advertise hub.example:39510 \
           -federation-allow 'ed25519:ABCDEFGH12345678'

# federate with another hub through its well-known document
./mhgu-hub -federate 'http://hub-b.example:39511'
```

Common flags (all are optional; see `-h` for the full list):

| Flag | Meaning |
|---|---|
| `-addr :39510` | TCP + UDP listen address for the game |
| `-web :39511` | admin/list web port (also serves `/.well-known/mhgu-federation`) |
| `-web-token T` | require `T` for admin actions on the web page |
| `-min-proto` / `-max-proto` | refuse link protocols outside this range |
| `-link-pool low-high` | let several link protocol versions play together |
| `-max-conns`, `-max-hubs`, `-max-hubs-per-ip` | limits |
| `-identity FILE` | Ed25519 seed file (default `mhgu-hub.identity`; `''` = ephemeral) |
| `-federate ADDR[,ID[,NAME]]` | repeatable peer |
| `-federation-allow ID[,ID...]` | identities this server trusts (`*` = any) |
| `-federation-token T` | legacy v1 shared-token handshake |
| `-federation-state FILE` | storage for admin-approved peers |
| `-discover lan` | LAN candidate sniffing (never auto-joins) |
| `-federation-transitive N` | advertise hubs up to N extra hops away |
| `-federation-auto[=false]` | federate with peers introduced by configured peers (default off) |
| `-federation-auto-max N` | most peers `-federation-auto` may add (default 64) |
| `-federation-presence=false` | stop syncing friends' online state with peers |
| `-web-dir DIR` | serve a custom admin UI directory |

State written next to the executable: `mhgu-hub.identity` (identity seed, 0600 on Unix) and
`mhgu-hub.federation` (approved peers). Keep `mhgu-hub.identity` secret and backed up — the server id is derived
from it.

## Test

```sh
cargo test --release
```

49 tests cover the wire protocol (interop), v4 room codes, relay, the federation handshake, federated
direct UDP (including a two-hop chain) and automatic peer discovery; they only use loopback sockets.

## Notes

- Federation is mutual: both sides must configure each other. TLS is expected to terminate in a reverse proxy;
  the well-known fetch is plain `http://`.
- This directory is extracted from the MHGU-Relink tree, which is itself derived from
  [morerokk/MHGURecomp](https://github.com/morerokk/MHGURecomp) (MIT, © Rokk). The subdirectory keeps that license.

### 中文速览

`mhgu-hub` 是一个独立的 MHGU 联机大厅服务端：编译 `cargo build --release`，运行 `./mhgu-hub -addr :39510 -web :39511`
即可开服；多台服务器之间可用 `-federation-allow` / `-federate` 组成联邦，细节见
[`docs/FEDERATION.md`](docs/FEDERATION.md)。服务器身份文件 `mhgu-hub.identity` 需妥善保存并保密。
