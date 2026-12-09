# SPDX-License-Identifier: GPL-3.0-only
# Based on the MIT-licensed original hub server, Copyright (c) 2026 Rokk; MIT notice kept in LICENSE-MIT as attribution.

"""MHGF federation: peers, handshake, remote hubs, proxied joins and presence."""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
import socket
import struct
import time
import urllib.request
from contextlib import asynccontextmanager
from dataclasses import dataclass, field, replace

from . import ads
from . import protocol as P
from .config import Peer
from .identity import Identity, hex_bytes, identity_id, unhex

log = logging.getLogger("mhgu_hub.fed")

CACHE_TTL = 5.0
FANOUT_MAX = 8   # peers one extension request fans out to (a mesh multiplies otherwise)
OUT_MAX = 16     # federation queries in flight at once, per server
CONTROL_IDLE = 60.0  # an unused control connection is closed, not trusted forever
QUERY_TTL = 10.0     # how long a forwarded query id is remembered
SEEN_MAX = 4096      # ids kept (a flood of queries cannot grow it)
REFRESH_WAIT = 0.25  # a search waits at most this long for a refresh
REMOTE_TTL = 30.0
REQUEST_TIMEOUT = 1.5
DISCOVERY_PORT = 39513
DISCOVERY_MAGIC = b"MHGFDISC"
DISCOVERY_EVERY = 30.0
CANDIDATE_TTL = 90.0
T_FED_PUNCH_ASK = 51
T_FED_PUNCH_ADDR = 52
T_FED_PUNCH_ASK_EXT = 53
T_FED_PUNCH_ADDR_EXT = 54
T_FED_PEERS = 55
T_FED_PEERS3 = P.T_FED_PEERS3


@dataclass
class PeerState:
    cfg: Peer
    name: str
    addr: str = ""
    url: str = ""
    control: str = ""
    public: bytes = b""
    version: int = 0
    degraded: bool = False
    last_ok: float = 0.0
    last_error: str = ""
    rtt_ms: int = 0
    hubs: int = 0
    last_discover: float = 0.0
    conn: tuple | None = None  # (reader, writer, version): the kept control connection
    conn_at: float = 0.0
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)


@dataclass
class RemoteHub:
    alias: int
    peer: int
    origin: str
    hops: int
    id: int
    link_proto: int
    code: bytes
    info: bytes
    room: bytes
    created: float
    seen: float
    ad: ads.HubAd | None = None


@dataclass
class Candidate:
    id: str
    name: str
    addr: str
    public: bytes
    seen: float
    configured: bool = False


@dataclass
class RemotePresence:
    gen: int
    origin: str
    source: str
    hops: int
    state: int
    code: bytes
    friends: set
    removed: set
    name: str
    seen: float


@dataclass
class Bridge:
    local: int
    local_secret: int
    local_peer: int
    player_is_peer: bool
    hops: int
    remote: int
    remote_secret: int
    peer: int
    peer_udp: tuple
    peer_ip: str
    up: "Bucket"
    down: "Bucket"
    created: float = field(default_factory=time.monotonic)
    player: tuple | None = None
    bytes_up: int = 0
    bytes_down: int = 0


@dataclass
class PunchState:
    key: tuple[int, int]
    peer: int = -1
    local_pair: int = 0
    local_secret: int = 0
    local_addr: tuple | None = None
    remote_addr: tuple | None = None
    local_asked: bool = False
    remote_asked: bool = False
    sent_addr: str = ""
    hops: int = 0
    dkey: int = 0


@dataclass
class PresenceSub:
    id: int
    ext: bool
    depth: int
    requester: str
    source_tag: str
    queue: asyncio.Queue


def _rand64() -> int:
    return int.from_bytes(os.urandom(8), "little")


def _rand32() -> int:
    return int.from_bytes(os.urandom(4), "little")


def _resolve(addr: str, default_port: int = 39510) -> tuple[str, int]:
    if addr.startswith("["):
        host, _, port = addr[1:].partition("]:")
        return host, int(port)
    host, sep, port = addr.rpartition(":")
    if sep and port.isdigit():
        return host or "127.0.0.1", int(port)
    return addr, default_port


class Federation:
    def __init__(self, server):
        self.srv = server
        self.identity: Identity = server.identity
        self.peers: list[PeerState] = []
        for peer in server.cfg.federate:
            self.add_peer(peer)
        self.remote: dict[int, RemoteHub] = {}
        self.by_key: dict[tuple[str, int], int] = {}
        self.cache: dict[tuple[int, bytes], float] = {}
        self.candidates: dict[str, Candidate] = {}
        # v3 trust: ids introduced by a trusted peer's signed PEERS3 list.
        self.introduced: dict[str, ads.PeerAd] = {}
        self.origin_keys: dict[str, bytes] = {}
        self.remote_presence: dict[bytes, RemotePresence] = {}
        self.punches: dict[tuple[int, int], PunchState] = {}
        self.presence_gen = 0
        self.joins = 0
        self.bytes = 0
        self._presence_started: set[int] = set()
        self._presence_tasks: list[asyncio.Task] = []
        self.refreshing: set[bytes] = set()  # rooms whose peers are being asked right now
        self.out = asyncio.Semaphore(OUT_MAX)  # bounds federation queries in flight
        self.seen: dict[bytes, float] = {}  # forwarded query ids: a mesh must not fan out the same one twice

    def query_seen(self, qid: bytes) -> bool:
        """Record a forwarded query id. True: another path already brought it here."""
        now = time.monotonic()
        at = self.seen.get(qid)
        if at is not None and now - at < QUERY_TTL:
            return True
        if len(self.seen) >= SEEN_MAX:
            for k, t0 in list(self.seen.items()):
                if now - t0 >= QUERY_TTL:
                    del self.seen[k]
            if len(self.seen) >= SEEN_MAX:
                self.seen.clear()
        self.seen[qid] = now
        return False

    # ---- peers ----------------------------------------------------------

    def add_peer(self, cfg: Peer) -> PeerState | None:
        if any((cfg.key and p.cfg.key == cfg.key) or (cfg.addr and p.cfg.addr == cfg.addr) for p in self.peers):
            return None
        if not cfg.name:
            cfg.name = cfg.addr
        url = cfg.addr if cfg.addr.startswith(("http://", "https://")) else ""
        state = PeerState(cfg=cfg, name=cfg.name, url=url, addr="" if url else cfg.addr,
                          control=cfg.control)
        self.peers.append(state)
        return state

    @property
    def allow_v2(self) -> bool:
        return self.srv.cfg.federation_min_version <= 2

    def peer_tag(self, peer: PeerState) -> str:
        return peer.cfg.key or peer.name

    async def ensure_peer(self, idx: int) -> PeerState | None:
        if idx < 0 or idx >= len(self.peers):
            return None
        peer = self.peers[idx]
        if peer.url and (not peer.addr or time.monotonic() - peer.last_discover > 60):
            try:
                server_id, endpoint, control, public = await asyncio.to_thread(fetch_well_known, peer.url)
            except Exception as exc:
                peer.last_error = f"well-known: {exc}"
                return None
            if identity_id(public) != server_id or (peer.cfg.key and peer.cfg.key != server_id):
                peer.last_error = "well-known: the key does not match its id"
                return None
            peer.addr = endpoint
            peer.control = control or peer.control
            peer.cfg.key = server_id
            peer.public = public
            peer.last_discover = time.monotonic()
            if peer.name == peer.url:
                peer.name = server_id
        if not peer.addr:
            peer.last_error = "peer address not resolved"
            return None
        return peer

    def _connect(self, addr: str, timeout: float, tls: bool = False):
        host, port = _resolve(addr)
        kwargs = {}
        if tls:
            kwargs["ssl"] = self.srv.tls.client_context()
            kwargs["server_hostname"] = "mhgu-hub"
        return asyncio.open_connection(host, port, **kwargs)

    async def _open_tcp(self, addr: str, timeout: float, tls: bool = False):
        reader, writer = await asyncio.wait_for(self._connect(addr, timeout, tls), timeout)
        sock = writer.get_extra_info("socket")
        if sock:
            try:
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError:
                pass
        return reader, writer

    def control_endpoint(self, peer: PeerState) -> str:
        if peer.control:
            return peer.control
        if peer.cfg.control:
            return peer.cfg.control
        host, _ = _resolve(peer.addr or peer.cfg.addr, P.CONTROL_PORT)
        return f"{host}:{P.CONTROL_PORT}"

    def advertised_control(self) -> str:
        if not self.srv.control_port:
            return ""
        if self.srv.cfg.advertise:
            host = self.srv.cfg.advertise.rpartition(":")[0].strip("[]")
        else:
            host = self.srv.control_host
            if host in ("", "0.0.0.0", "::"):
                # Wildcard: let the receiver substitute our source IP (HELLO3/PEERS3).
                game_host = self.srv.addr[0]
                if game_host not in ("", "0.0.0.0", "::"):
                    host = game_host
                else:
                    host = self.srv.control_host or "0.0.0.0"
        return f"{host}:{self.srv.control_port}"

    def well_known_control(self) -> str:
        control = self.advertised_control()
        if control.startswith(("0.0.0.0:", "::")):
            control = "127.0.0.1:" + control.rpartition(":")[2]
        return control

    def _mark_version(self, peer: PeerState, version: int):
        peer.version = version
        peer.degraded = version < 3
        self.srv.vlog(
            "federation: %s (%s) using %s",
            peer.name, peer.cfg.key or "?",
            "v3 TLS control" if version >= 3 else "v2 plaintext (degraded)",
        )

    def touch_peer(self, ident: str, public: bytes, control: str = "", version: int = 3) -> PeerState | None:
        """Update a configured peer from an inbound handshake (public key, control, version)."""
        for peer in self.peers:
            if peer.cfg.key == ident:
                peer.public = public
                if control:
                    peer.control = control
                peer.version = version
                peer.degraded = version < 3
                return peer
        return None

    # ---- connections ----------------------------------------------------

    async def _open_control3(self, peer: PeerState, timeout: float):
        reader, writer = await self._open_tcp(self.control_endpoint(peer), timeout, tls=True)
        try:
            await self.handshake_v3(reader, writer, peer, timeout)
        except BaseException:
            writer.close()
            raise
        self._mark_version(peer, 3)
        return reader, writer, 3

    async def _open_plain(self, peer: PeerState, timeout: float, version: int):
        reader, writer = await self._open_tcp(peer.addr or peer.cfg.addr, timeout)
        try:
            if version >= 3:
                await self.handshake_v3(reader, writer, peer, timeout)
            else:
                await self.handshake_v2(reader, writer, peer, timeout)
        except BaseException:
            writer.close()
            raise
        self._mark_version(peer, version)
        return reader, writer, version

    async def open_control(self, peer: PeerState, timeout: float):
        """v3 control over TLS; v2 only when -federation-min-version allows it."""
        if peer.version == 2:
            return await self._open_plain(peer, timeout, 2)
        try:
            return await self._open_control3(peer, timeout)
        except (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError, ValueError, RemoteCode) as exc:
            if peer.version >= 3 or not self.allow_v2:
                raise
            if not peer.cfg.key:
                raise ValueError(f"{peer.name}: no v3 control ({exc}) and no identity for v2") from exc
            self.srv.vlog("federation: %s: v3 control failed (%s); degrading to v2", peer.name, exc)
            return await self._open_plain(peer, timeout, 2)

    @asynccontextmanager
    async def peer_control(self, peer: PeerState, timeout: float):
        """The peer's kept control connection (a fresh one on first use or after an I/O error)."""
        async with peer.lock:
            if peer.conn and time.monotonic() - peer.conn_at > CONTROL_IDLE:
                peer.conn[1].close()
                peer.conn = None
            if peer.conn is None:
                peer.conn = await self.open_control(peer, timeout)
            reader, writer, version = peer.conn
            try:
                yield reader, writer, version
            except RemoteCode:
                peer.conn_at = time.monotonic()  # the peer answered: the connection is fine
                raise
            except BaseException:
                writer.close()
                peer.conn = None
                raise
            else:
                peer.conn_at = time.monotonic()

    async def open_game(self, peer: PeerState, timeout: float):
        """JOIN stays on the game port with a plaintext v3 identity handshake."""
        if peer.version == 2:
            return await self._open_plain(peer, timeout, 2)
        try:
            return await self._open_plain(peer, timeout, 3)
        except (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError, ValueError, RemoteCode) as exc:
            if peer.version >= 3 or not self.allow_v2 or not peer.cfg.key:
                raise
            self.srv.vlog("federation: %s: v3 game handshake failed (%s); degrading to v2", peer.name, exc)
            return await self._open_plain(peer, timeout, 2)

    # ---- client handshake ----------------------------------------------

    def _hello_tail(self) -> bytes:
        ep = self.advertised_endpoint()
        control = self.advertised_control()
        if not ep and not control:
            return b""
        eb, cb = ep.encode()[:255], control.encode()[:255]
        return bytes([len(eb)]) + eb + bytes([len(cb)]) + cb

    async def handshake_v2(self, reader, writer, peer: PeerState, timeout: float):
        if not peer.cfg.key:
            raise ValueError(f"{peer.name}: federation v2 needs an ed25519 identity, not a shared token")
        me = self.identity
        client = os.urandom(P.FED_NONCE)
        name = self.srv.cfg.federation_name.encode()[:64]
        hello = (
            P.FED_MAGIC
            + struct.pack("<H", P.FED_VERSION2)
            + bytes([len(me.id)])
            + me.id.encode()
            + me.public
            + bytes([len(name)])
            + name
            + client
        )
        ep = self.advertised_endpoint()
        if ep:
            eb = ep.encode()[:255]
            hello += bytes([len(eb)]) + eb
        await P.write_frame(writer, P.frame(P.T_FED_HELLO2, hello))
        typ, payload = await asyncio.wait_for(P.read_frame(reader, P.FED_MAX_FRAME), timeout)
        if typ == P.T_ERROR and len(payload) >= 4:
            raise RemoteCode(struct.unpack("<I", payload[:4])[0])
        if typ != P.T_FED_CHALLENGE2 or len(payload) < 1 + 32 + P.FED_NONCE + 64:
            raise ValueError("not an identity challenge")
        il = payload[0]
        if len(payload) < 1 + il + 32 + P.FED_NONCE + 64:
            raise ValueError("short identity challenge")
        b_id = payload[1 : 1 + il].decode()
        b_pub = payload[1 + il : 1 + il + 32]
        b_nonce = payload[1 + il + 32 : 1 + il + 32 + P.FED_NONCE]
        sig_b = payload[1 + il + 32 + P.FED_NONCE : 1 + il + 32 + P.FED_NONCE + 64]
        if identity_id(b_pub) != b_id or peer.cfg.key != b_id:
            raise ValueError("the peer's identity is not the one expected")
        parts = (P.FED_AUTH2_SALT, b_pub, me.public, client, b_nonce, b_id.encode(), me.id.encode())
        if not Identity.verify(b_pub, sig_b, *parts):
            raise ValueError("the peer's identity signature is invalid")
        await P.write_frame(writer, P.frame(P.T_FED_AUTH2, me.sign(*parts)))
        typ, payload = await asyncio.wait_for(P.read_frame(reader, P.FED_MAX_FRAME), timeout)
        if typ == P.T_ERROR and len(payload) >= 4:
            raise RemoteCode(struct.unpack("<I", payload[:4])[0])
        if typ != P.T_FED_OK:
            raise ValueError("federation identity refused")
        peer.public = b_pub
        peer.cfg.key = b_id

    async def handshake_v3(self, reader, writer, peer: PeerState, timeout: float):
        me = self.identity
        client = os.urandom(P.FED_NONCE)
        name = self.srv.cfg.federation_name.encode()[:64]
        hello = (
            P.FED_MAGIC
            + struct.pack("<H", P.FED_VERSION3)
            + bytes([len(me.id)])
            + me.id.encode()
            + me.public
            + bytes([len(name)])
            + name
            + client
            + self._hello_tail()
        )
        await P.write_frame(writer, P.frame(P.T_FED_HELLO3, hello))
        typ, payload = await asyncio.wait_for(P.read_frame(reader, P.FED_MAX_FRAME), timeout)
        if typ == P.T_ERROR and len(payload) >= 4:
            raise RemoteCode(struct.unpack("<I", payload[:4])[0])
        if typ != P.T_FED_CHALLENGE3 or len(payload) < 1 + 32 + P.FED_NONCE + 64:
            raise ValueError("not a v3 identity challenge")
        il = payload[0]
        if len(payload) < 1 + il + 32 + P.FED_NONCE + 64:
            raise ValueError("short v3 identity challenge")
        b_id = payload[1 : 1 + il].decode()
        b_pub = payload[1 + il : 1 + il + 32]
        b_nonce = payload[1 + il + 32 : 1 + il + 32 + P.FED_NONCE]
        sig_b = payload[1 + il + 32 + P.FED_NONCE : 1 + il + 32 + P.FED_NONCE + 64]
        if identity_id(b_pub) != b_id:
            raise ValueError("the peer's v3 identity does not match its key")
        if peer.cfg.key and peer.cfg.key != b_id:
            raise ValueError("the peer's identity is not the one expected")
        parts = (P.FED_AUTH3_SALT, b_pub, me.public, client, b_nonce, b_id.encode(), me.id.encode())
        if not Identity.verify(b_pub, sig_b, *parts):
            raise ValueError("the peer's v3 identity signature is invalid")
        await P.write_frame(writer, P.frame(P.T_FED_AUTH3, me.sign(*parts)))
        typ, payload = await asyncio.wait_for(P.read_frame(reader, P.FED_MAX_FRAME), timeout)
        if typ == P.T_ERROR and len(payload) >= 4:
            raise RemoteCode(struct.unpack("<I", payload[:4])[0])
        if typ != P.T_FED_OK:
            raise ValueError("federation v3 identity refused")
        peer.public = b_pub
        peer.cfg.key = b_id

    # ---- server handshake ----------------------------------------------

    async def serve_peer(self, conn, typ: int, payload: bytes, tls: bool = False):
        try:
            if typ == P.T_FED_HELLO2:
                if not self.allow_v2:
                    self.srv.note(
                        f"federation: refused v2 peer {conn.ip} "
                        f"(-federation-min-version {self.srv.cfg.federation_min_version})"
                    )
                    await P.send_error(conn.writer, P.ERR_VERSION)
                    return
                await self._serve_peer2(conn, payload)
            elif typ == P.T_FED_HELLO:
                version = P.hello_version(payload)
                if version == P.FED_VERSION3:
                    await self._serve_peer3(conn, payload, tls)
                else:
                    # v1 and any stray v2 payload in a HELLO frame are refused outright.
                    await P.send_error(conn.writer, P.ERR_VERSION)
            else:
                await P.send_error(conn.writer, P.ERR_BAD_REQ)
        except (ConnectionError, asyncio.IncompleteReadError, OSError):
            pass
        except Exception:
            log.exception("federation peer error from %s", conn.ip)
        finally:
            await conn.close()

    async def _serve_peer2(self, conn, payload: bytes):
        if len(payload) < 4 + 2 + 1 + 32 + 1 + P.FED_NONCE or payload[:4] != P.FED_MAGIC:
            await P.send_error(conn.writer, P.ERR_BAD_REQ)
            return
        if struct.unpack("<H", payload[4:6])[0] != P.FED_VERSION2:
            await P.send_error(conn.writer, P.ERR_VERSION)
            return
        il = payload[6]
        at = 7
        if len(payload) < at + il + 32 + 1 + P.FED_NONCE:
            await P.send_error(conn.writer, P.ERR_BAD_REQ)
            return
        peer_id = payload[at : at + il].decode("utf-8", "replace")
        at += il
        peer_pub = payload[at : at + 32]
        at += 32
        nl = payload[at]
        at += 1
        if len(payload) < at + nl + P.FED_NONCE:
            await P.send_error(conn.writer, P.ERR_BAD_REQ)
            return
        peer_name = payload[at : at + nl].decode("utf-8", "replace")
        at += nl
        peer_nonce = payload[at : at + P.FED_NONCE]
        if identity_id(peer_pub) != peer_id:
            await P.send_error(conn.writer, P.ERR_FED_AUTH)
            return
        allowed = any(a == "*" or a == peer_id for a in self.srv.cfg.federation_allow)
        if not allowed:
            self.srv.note(f"federation: refused identity {peer_id} (not in -federation-allow)")
            await P.send_error(conn.writer, P.ERR_FED_AUTH)
            return
        server_nonce = os.urandom(P.FED_NONCE)
        parts = (P.FED_AUTH2_SALT, self.identity.public, peer_pub, peer_nonce, server_nonce,
                 self.identity.id.encode(), peer_id.encode())
        challenge = (
            bytes([len(self.identity.id)])
            + self.identity.id.encode()
            + self.identity.public
            + server_nonce
            + self.identity.sign(*parts)
        )
        await P.write_frame(conn.writer, P.frame(P.T_FED_CHALLENGE2, challenge))
        rt, ap = await asyncio.wait_for(P.read_frame(conn.reader, P.FED_MAX_FRAME), self.srv.cfg.handshake)
        if rt != P.T_FED_AUTH2 or len(ap) < 64:
            await P.send_error(conn.writer, P.ERR_FED_AUTH)
            return
        if not Identity.verify(peer_pub, ap[:64], *parts):
            await P.send_error(conn.writer, P.ERR_FED_AUTH)
            return
        await P.write_frame(conn.writer, P.frame(P.T_FED_OK))
        ep, _control = P.parse_hello_strings(payload, at + P.FED_NONCE)
        if ep:
            self.auto_add_inbound(Peer(normalize_endpoint(ep, conn.ip), name=peer_name, key=peer_id),
                                  public=peer_pub, version=2)
        self.touch_peer(peer_id, peer_pub, version=2)
        if peer_name:
            self.srv.vlog("federation: %s (%s) authenticated over v2 plaintext from %s", peer_name, peer_id, conn.ip)
        await self.serve_requests(conn, peer_id, version=2, via_tls=False)

    async def _serve_peer3(self, conn, payload: bytes, tls: bool):
        if len(payload) < 7 + P.FED_NONCE or payload[:4] != P.FED_MAGIC:
            await P.send_error(conn.writer, P.ERR_BAD_REQ)
            return
        if struct.unpack("<H", payload[4:6])[0] != P.FED_VERSION3:
            await P.send_error(conn.writer, P.ERR_VERSION)
            return
        il = payload[6]
        at = 7
        if len(payload) < at + il + 32 + 1 + P.FED_NONCE:
            await P.send_error(conn.writer, P.ERR_BAD_REQ)
            return
        peer_id = payload[at : at + il].decode("utf-8", "replace")
        at += il
        peer_pub = payload[at : at + 32]
        at += 32
        nl = payload[at]
        at += 1
        if len(payload) < at + nl + P.FED_NONCE:
            await P.send_error(conn.writer, P.ERR_BAD_REQ)
            return
        peer_name = payload[at : at + nl].decode("utf-8", "replace")
        at += nl
        peer_nonce = payload[at : at + P.FED_NONCE]
        at += P.FED_NONCE
        if identity_id(peer_pub) != peer_id:
            await P.send_error(conn.writer, P.ERR_FED_AUTH)
            return
        allowed = any(a == "*" or a == peer_id for a in self.srv.cfg.federation_allow)
        if not allowed:
            self.srv.note(f"federation: refused v3 identity {peer_id} (not in -federation-allow)")
            await P.send_error(conn.writer, P.ERR_FED_AUTH)
            return
        server_nonce = os.urandom(P.FED_NONCE)
        parts = (P.FED_AUTH3_SALT, self.identity.public, peer_pub, peer_nonce, server_nonce,
                 self.identity.id.encode(), peer_id.encode())
        challenge = (
            bytes([len(self.identity.id)])
            + self.identity.id.encode()
            + self.identity.public
            + server_nonce
            + self.identity.sign(*parts)
        )
        await P.write_frame(conn.writer, P.frame(P.T_FED_CHALLENGE3, challenge))
        rt, ap = await asyncio.wait_for(P.read_frame(conn.reader, P.FED_MAX_FRAME), self.srv.cfg.handshake)
        if rt != P.T_FED_AUTH3 or len(ap) < 64:
            await P.send_error(conn.writer, P.ERR_FED_AUTH)
            return
        if not Identity.verify(peer_pub, ap[:64], *parts):
            await P.send_error(conn.writer, P.ERR_FED_AUTH)
            return
        await P.write_frame(conn.writer, P.frame(P.T_FED_OK))
        ep, control = P.parse_hello_strings(payload, at)
        if ep:
            control = normalize_endpoint(control, conn.ip) if control else ""
            self.auto_add_inbound(
                Peer(normalize_endpoint(ep, conn.ip), name=peer_name, key=peer_id, control=control),
                public=peer_pub, version=3,
            )
        self.touch_peer(peer_id, peer_pub, control, 3)
        if peer_name:
            self.srv.vlog(
                "federation: %s (%s) authenticated over %s from %s",
                peer_name, peer_id, "v3 TLS control" if tls else "v3 game port", conn.ip,
            )
        await self.serve_requests(conn, peer_id, version=3, via_tls=tls)

    async def serve_requests(self, conn, peer_tag: str, version: int = 2, via_tls: bool = False):
        try:
            typ, payload = await asyncio.wait_for(
                P.read_frame(conn.reader, P.FED_MAX_FRAME), self.srv.cfg.handshake
            )
        except (asyncio.TimeoutError, asyncio.IncompleteReadError, ValueError):
            return
        v3 = version >= 3
        if v3 and not via_tls:
            # The v3 game port carries JOIN/JOIN_EXT only; everything else is TLS control.
            if typ == P.T_FED_JOIN:
                await self._serve_join(conn, peer_tag, payload)
            elif typ == P.T_FED_JOIN_EXT:
                await self._serve_join_ext(conn, peer_tag, payload, version)
            else:
                await P.send_error(conn.writer, P.ERR_VERSION)
            return
        if v3 and typ in (P.T_FED_JOIN, P.T_FED_JOIN_EXT):
            await P.send_error(conn.writer, P.ERR_BAD_REQ)
            return
        if typ == P.T_FED_PRESENCE:
            if not self.srv.cfg.federation_presence or payload:
                await P.send_error(conn.writer, P.ERR_BAD_REQ)
                return
            self.presence_gen += 1
            await P.write_frame(conn.writer, P.frame(P.T_FED_OK))
            await self.presence_session(conn, self.presence_gen, False, 0, peer_tag, peer_tag)
        elif typ == P.T_FED_PRESENCE_EXT:
            if not self.srv.cfg.federation_presence or len(payload) < 2:
                await P.send_error(conn.writer, P.ERR_BAD_REQ)
                return
            depth = payload[0]
            rl = payload[1]
            if len(payload) < 2 + rl:
                await P.send_error(conn.writer, P.ERR_BAD_REQ)
                return
            requester = payload[2 : 2 + rl].decode("utf-8", "replace")
            self.presence_gen += 1
            await P.write_frame(conn.writer, P.frame(P.T_FED_OK))
            await self.presence_session(conn, self.presence_gen, True, depth, requester, peer_tag)
        elif typ == P.T_FED_LIST:
            if len(payload) < 16:
                await P.send_error(conn.writer, P.ERR_BAD_REQ)
                return
            if not self.srv.allow_request(conn.ip):
                await P.send_error(conn.writer, P.ERR_BUSY)
                return
            if v3:
                body = ads.encode_hubs3(self.local_hub_ads(payload[:16]))
                await P.write_frame(conn.writer, P.frame(P.T_FED_HUBS3, body))
            else:
                await P.write_frame(conn.writer, P.frame(P.T_FED_HUBS, P.encode_hubs(self.local_hubs(payload[:16]))))
        elif typ == P.T_FED_LIST_EXT:
            await self._serve_list_ext(conn, payload, version)
        elif typ == P.T_FED_JOIN:
            await self._serve_join(conn, peer_tag, payload)
        elif typ == P.T_FED_JOIN_EXT:
            await self._serve_join_ext(conn, peer_tag, payload, version)
        elif typ == P.T_FED_FIND:
            if len(payload) < P.CODE_LEN:
                await P.send_error(conn.writer, P.ERR_BAD_REQ)
                return
            if not self.srv.allow_request(conn.ip):
                await P.send_error(conn.writer, P.ERR_BUSY)
                return
            if v3:
                body = ads.encode_hubs3(self.local_code_ads(payload[: P.CODE_LEN]))
                await P.write_frame(conn.writer, P.frame(P.T_FED_HUBS3, body))
            else:
                await P.write_frame(
                    conn.writer, P.frame(P.T_FED_HUBS, P.encode_hubs(self.local_code(payload[: P.CODE_LEN])))
                )
        elif typ in (T_FED_PUNCH_ASK, T_FED_PUNCH_ASK_EXT):
            if len(payload) < 12:
                await P.send_error(conn.writer, P.ERR_BAD_REQ)
                return
            pair, secret = struct.unpack("<IQ", payload[:12])
            ext = typ == T_FED_PUNCH_ASK_EXT and len(payload) >= 14
            hops, back = (payload[12], payload[13]) if ext else (0, 0)
            await self._serve_punch_ask(conn, peer_tag, (pair, secret), ext, hops, back)
        elif typ in (T_FED_PEERS, T_FED_PEERS3):
            if payload:
                await P.send_error(conn.writer, P.ERR_BAD_REQ)
                return
            if v3 or typ == T_FED_PEERS3:
                body = ads.encode_peers3(self.peer_ads(peer_tag))
                await P.write_frame(conn.writer, P.frame(P.T_FED_PEERS3_SIG, ads.sign_peers3(self.identity, body)))
            else:
                await P.write_frame(conn.writer, P.frame(T_FED_PEERS, self.encode_peer_list(self.peer_list(peer_tag))))
        elif typ in (T_FED_PUNCH_ADDR, T_FED_PUNCH_ADDR_EXT):
            if len(payload) < 26:
                await P.send_error(conn.writer, P.ERR_BAD_REQ)
                return
            pair, secret = struct.unpack("<IQ", payload[:12])
            addr = (socket.inet_ntoa(payload[12:16]), struct.unpack(">H", payload[16:18])[0])
            dkey = struct.unpack("<Q", payload[18:26])[0]
            ext = typ == T_FED_PUNCH_ADDR_EXT and len(payload) >= 28
            hops, back = (payload[26], payload[27]) if ext else (0, 0)
            await self._serve_punch_addr(conn, peer_tag, (pair, secret), addr, dkey, ext, hops, back)
        elif typ == P.T_FED_FIND_EXT:
            await self._serve_find_ext(conn, payload, version)
        else:
            await P.send_error(conn.writer, P.ERR_BAD_REQ)

    async def _serve_list_ext(self, conn, payload: bytes, version: int = 2):
        if len(payload) < 20:
            await P.send_error(conn.writer, P.ERR_BAD_REQ)
            return
        if not self.srv.allow_request(conn.ip):
            await P.send_error(conn.writer, P.ERR_BUSY)
            return
        room = payload[:16]
        depth = payload[18]
        count = payload[19]
        at = 20
        path = []
        for _ in range(count):
            if at >= len(payload):
                await P.send_error(conn.writer, P.ERR_BAD_REQ)
                return
            length = payload[at]
            at += 1
            if at + length > len(payload):
                await P.send_error(conn.writer, P.ERR_BAD_REQ)
                return
            path.append(payload[at : at + length].decode("utf-8", "replace"))
            at += length
        qid = payload[at : at + 8] if at + 8 <= len(payload) else os.urandom(8)
        hubs = await self.list_ext_hubs(room, depth, path, qid, version)
        await self._write_hubs_ext(conn.writer, version, hubs)

    async def _write_hubs_ext(self, writer, version: int, hubs: list[P.RawHub]):
        if version >= 3:
            signed = [h.ad for h in hubs if h.ad is not None]
            await P.write_frame(writer, P.frame(P.T_FED_HUBS_EXT3, ads.encode_hubs3(signed)))
        else:
            await P.write_frame(writer, P.frame(P.T_FED_HUBS_EXT, P.encode_hubs_ext(hubs)))

    async def _serve_join(self, conn, peer_tag: str, payload: bytes):
        if len(payload) < 27:
            await P.send_error(conn.writer, P.ERR_BAD_REQ)
            return
        if not self.srv.allow_request(conn.ip):
            await P.send_error(conn.writer, P.ERR_BUSY)
            return
        room = payload[:16]
        link_proto = struct.unpack("<H", payload[16:18])[0]
        hub_id = struct.unpack("<Q", payload[18:26])[0]
        has = payload[26] != 0
        code = payload[27 : 27 + P.CODE_LEN] if has and len(payload) >= 27 + P.CODE_LEN else None
        if hub_id in self.srv.hubs:
            await self.srv.join(conn, link_proto, room, hub_id, code, True, self.peer_index(peer_tag))
        else:
            remote = self.get(hub_id)
            if remote:
                await self.federated_join(conn, remote, room, link_proto, code, remote.hops, True, self.peer_index(peer_tag))
            else:
                await P.send_error(conn.writer, P.ERR_NOT_FOUND)

    async def _serve_join_ext(self, conn, peer_tag: str, payload: bytes, version: int = 2):
        if len(payload) < 20 + 8 + 1 + P.CODE_LEN:
            await P.send_error(conn.writer, P.ERR_BAD_REQ)
            return
        if not self.srv.allow_request(conn.ip):
            await P.send_error(conn.writer, P.ERR_BUSY)
            return
        room = payload[:16]
        link_proto = struct.unpack("<H", payload[16:18])[0]
        hops = payload[18]
        olen = payload[19]
        at = 20
        if at + olen + 8 + 1 + P.CODE_LEN > len(payload):
            await P.send_error(conn.writer, P.ERR_BAD_REQ)
            return
        origin = payload[at : at + olen].decode("utf-8", "replace")
        at += olen
        hub_id = struct.unpack("<Q", payload[at : at + 8])[0]
        at += 8
        has = payload[at] != 0
        at += 1
        code = payload[at : at + P.CODE_LEN] if has else None
        if origin == self.identity.id:
            await self.srv.join(conn, link_proto, room, hub_id, code, True, self.peer_index(peer_tag))
            return
        if hops == 0 or hops > self.srv.cfg.federation_transitive:
            await P.send_error(conn.writer, P.ERR_NOT_FOUND)
            return
        remote = self.find_by_origin(origin, hub_id)
        if remote is None and self.srv.cfg.federation_transitive > 0:
            qid = os.urandom(8)
            await self.list_ext_hubs(room, self.srv.cfg.federation_transitive, [self.identity.id], qid, version)
            remote = self.find_by_origin(origin, hub_id)
            if remote is None and code is not None:
                await self.find_ext_hubs(code[: P.CODE_LEN], self.srv.cfg.federation_transitive,
                                         [self.identity.id], qid, version)
                remote = self.find_by_origin(origin, hub_id)
        if remote:
            await self.federated_join(conn, remote, room, link_proto, code, hops - 1, True, self.peer_index(peer_tag))
        else:
            await P.send_error(conn.writer, P.ERR_NOT_FOUND)

    async def _serve_find_ext(self, conn, payload: bytes, version: int = 2):
        if len(payload) < 10:
            await P.send_error(conn.writer, P.ERR_BAD_REQ)
            return
        if not self.srv.allow_request(conn.ip):
            await P.send_error(conn.writer, P.ERR_BUSY)
            return
        code = payload[: P.CODE_LEN]
        depth = payload[P.CODE_LEN]
        count = payload[P.CODE_LEN + 1]
        at = P.CODE_LEN + 2
        path = []
        for _ in range(count):
            if at >= len(payload):
                await P.send_error(conn.writer, P.ERR_BAD_REQ)
                return
            length = payload[at]
            at += 1
            if at + length > len(payload):
                await P.send_error(conn.writer, P.ERR_BAD_REQ)
                return
            path.append(payload[at : at + length].decode("utf-8", "replace"))
            at += length
        qid = payload[at : at + 8] if at + 8 <= len(payload) else os.urandom(8)
        hubs = await self.find_ext_hubs(code, depth, path, qid, version)
        await self._write_hubs_ext(conn.writer, version, hubs)

    # ---- local hubs -----------------------------------------------------

    def local_hubs(self, room: bytes) -> list[P.RawHub]:
        out = []
        for hub in self.srv.hubs.values():
            if hub.room == room and self.srv.settings.serves(hub.link_proto):
                out.append(P.RawHub(hub.id, hub.link_proto, hub.code, hub.info, self.identity.id, 0))
                if len(out) >= P.FED_HUBS_MAX:
                    break
        return out

    def local_code(self, code: bytes) -> list[P.RawHub]:
        hub = self.srv.codes.get(code)
        if hub is None or not self.srv.settings.serves(hub.link_proto):
            return []
        return [P.RawHub(hub.id, hub.link_proto, hub.code, hub.info, self.identity.id, 0)]

    def sign_hub(self, hub, hops: int = 0) -> ads.HubAd:
        return ads.HubAd.create(self.identity, hub.room, hub.id, hub.link_proto, hub.code, hub.info, hops=hops)

    def local_hub_ads(self, room: bytes) -> list[ads.HubAd]:
        out = []
        for hub in self.srv.hubs.values():
            if hub.room == room and self.srv.settings.serves(hub.link_proto):
                out.append(self.sign_hub(hub))
                if len(out) >= P.FED_HUBS_MAX:
                    break
        return out

    def local_code_ads(self, code: bytes) -> list[ads.HubAd]:
        hub = self.srv.codes.get(code)
        if hub is None or not self.srv.settings.serves(hub.link_proto):
            return []
        return [self.sign_hub(hub)]

    # ---- remote hub cache ----------------------------------------------

    def _alias_for(self, origin: str, hub_id: int, avoid: set[int]) -> int:
        key = (origin, hub_id)
        if key in self.by_key:
            return self.by_key[key]
        alias = 0
        while alias == 0 or alias in self.remote or alias in avoid:
            alias = _rand64()
        self.by_key[key] = alias
        return alias

    def origin_trusted(self, origin: str, peer: int) -> bool:
        """v3 trust model: allow list, a direct peer's own ads, or a signed PEERS3 intro."""
        if not origin or origin == self.identity.id:
            return False
        allow = self.srv.cfg.federation_allow
        if "*" in allow or origin in allow:
            return True
        if origin in self.introduced:
            return True
        if 0 <= peer < len(self.peers):
            if self.peers[peer].cfg.key == origin:
                return True
            # Unsigned v2 advertisements were already vouched for by the v2 peer itself.
            return False
        return False

    @staticmethod
    def raw_from_ad(ad: ads.HubAd) -> P.RawHub:
        return P.RawHub(ad.hub_id, ad.link_proto, ad.code, ad.info, ad.origin, ad.hops, ad)

    def ingest(self, peer: int, room: bytes, hubs: list[P.RawHub], rtt_ms: int, err: str | None,
               avoid: set[int], version: int = 2):
        now = time.monotonic()
        if 0 <= peer < len(self.peers):
            st = self.peers[peer]
            st.rtt_ms = rtt_ms
            if err:
                st.last_error = err
                st.hubs = 0
            else:
                st.last_ok = now
                st.last_error = ""
                st.hubs = len(hubs)
        self.cache[(peer, room)] = now
        accepted = []
        for h in hubs:
            origin = h.origin
            if not origin and 0 <= peer < len(self.peers):
                origin = self.peers[peer].cfg.key or self.peers[peer].name
            if version >= 3 and (h.ad is None or not h.ad.verify()):
                self.srv.vlog("federation: dropped invalid signed hub ad %016x", h.id)
                continue
            if version >= 3 and not self.origin_trusted(origin, peer):
                self.srv.vlog("federation: dropped hub ad from untrusted origin %s", origin)
                continue
            h.origin = origin
            accepted.append(h)
        keep = {h.id for h in accepted}
        for alias, r in list(self.remote.items()):
            if r.peer == peer and r.room == room and r.id not in keep:
                del self.remote[alias]
        for h in accepted:
            alias = self._alias_for(h.origin, h.id, avoid)
            old = self.remote.get(alias)
            if old is not None:
                if old.hops < h.hops:
                    old.seen = now
                    continue
                created = old.created
            else:
                created = now
            self.remote[alias] = RemoteHub(alias, peer, h.origin, h.hops, h.id, h.link_proto, h.code,
                                           h.info, room, created, now, h.ad)

    def ingest_find(self, peer: int, hubs: list[P.RawHub], avoid: set[int], version: int = 2) -> list[int]:
        now = time.monotonic()
        out = []
        for h in hubs:
            origin = h.origin
            if not origin and 0 <= peer < len(self.peers):
                origin = self.peers[peer].cfg.key or self.peers[peer].name
            if version >= 3 and (not self.origin_trusted(origin, peer) or h.ad is None or not h.ad.verify()):
                self.srv.vlog("federation: dropped find ad from untrusted origin %s", origin)
                continue
            h.origin = origin
            alias = self._alias_for(origin, h.id, avoid)
            old = self.remote.get(alias)
            if old is not None:
                if old.hops < h.hops:
                    old.seen = now
                    out.append(alias)
                    continue
                created = old.created
            else:
                created = now
            self.remote[alias] = RemoteHub(alias, peer, origin, h.hops, h.id, h.link_proto, h.code,
                                           h.info, b"\0" * 16, created, now, h.ad)
            out.append(alias)
        return out

    def get(self, alias: int) -> RemoteHub | None:
        r = self.remote.get(alias)
        return r if r and time.monotonic() - r.seen < REMOTE_TTL else None

    def find_by_origin(self, origin: str, hub_id: int) -> RemoteHub | None:
        for r in self.remote.values():
            if r.origin == origin and r.id == hub_id and time.monotonic() - r.seen < REMOTE_TTL:
                return r
        return None

    def in_room(self, room: bytes) -> list[RemoteHub]:
        now = time.monotonic()
        return [r for r in self.remote.values() if r.room == room and now - r.seen < REMOTE_TTL]

    def prune(self) -> list[P.PresenceUpdate]:
        now = time.monotonic()
        gone = []
        for fid, p in list(self.remote_presence.items()):
            if now - p.seen >= self.srv.cfg.presence_ttl:
                del self.remote_presence[fid]
                gone.append(P.PresenceUpdate(fid, origin=p.origin, hops=p.hops, gone=True))
        for alias, r in list(self.remote.items()):
            if now - r.seen >= REMOTE_TTL:
                del self.remote[alias]
        for key, at in list(self.cache.items()):
            if now - at >= REMOTE_TTL:
                del self.cache[key]
        for cid, c in list(self.candidates.items()):
            if now - c.seen >= CANDIDATE_TTL:
                del self.candidates[cid]
        for key, alias in list(self.by_key.items()):
            r = self.remote.get(alias)
            if r is None or r.origin != key[0] or r.id != key[1]:
                del self.by_key[key]
        return gone

    def _avoid(self) -> set[int]:
        return set(self.srv.hubs.keys())

    # ---- LIST refresh ---------------------------------------------------

    async def refresh(self, room: bytes):
        if room in self.refreshing:  # one query per room at a time
            return
        self.refreshing.add(room)
        task = asyncio.create_task(self._refresh_room(room))
        try:
            await asyncio.wait_for(asyncio.shield(task), REFRESH_WAIT)
        except asyncio.TimeoutError:
            pass  # the refresh continues in the background; the next search sees its result

    async def _refresh_room(self, room: bytes):
        try:
            await self._refresh(room)
        finally:
            self.refreshing.discard(room)

    async def _refresh(self, room: bytes):
        now = time.monotonic()
        stale = [i for i in range(len(self.peers)) if now - self.cache.get((i, room), 0) >= CACHE_TTL]
        if not stale:
            return
        avoid = self._avoid()
        transitive = self.srv.cfg.federation_transitive
        timeout = (self.ext_timeout(transitive) + 0.3) if transitive else (REQUEST_TIMEOUT + 0.15)
        qid = os.urandom(8)
        tasks = {
            asyncio.create_task(self._list_one(i, room, transitive, timeout, qid)): i for i in stale
        }
        done, pending = await asyncio.wait(tasks, timeout=timeout)
        for task in done:
            idx = tasks[task]
            version = self.peers[idx].version if idx < len(self.peers) else 2
            try:
                hubs, rtt = task.result()
                self.ingest(idx, room, hubs, rtt, None, avoid, version)
            except Exception as exc:
                self.ingest(idx, room, [], 0, str(exc), avoid, version)
        for task in pending:
            task.cancel()
        for task in pending:
            self.ingest(tasks[task], room, [], 0, "timeout", avoid)
        await asyncio.gather(*pending, return_exceptions=True)

    async def _list_one(self, idx: int, room: bytes, transitive: int, timeout: float, qid: bytes):
        async with self.out:
            return await self._list_one_locked(idx, room, transitive, timeout, qid)

    async def _list_one_locked(self, idx: int, room: bytes, transitive: int, timeout: float, qid: bytes):
        peer = await self.ensure_peer(idx)
        if peer is None:
            raise ValueError("peer not resolved")
        start = time.monotonic()
        if transitive:
            hubs = await self.list_ext(peer, room, transitive, [self.identity.id], timeout, qid)
        else:
            hubs = await self.list_peer(peer, room, timeout)
        return hubs, int((time.monotonic() - start) * 1000)

    def list_entries(self, room: bytes, link_proto: int, local: list[P.ListEntry]) -> list[P.ListEntry]:
        group = self.srv.settings.group(link_proto)
        remote = self.in_room(room)
        seen = {e.info[P.NI_SESSION_ID : P.NI_BSSID + 6] for e in local}
        out = []
        for r in remote:
            if not self.srv.settings.serves(r.link_proto) or self.srv.settings.group(r.link_proto) != group:
                continue
            key = r.info[P.NI_SESSION_ID : P.NI_BSSID + 6]
            if key in seen:
                continue
            seen.add(key)
            out.append(P.ListEntry(r.alias, r.info, r.created, r.link_proto, r.code))
        return out

    async def find(self, code: bytes) -> RemoteHub | None:
        if not self.peers:
            return None
        avoid = self._avoid()
        transitive = self.srv.cfg.federation_transitive
        timeout = (self.ext_timeout(transitive) + 0.45) if transitive else (REQUEST_TIMEOUT + 0.15)
        qid = os.urandom(8)
        tasks = {
            asyncio.create_task(self._find_one(i, code, transitive, timeout, qid)): i for i in range(len(self.peers))
        }
        deadline = time.monotonic() + timeout
        try:
            while tasks:
                left = deadline - time.monotonic()
                if left <= 0:
                    break
                done, _ = await asyncio.wait(tasks, timeout=left, return_when=asyncio.FIRST_COMPLETED)
                if not done:
                    break
                for task in done:
                    idx = tasks.pop(task)
                    try:
                        hubs = task.result()
                    except Exception:
                        continue
                    if hubs:
                        aliases = self.ingest_find(idx, hubs, avoid)
                        for alias in aliases:
                            found = self.get(alias)
                            if found:
                                return found
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
        return None

    async def _find_one(self, idx: int, code: bytes, transitive: int, timeout: float, qid: bytes):
        async with self.out:
            peer = await self.ensure_peer(idx)
            if peer is None:
                raise ValueError("peer not resolved")
            if transitive:
                return await self.find_ext(peer, code, transitive, [self.identity.id], timeout, qid)
            return await self.find_peer(peer, code, timeout)

    # ---- federation requests -------------------------------------------

    async def list_peer(self, peer: PeerState, room: bytes, timeout: float = REQUEST_TIMEOUT):
        async with self.peer_control(peer, timeout) as (reader, writer, version):
            await P.write_frame(writer, P.frame(P.T_FED_LIST, room + struct.pack("<H", 4)))
            typ, payload = await asyncio.wait_for(P.read_frame(reader, P.FED_MAX_FRAME), timeout)
            if typ == P.T_ERROR and len(payload) >= 4:
                raise RemoteCode(struct.unpack("<I", payload[:4])[0])
            if version >= 3:
                if typ != P.T_FED_HUBS3:
                    raise ValueError("not a signed v3 hubs answer")
                return [self.raw_from_ad(ad) for ad in ads.parse_hubs3(payload)]
            if typ != P.T_FED_HUBS:
                raise ValueError("not a federation hubs answer")
            return P.parse_hubs(payload)

    async def find_peer(self, peer: PeerState, code: bytes, timeout: float = REQUEST_TIMEOUT):
        async with self.peer_control(peer, timeout) as (reader, writer, version):
            await P.write_frame(writer, P.frame(P.T_FED_FIND, code))
            typ, payload = await asyncio.wait_for(P.read_frame(reader, P.FED_MAX_FRAME), timeout)
            if typ == P.T_ERROR and len(payload) >= 4:
                raise RemoteCode(struct.unpack("<I", payload[:4])[0])
            if version >= 3:
                if typ != P.T_FED_HUBS3:
                    raise ValueError("not a signed v3 find answer")
                return [self.raw_from_ad(ad) for ad in ads.parse_hubs3(payload)]
            if typ != P.T_FED_HUBS:
                raise ValueError("not a federation hubs answer")
            return P.parse_hubs(payload)

    async def list_ext(self, peer: PeerState, room: bytes, depth: int, path: list[str], timeout: float, qid: bytes):
        timeout = self.ext_timeout(depth) + 0.3
        async with self.peer_control(peer, timeout) as (reader, writer, version):
            req = bytearray(room + struct.pack("<H", 4) + bytes([depth, min(len(path), 255)]))
            for item in path[:255]:
                b = item.encode()[:255]
                req.append(len(b))
                req += b
            req += qid
            await P.write_frame(writer, P.frame(P.T_FED_LIST_EXT, bytes(req)))
            typ, payload = await asyncio.wait_for(P.read_frame(reader, P.FED_MAX_FRAME), timeout)
            if typ == P.T_ERROR and len(payload) >= 4:
                code = struct.unpack("<I", payload[:4])[0]
                if code in (P.ERR_BAD_REQ, P.ERR_VERSION) and version < 3:
                    raise ExtUnsupported()
                raise RemoteCode(code)
            if version >= 3:
                if typ != P.T_FED_HUBS_EXT3:
                    raise ValueError("not a signed v3 extended hubs answer")
                return [self.raw_from_ad(ad) for ad in ads.parse_hubs3(payload)]
            if typ != P.T_FED_HUBS_EXT:
                raise ValueError("not an extended hubs answer")
            tag = self.peer_tag(peer)
            hubs = P.parse_hubs_ext(payload)
            for h in hubs:
                if not h.origin:
                    h.origin = tag
                    h.hops = 0
            return hubs

    async def find_ext(self, peer: PeerState, code: bytes, depth: int, path: list[str], timeout: float, qid: bytes):
        timeout = self.ext_timeout(depth) + 0.3
        async with self.peer_control(peer, timeout) as (reader, writer, version):
            req = bytearray(code + bytes([depth, min(len(path), 255)]))
            for item in path[:255]:
                b = item.encode()[:255]
                req.append(len(b))
                req += b
            req += qid
            await P.write_frame(writer, P.frame(P.T_FED_FIND_EXT, bytes(req)))
            typ, payload = await asyncio.wait_for(P.read_frame(reader, P.FED_MAX_FRAME), timeout)
            if typ == P.T_ERROR and len(payload) >= 4:
                err = struct.unpack("<I", payload[:4])[0]
                if err in (P.ERR_BAD_REQ, P.ERR_VERSION) and version < 3:
                    raise ExtUnsupported()
                raise RemoteCode(err)
            if version >= 3:
                if typ != P.T_FED_HUBS_EXT3:
                    raise ValueError("not a signed v3 extended find answer")
                return [self.raw_from_ad(ad) for ad in ads.parse_hubs3(payload)]
            if typ != P.T_FED_HUBS_EXT:
                raise ValueError("not an extended find answer")
            tag = self.peer_tag(peer)
            hubs = P.parse_hubs_ext(payload)
            for h in hubs:
                if not h.origin:
                    h.origin = tag
                    h.hops = 0
            return hubs

    async def join_peer(self, peer: PeerState, room: bytes, link_proto: int, hub_id: int,
                        code: bytes | None, timeout: float):
        reader, writer, _version = await self.open_game(peer, REQUEST_TIMEOUT)
        try:
            c8 = (code or b"")[: P.CODE_LEN].ljust(P.CODE_LEN, b"\0")
            req = room + struct.pack("<H", link_proto) + P.u64(hub_id) + bytes([1 if code else 0]) + c8
            await P.write_frame(writer, P.frame(P.T_FED_JOIN, req))
            typ, payload = await asyncio.wait_for(P.read_frame(reader, P.FED_MAX_FRAME), timeout)
            if typ == P.T_ERROR and len(payload) >= 4:
                raise RemoteCode(struct.unpack("<I", payload[:4])[0])
            if typ != P.T_SPLICED or len(payload) < 12:
                raise ValueError("not a federation spliced answer")
            pair, secret = struct.unpack("<IQ", payload[:12])
            return _Outbound(reader, writer), pair, secret
        except Exception:
            writer.close()
            raise

    async def join_ext_peer(self, peer: PeerState, room: bytes, link_proto: int, origin: str,
                            hub_id: int, code: bytes | None, hops: int, timeout: float):
        reader, writer, _version = await self.open_game(peer, timeout)
        try:
            ob = origin.encode()[:255]
            c8 = (code or b"")[: P.CODE_LEN].ljust(P.CODE_LEN, b"\0")
            req = (room + struct.pack("<H", link_proto) + bytes([hops, len(ob)]) + ob
                   + P.u64(hub_id) + bytes([1 if code else 0]) + c8)
            await P.write_frame(writer, P.frame(P.T_FED_JOIN_EXT, req))
            typ, payload = await asyncio.wait_for(P.read_frame(reader, P.FED_MAX_FRAME), timeout)
            if typ == P.T_ERROR and len(payload) >= 4:
                raise RemoteCode(struct.unpack("<I", payload[:4])[0])
            if typ != P.T_SPLICED or len(payload) < 12:
                raise ValueError("join_ext: no spliced answer")
            pair, secret = struct.unpack("<IQ", payload[:12])
            return _Outbound(reader, writer), pair, secret
        except Exception:
            writer.close()
            raise

    async def federated_join(self, conn, hub: RemoteHub, room: bytes, link_proto: int,
                             code: bytes | None, budget: int, fed_player: bool, src_peer: int = -1):
        if hub.peer < 0 or hub.peer >= len(self.peers):
            await P.send_error(conn.writer, P.ERR_NOT_FOUND)
            return
        peer = self.peers[hub.peer]
        settings = self.srv.settings
        if not settings.serves(link_proto) or settings.group(hub.link_proto) != settings.group(link_proto):
            await P.send_error(conn.writer, P.ERR_NOT_FOUND)
            return
        invited = bool(code and P.code_ok(code) and hub.code and code[: P.CODE_LEN] == hub.code)
        if not invited and hub.room != room:
            await P.send_error(conn.writer, P.ERR_NOT_FOUND)
            return
        timeout = self.srv.cfg.handshake + 5 + (self.ext_timeout(budget) if budget else 0)
        try:
            if hub.hops == 0:
                stream, remote_pair, remote_secret = await self.join_peer(
                    peer, room, link_proto, hub.id, code, timeout
                )
            elif budget > 0:
                stream, remote_pair, remote_secret = await self.join_ext_peer(
                    peer, room, link_proto, hub.origin, hub.id, code, budget, timeout
                )
            else:
                raise RemoteCode(P.ERR_NOT_FOUND)
        except Exception as exc:
            code_out = P.ERR_NO_ANSWER
            if isinstance(exc, RemoteCode) and exc.code in (P.ERR_NOT_FOUND, P.ERR_BUSY, P.ERR_VERSION):
                code_out = exc.code
            self.srv.vlog("federation: join on %s: %s", peer.name, exc)
            await P.send_error(conn.writer, code_out)
            return
        try:
            host, port = _resolve(peer.addr)
            infos = await asyncio.get_running_loop().getaddrinfo(host, port, type=socket.SOCK_DGRAM)
            peer_udp = infos[0][4][:2]
        except OSError:
            await stream.close()
            await P.send_error(conn.writer, P.ERR_NOT_FOUND)
            return
        local_pair = 0
        # Direct UDP needs both games to know the same pair id. For a direct peer, reuse the peer's
        # pair id when it is free here; a collision keeps the legs distinct and relay-only.
        if remote_pair and remote_pair not in self.srv.pairs and remote_pair not in self.srv.bridges:
            local_pair = remote_pair
        while local_pair == 0 or local_pair in self.srv.pairs or local_pair in self.srv.bridges:
            local_pair = _rand32()
        local_secret = _rand64() or 1
        bridge = Bridge(local_pair, local_secret, src_peer if fed_player else -1, fed_player, hub.hops,
                        remote_pair, remote_secret, hub.peer, peer_udp, peer_udp[0],
                        _Bucket(self.srv.cfg.bandwidth, self.srv.cfg.bandwidth),
                        _Bucket(self.srv.cfg.bandwidth, self.srv.cfg.bandwidth))
        self.srv.bridges[local_pair] = bridge
        self.srv.bridge_by_remote[(remote_pair, remote_secret)] = local_pair
        self.joins += 1
        try:
            await P.write_frame(conn.writer, P.frame(P.T_SPLICED, P.u32(local_pair), P.u64(local_secret)))
            self.srv.udp_transport.sendto(
                P.UDP_MAGIC + P.u32(remote_pair) + P.u64(remote_secret), peer_udp
            )
            self.srv.vlog("federation: joined hub %016x on %s", hub.id, peer.name)
            await self.srv.splice(conn, stream)
        finally:
            self.srv.bridges.pop(local_pair, None)
            self.srv.bridge_by_remote.pop((remote_pair, remote_secret), None)
            self.punches.pop((remote_pair, remote_secret), None)

    # ---- transitive advertisements -------------------------------------

    def ext_timeout(self, depth: int) -> float:
        return min(REQUEST_TIMEOUT * (depth + 2), 10.0)

    @staticmethod
    def _local_for(version: int, raw: list[P.RawHub], signed: list[ads.HubAd]) -> list[P.RawHub]:
        if version >= 3:
            return [Federation.raw_from_ad(ad) for ad in signed]
        return raw

    async def list_ext_hubs(self, room: bytes, depth: int, path: list[str], qid: bytes,
                            version: int = 2) -> list[P.RawHub]:
        local = self._local_for(version, self.local_hubs(room), self.local_hub_ads(room))
        maximum = self.srv.cfg.federation_transitive
        if depth == 0 or maximum == 0 or self.identity.id in path:
            return local
        depth = min(depth, maximum)
        peers = list(self.peers)
        if not peers:
            return local
        if self.query_seen(qid):  # another path already brought this query here
            return local
        peers = peers[:FANOUT_MAX]  # a full mesh would multiply every query by its peer count
        next_path = path + [self.identity.id]
        avoid = self._avoid()
        tasks = {}
        for idx, peer in enumerate(peers):
            tag = self.peer_tag(peer)
            if tag == self.identity.id or tag in path:
                continue
            tasks[asyncio.create_task(self._list_ext_one(idx, room, depth - 1, next_path, qid))] = idx
        if not tasks:
            return local
        deadline = time.monotonic() + max(0.0, self.ext_timeout(depth) - 0.3)
        out = list(local)
        seen = {(h.origin, h.id) for h in out}
        while len(out) < P.FED_HUBS_MAX and tasks:
            left = deadline - time.monotonic()
            if left <= 0:
                break
            done, _ = await asyncio.wait(tasks, timeout=left, return_when=asyncio.FIRST_COMPLETED)
            if not done:
                break
            for task in done:
                idx = tasks.pop(task)
                peer_version = self.peers[idx].version if idx < len(self.peers) else version
                try:
                    hubs = task.result()
                except Exception:
                    continue
                if not hubs:
                    continue
                self.ingest(idx, room, hubs, 0, None, avoid, peer_version)
                tag = self.peer_tag(self.peers[idx]) if idx < len(self.peers) else ""
                for h in hubs:
                    if not h.origin:
                        h.origin = tag
                    if version >= 3 and h.ad is None:
                        continue
                    h.hops += 1
                    if h.ad is not None:
                        h.ad = replace(h.ad, hops=h.hops)
                    if h.hops > maximum or (h.origin, h.id) in seen:
                        continue
                    seen.add((h.origin, h.id))
                    out.append(h)
                    if len(out) >= P.FED_HUBS_MAX:
                        break
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        return out

    async def _list_ext_one(self, idx: int, room: bytes, depth: int, path: list[str], qid: bytes):
        async with self.out:
            peer = await self.ensure_peer(idx)
            if peer is None:
                raise ValueError("peer not resolved")
            try:
                return await self.list_ext(peer, room, depth, path, self.ext_timeout(depth) + 0.3, qid)
            except ExtUnsupported:
                return await self.list_peer(peer, room, self.ext_timeout(depth) + 0.3)

    async def find_ext_hubs(self, code: bytes, depth: int, path: list[str], qid: bytes,
                            version: int = 2) -> list[P.RawHub]:
        local = self._local_for(version, self.local_code(code), self.local_code_ads(code))
        maximum = self.srv.cfg.federation_transitive
        if depth == 0 or maximum == 0 or self.identity.id in path:
            return local
        depth = min(depth, maximum)
        peers = list(self.peers)
        if not peers:
            return local
        if self.query_seen(qid):
            return local
        peers = peers[:FANOUT_MAX]
        next_path = path + [self.identity.id]
        avoid = self._avoid()
        tasks = {}
        for idx, peer in enumerate(peers):
            tag = self.peer_tag(peer)
            if tag in path:
                continue
            tasks[asyncio.create_task(self._find_ext_one(idx, code, depth - 1, next_path, qid))] = idx
        if not tasks:
            return local
        deadline = time.monotonic() + max(0.0, self.ext_timeout(depth) - 0.3)
        out = list(local)
        seen = {(h.origin, h.id) for h in out}
        while len(out) < P.FED_HUBS_MAX and tasks:
            left = deadline - time.monotonic()
            if left <= 0:
                break
            done, _ = await asyncio.wait(tasks, timeout=left, return_when=asyncio.FIRST_COMPLETED)
            if not done:
                break
            for task in done:
                idx = tasks.pop(task)
                peer_version = self.peers[idx].version if idx < len(self.peers) else version
                try:
                    hubs = task.result()
                except Exception:
                    continue
                if not hubs:
                    continue
                self.ingest_find(idx, hubs, avoid, peer_version)
                tag = self.peer_tag(self.peers[idx]) if idx < len(self.peers) else ""
                for h in hubs:
                    if not h.origin:
                        h.origin = tag
                    if version >= 3 and h.ad is None:
                        continue
                    h.hops += 1
                    if h.ad is not None:
                        h.ad = replace(h.ad, hops=h.hops)
                    if h.hops > maximum or (h.origin, h.id) in seen:
                        continue
                    seen.add((h.origin, h.id))
                    out.append(h)
                    if len(out) >= P.FED_HUBS_MAX:
                        break
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        return out

    async def _find_ext_one(self, idx: int, code: bytes, depth: int, path: list[str], qid: bytes):
        async with self.out:
            peer = await self.ensure_peer(idx)
            if peer is None:
                raise ValueError("peer not resolved")
            try:
                return await self.find_ext(peer, code, depth, path, self.ext_timeout(depth) + 0.3, qid)
            except ExtUnsupported:
                return await self.find_peer(peer, code, self.ext_timeout(depth) + 0.3)

    # ---- presence sync --------------------------------------------------

    async def presence_supervisor(self):
        while True:
            if not self.srv.cfg.federation_presence:
                return
            for idx in range(len(self.peers)):
                if idx not in self._presence_started:
                    self._presence_started.add(idx)
                    self._presence_tasks.append(asyncio.create_task(self.presence_link(idx)))
            await asyncio.sleep(5)

    async def presence_link(self, idx: int):
        while True:
            if not self.srv.cfg.federation_presence or idx >= len(self.peers):
                return
            name = self.peers[idx].name
            try:
                await self.run_presence(idx)
            except asyncio.CancelledError:
                return
            except Exception as exc:
                log.warning("presence link %s: %s", name, exc)
            await asyncio.sleep(10)

    async def run_presence(self, idx: int):
        peer = await self.ensure_peer(idx)
        if peer is None:
            raise ValueError("peer not resolved")
        reader, writer, version = await self.open_control(peer, REQUEST_TIMEOUT)
        try:
            me = self.identity.id.encode()
            ext = True
            await P.write_frame(writer, P.frame(P.T_FED_PRESENCE_EXT,
                                                bytes([self.srv.cfg.federation_transitive, len(me)]), me))
            typ, payload = await asyncio.wait_for(P.read_frame(reader, P.FED_MAX_FRAME), REQUEST_TIMEOUT)
            if ext and typ == P.T_ERROR and len(payload) >= 4:
                err = struct.unpack("<I", payload[:4])[0]
                if err not in (P.ERR_BAD_REQ, P.ERR_VERSION) or version >= 3:
                    raise RemoteCode(err)
                # v2 peer that predates PRESENCE_EXT: reconnect for the plain stream.
                ext = False
                writer.close()
                reader, writer, version = await self.open_control(peer, REQUEST_TIMEOUT)
                await P.write_frame(writer, P.frame(P.T_FED_PRESENCE))
                typ, payload = await asyncio.wait_for(P.read_frame(reader, P.FED_MAX_FRAME), REQUEST_TIMEOUT)
            if typ == P.T_ERROR and len(payload) >= 4:
                raise RemoteCode(struct.unpack("<I", payload[:4])[0])
            if typ != P.T_FED_OK:
                raise ValueError("peer does not accept presence")
            self.presence_gen += 1
            tag = self.peer_tag(peer)
            await self.presence_session(_Outbound(reader, writer), self.presence_gen, ext,
                                        self.srv.cfg.federation_transitive if ext else 0, tag, tag)
        finally:
            writer.close()

    async def presence_session(self, conn, gen: int, ext: bool, depth: int, requester: str, peer_tag: str):
        self.srv.next_sub += 1
        sub = PresenceSub(self.srv.next_sub, ext, depth, requester, peer_tag, asyncio.Queue(maxsize=1024))
        self.srv.presence_subs.append(sub)
        snapshot = []
        local_ids = set()
        for fid, p in self.srv.online.items():
            local_ids.add(fid)
            snapshot.append(P.PresenceUpdate(fid, p.state, p.code, sorted(p.friends), sorted(p.removed),
                                             p.name, self.identity.id, 0, False))
        if ext:
            maxd = min(depth, self.srv.cfg.federation_transitive)
            for fid, r in self.remote_presence.items():
                if fid in local_ids or r.origin in (requester, self.identity.id):
                    continue
                if r.source in (requester, peer_tag):
                    continue
                hops = r.hops + 1
                if hops > maxd:
                    continue
                snapshot.append(P.PresenceUpdate(fid, r.state, r.code, sorted(r.friends), sorted(r.removed),
                                                 r.name, r.origin, hops, False))

        async def writer_task():
            try:
                for i in range(0, len(snapshot), 128):
                    await self._write_updates(conn.writer, ext, snapshot[i : i + 128])
                await self._write_updates(conn.writer, ext, [])
                while True:
                    try:
                        item = await asyncio.wait_for(sub.queue.get(), 20.0)
                        batch = [item]
                        while len(batch) < 128:
                            try:
                                batch.append(sub.queue.get_nowait())
                            except asyncio.QueueEmpty:
                                break
                        await self._write_updates(conn.writer, ext, batch)
                    except asyncio.TimeoutError:
                        await self._write_updates(conn.writer, ext, [])
            except (ConnectionError, OSError, asyncio.CancelledError):
                pass

        wt = asyncio.create_task(writer_task())
        try:
            while True:
                try:
                    typ, payload = await asyncio.wait_for(
                        P.read_frame(conn.reader, P.FED_MAX_FRAME), 120.0
                    )
                except (asyncio.TimeoutError, asyncio.IncompleteReadError, ConnectionError, ValueError):
                    break
                if typ not in (P.T_FED_PRESENCE_UPDATE, P.T_FED_PRESENCE_UPDATE_EXT):
                    break
                base = typ == P.T_FED_PRESENCE_UPDATE
                updates = P.parse_presence_updates(payload, not base)
                if not updates:
                    continue
                now = time.monotonic()
                for u in updates:
                    if base or not u.origin:
                        u.origin, u.hops = peer_tag, 0
                    if u.origin == self.identity.id:
                        continue
                    if u.hops > self.srv.cfg.federation_transitive:
                        continue
                    if u.gone:
                        old = self.remote_presence.get(u.id)
                        if old and old.origin == u.origin and old.hops >= u.hops:
                            del self.remote_presence[u.id]
                            self.srv.forward_remote(
                                P.PresenceUpdate(u.id, origin=old.origin, hops=old.hops, gone=True), peer_tag
                            )
                        continue
                    if len(self.remote_presence) >= self.srv.cfg.max_presence and u.id not in self.remote_presence:
                        continue
                    old = self.remote_presence.get(u.id)
                    if old and u.hops > old.hops:
                        old.seen = now
                        continue
                    self.remote_presence[u.id] = RemotePresence(
                        gen, u.origin, peer_tag, u.hops, u.state, u.code,
                        set(u.friends), set(u.removed), u.name, now
                    )
                    self.srv.forward_remote(u, peer_tag)
        finally:
            wt.cancel()
            await asyncio.gather(wt, return_exceptions=True)
            try:
                self.srv.presence_subs.remove(sub)
            except ValueError:
                pass
            for fid, r in list(self.remote_presence.items()):
                if r.gen == gen:
                    del self.remote_presence[fid]
                    self.srv.forward_remote(
                        P.PresenceUpdate(fid, origin=r.origin, hops=r.hops, gone=True), peer_tag
                    )

    async def _write_updates(self, writer, ext: bool, items: list[P.PresenceUpdate]):
        typ = P.T_FED_PRESENCE_UPDATE_EXT if ext else P.T_FED_PRESENCE_UPDATE
        await P.write_frame(writer, P.frame(typ, P.encode_presence_updates(items, ext)))

    # ---- federated direct UDP (hole punching) ---------------------------

    def peer_index(self, tag: str) -> int:
        for idx, peer in enumerate(self.peers):
            if peer.cfg.key == tag or peer.name == tag or (not peer.cfg.key and peer.cfg.name == tag):
                return idx
        return -1

    @staticmethod
    def punch_dkey(key: tuple[int, int]) -> int:
        raw = struct.pack("<IQ", key[0], key[1])
        digest = hashlib.sha256(b"MHGU federation direct:" + raw).digest()
        value = struct.unpack("<Q", digest[:8])[0]
        return value or 1

    def punch_ttl(self) -> int:
        return max(1, self.srv.cfg.federation_transitive)

    def punch_resolve(self, key: tuple[int, int]):
        local = self.srv.bridge_by_remote.get(key)
        if local is not None:
            b = self.srv.bridges.get(local)
            if b is not None:
                if b.player_is_peer:
                    if b.local_peer >= 0:
                        return {"game": False, "next_peer": b.local_peer,
                                "next_key": (b.local, b.local_secret), "hops": b.hops}
                else:
                    return {"game": True, "local_pair": b.local, "local_secret": b.local_secret,
                            "local_addr": b.player, "hops": b.hops}
        b = self.srv.bridges.get(key[0])
        if b is not None and b.local_secret == key[1]:
            if b.player_is_peer:
                if b.peer >= 0:
                    return {"game": False, "next_peer": b.peer,
                            "next_key": (b.remote, b.remote_secret), "hops": b.hops}
            else:
                return {"game": True, "local_pair": b.local, "local_secret": b.local_secret,
                        "local_addr": b.player, "hops": b.hops}
        p = self.srv.pairs.get(key[0])
        if p is not None and p.fed_player and p.secrets[1] == key[1]:
            return {"game": True, "local_pair": p.id, "local_secret": p.secrets[0],
                    "local_addr": p.addrs[0], "hops": 0}
        return None

    def start_local_punch(self, key: tuple[int, int], local_pair: int, local_secret: int,
                          local_addr, hops: int, peer: int):
        if local_addr is None or local_pair != key[0]:
            return
        state = self.punches.get(key)
        if state is None:
            state = PunchState(key)
            self.punches[key] = state
        state.local_asked = True
        state.local_pair, state.local_secret, state.local_addr, state.hops = (
            local_pair, local_secret, local_addr, hops)
        if state.peer < 0:
            state.peer = peer
        if peer >= 0:
            state.peer = peer
        ext = hops > 0
        if state.dkey == 0 and not ext:
            state.dkey = self.punch_dkey(key)
        remote = state.remote_addr
        dkey = state.dkey
        need_addr = state.remote_asked and state.sent_addr != _addr_text(local_addr) and (not ext or dkey != 0)
        need_ask = not state.remote_asked
        loop = asyncio.get_running_loop()
        if need_addr:
            loop.create_task(self.send_punch_addr(state.peer, key, local_addr, dkey, ext, hops, hops))
        if remote is not None:
            self.send_direct_answer(local_pair, local_secret, local_addr, remote, dkey)
        if need_ask:
            loop.create_task(self.send_punch_ask(state.peer, key, ext, hops, hops))

    async def send_punch_ask(self, peer: int, key: tuple[int, int], ext: bool, hops: int, back: int):
        if peer < 0:
            return
        try:
            reader, writer, _version = await self.open_control(self.peers[peer], REQUEST_TIMEOUT)
            try:
                payload = struct.pack("<IQ", *key)
                typ = T_FED_PUNCH_ASK
                if ext:
                    payload += bytes([hops, back])
                    typ = T_FED_PUNCH_ASK_EXT
                await P.write_frame(writer, P.frame(typ, payload))
                rtyp, reply = await asyncio.wait_for(P.read_frame(reader, P.FED_MAX_FRAME), REQUEST_TIMEOUT)
            finally:
                writer.close()
            if rtyp in (T_FED_PUNCH_ADDR, T_FED_PUNCH_ADDR_EXT):
                self.punch_addr_received(peer, key, reply, rtyp == T_FED_PUNCH_ADDR_EXT)
        except (OSError, asyncio.TimeoutError, ValueError, RemoteCode) as exc:
            log.debug("punch ask %s: %s", key, exc)

    async def send_punch_addr(self, peer: int, key: tuple[int, int], addr, dkey: int,
                              ext: bool, hops: int, back: int):
        if peer < 0 or addr is None:
            return
        try:
            reader, writer, _version = await self.open_control(self.peers[peer], REQUEST_TIMEOUT)
            try:
                payload = (struct.pack("<IQ", *key) + socket.inet_aton(addr[0])
                           + struct.pack(">H", addr[1]) + P.u64(dkey))
                typ = T_FED_PUNCH_ADDR
                if ext:
                    payload += bytes([hops, back])
                    typ = T_FED_PUNCH_ADDR_EXT
                await P.write_frame(writer, P.frame(typ, payload))
                await asyncio.wait_for(P.read_frame(reader, P.FED_MAX_FRAME), REQUEST_TIMEOUT)
            finally:
                writer.close()
            state = self.punches.get(key)
            if state is not None:
                state.sent_addr = _addr_text(addr)
        except (OSError, asyncio.TimeoutError, ValueError, RemoteCode) as exc:
            log.debug("punch addr %s: %s", key, exc)

    async def _serve_punch_ask(self, conn, peer_tag: str, key: tuple[int, int],
                               ext: bool, hops: int, back: int):
        hit = self.punch_resolve(key)
        if hit is None:
            await P.send_error(conn.writer, P.ERR_NOT_FOUND)
            return
        src_peer = self.peer_index(peer_tag)
        if not hit["game"]:
            if src_peer < 0:
                await P.write_frame(conn.writer, P.frame(P.T_FED_OK))
                return
            if not ext:
                ext, hops, back = True, self.punch_ttl(), self.punch_ttl()
            if hops > 0:
                asyncio.get_running_loop().create_task(
                    self.forward_punch_ask(src_peer, key, hit["next_peer"], hit["next_key"], hops - 1, back)
                )
            await P.write_frame(conn.writer, P.frame(P.T_FED_OK))
            return
        state = self.punches.get(key)
        if state is None:
            state = PunchState(key)
            self.punches[key] = state
        state.remote_asked = True
        state.hops = hit["hops"]
        if state.peer < 0:
            state.peer = src_peer
        if state.local_asked and state.local_addr is not None and (state.dkey != 0 or not ext):
            if state.dkey == 0:
                state.dkey = self.punch_dkey(key)
            state.sent_addr = _addr_text(state.local_addr)
            await self._write_punch_addr(conn.writer, key, state.local_addr, state.dkey, ext, back, back)
            return
        await P.write_frame(conn.writer, P.frame(P.T_FED_OK))

    async def _write_punch_addr(self, writer, key: tuple[int, int], addr, dkey: int,
                                ext: bool, hops: int, back: int):
        payload = (struct.pack("<IQ", *key) + socket.inet_aton(addr[0])
                   + struct.pack(">H", addr[1]) + P.u64(dkey))
        typ = T_FED_PUNCH_ADDR
        if ext:
            payload += bytes([hops, back])
            typ = T_FED_PUNCH_ADDR_EXT
        await P.write_frame(writer, P.frame(typ, payload))

    async def _serve_punch_addr(self, conn, peer_tag: str, key: tuple[int, int], addr,
                                dkey: int, ext: bool, hops: int, back: int):
        hit = self.punch_resolve(key)
        if hit is None:
            await P.send_error(conn.writer, P.ERR_NOT_FOUND)
            return
        src_peer = self.peer_index(peer_tag)
        if not hit["game"]:
            if src_peer < 0:
                await P.write_frame(conn.writer, P.frame(P.T_FED_OK))
                return
            if not ext:
                ext, hops, back = True, self.punch_ttl(), self.punch_ttl()
            if hops > 0:
                asyncio.get_running_loop().create_task(
                    self.forward_punch_addr(hit["next_peer"], hit["next_key"], addr, dkey, hops - 1, back)
                )
            await P.write_frame(conn.writer, P.frame(P.T_FED_OK))
            return
        state = self.punches.get(key)
        if state is None:
            state = PunchState(key)
            self.punches[key] = state
        state.remote_asked = True
        state.remote_addr = addr
        state.hops = hit["hops"]
        if state.peer < 0:
            state.peer = src_peer
        if dkey:
            state.dkey = dkey
        if state.dkey == 0 and not ext:
            state.dkey = self.punch_dkey(key)
        local = state.local_addr
        answer = state.local_asked and local is not None
        need_addr = (state.local_asked and local is not None
                     and state.sent_addr != _addr_text(local) and (not ext or state.dkey != 0))
        if answer:
            self.send_direct_answer(hit["local_pair"], hit["local_secret"], local, addr, state.dkey)
        if need_addr:
            asyncio.get_running_loop().create_task(
                self.send_punch_addr(src_peer, key, local, state.dkey, ext, back, back)
            )
        await P.write_frame(conn.writer, P.frame(P.T_FED_OK))

    def punch_addr_received(self, peer: int, key: tuple[int, int], payload: bytes, ext: bool):
        if len(payload) < 26:
            return
        addr = (socket.inet_ntoa(payload[12:16]), struct.unpack(">H", payload[16:18])[0])
        dkey = struct.unpack("<Q", payload[18:26])[0]
        hit = self.punch_resolve(key)
        if hit is None or not hit["game"]:
            return
        state = self.punches.get(key)
        if state is None:
            state = PunchState(key)
            self.punches[key] = state
        state.remote_asked = True
        state.remote_addr = addr
        state.hops = hit["hops"]
        if state.peer < 0:
            state.peer = peer
        if dkey:
            state.dkey = dkey
        if state.dkey == 0 and not ext:
            state.dkey = self.punch_dkey(key)
        local = state.local_addr
        answer = state.local_asked and local is not None
        need_addr = (state.local_asked and local is not None
                     and state.sent_addr != _addr_text(local) and (not ext or state.dkey != 0))
        if answer:
            self.send_direct_answer(hit["local_pair"], hit["local_secret"], local, addr, state.dkey)
        if need_addr:
            asyncio.get_running_loop().create_task(
                self.send_punch_addr(peer, key, local, state.dkey, ext, state.hops, state.hops)
            )

    async def forward_punch_ask(self, from_peer: int, from_key: tuple[int, int],
                                to_peer: int, to_key: tuple[int, int], hops: int, back: int):
        if to_peer < 0:
            return
        try:
            reader, writer, _version = await self.open_control(self.peers[to_peer], REQUEST_TIMEOUT)
            try:
                payload = struct.pack("<IQ", *to_key) + bytes([hops, back])
                await P.write_frame(writer, P.frame(T_FED_PUNCH_ASK_EXT, payload))
                typ, reply = await asyncio.wait_for(P.read_frame(reader, P.FED_MAX_FRAME), REQUEST_TIMEOUT)
            finally:
                writer.close()
            if typ in (T_FED_PUNCH_ADDR, T_FED_PUNCH_ADDR_EXT) and len(reply) >= 26:
                addr = (socket.inet_ntoa(reply[12:16]), struct.unpack(">H", reply[16:18])[0])
                dkey = struct.unpack("<Q", reply[18:26])[0]
                await self.send_punch_addr(from_peer, from_key, addr, dkey, True, back, back)
        except (OSError, asyncio.TimeoutError, ValueError, RemoteCode):
            pass

    async def forward_punch_addr(self, to_peer: int, to_key: tuple[int, int], addr,
                                 dkey: int, hops: int, back: int):
        if to_peer < 0:
            return
        try:
            reader, writer, _version = await self.open_control(self.peers[to_peer], REQUEST_TIMEOUT)
            try:
                payload = (struct.pack("<IQ", *to_key) + socket.inet_aton(addr[0])
                           + struct.pack(">H", addr[1]) + P.u64(dkey) + bytes([hops, back]))
                await P.write_frame(writer, P.frame(T_FED_PUNCH_ADDR_EXT, payload))
                await asyncio.wait_for(P.read_frame(reader, P.FED_MAX_FRAME), REQUEST_TIMEOUT)
            finally:
                writer.close()
        except (OSError, asyncio.TimeoutError, ValueError, RemoteCode):
            pass

    def send_direct_answer(self, local_pair: int, local_secret: int, local_addr, remote_addr, dkey: int):
        if local_addr is None or remote_addr is None or self.srv.udp_transport is None:
            return
        try:
            ip4 = socket.inet_aton(remote_addr[0])
        except OSError:
            return
        answer = (P.PEER_ANSWER + struct.pack("<IQ", local_pair, local_secret) + ip4
                  + struct.pack(">H", remote_addr[1]) + b"\0\0" + P.u64(dkey))
        self.srv.udp_transport.sendto(answer, local_addr)

    def advertised_endpoint(self) -> str:
        if self.srv.cfg.advertise:
            return self.srv.cfg.advertise
        try:
            return f"{self.srv.addr[0]}:{self.srv.addr[1]}"
        except Exception:
            return ""

    def auto_add_inbound(self, p: Peer, public: bytes = b"", version: int = 2):
        if not self.srv.cfg.federation_auto or not p.addr:
            return
        if len(self.peers) >= self.srv.cfg.federation_auto_max or self.identity.id == p.key or self.has_peer(p.key, p.addr):
            return
        if not p.key.startswith(P.FED_ID_PREFIX):
            return
        if not p.name:
            p.name = p.addr
        if p.key not in self.srv.cfg.federation_allow:
            self.srv.cfg.federation_allow.append(p.key)
        self.srv.cfg.federate.append(p)
        state = self.add_peer(p)
        if state is not None:
            state.public = public
            state.control = p.control
            state.version = version
            state.degraded = version < 3
        self.srv.note(f"federation: auto-added inbound peer {p.name} at {p.addr}")
        try:
            save_state(self.srv.cfg)
        except OSError as exc:
            log.warning("federation: saving auto peer: %s", exc)

    # ---- peer introductions (gossip) ------------------------------------

    def peer_list(self, except_tag: str = "") -> list[Peer]:
        out = []
        for p in self.peers:
            if except_tag and (p.cfg.key == except_tag or p.name == except_tag):
                continue
            addr = p.addr or p.cfg.addr
            if addr:
                out.append(Peer(addr, name=p.name, key=p.cfg.key))
        return out

    def peer_ads(self, except_tag: str = "") -> list[ads.PeerAd]:
        now = int(time.time())
        out = []
        for p in self.peers:
            if not p.cfg.key or len(p.public) != 32:
                continue
            if except_tag and (p.cfg.key == except_tag or p.name == except_tag):
                continue
            addr = p.addr or p.cfg.addr
            if not addr or addr.startswith(("http://", "https://")):
                continue
            control = p.control or self.control_endpoint(p)
            out.append(ads.PeerAd(p.cfg.key, p.public, addr, control, p.name, now))
        return out

    @staticmethod
    def encode_peer_list(peers: list[Peer]) -> bytes:
        out = bytearray(P.u32(min(len(peers), 256)))
        for p in peers[:256]:
            for field in (p.key.encode(), p.addr.encode(), p.name.encode()):
                field = field[:255]
                out.append(len(field))
                out += field
        return bytes(out)

    @staticmethod
    def parse_peer_list(payload: bytes) -> list[Peer]:
        if len(payload) < 4:
            return []
        count = min(struct.unpack("<I", payload[:4])[0], 256)
        at = 4
        out = []
        for _ in range(count):
            fields = []
            for _ in range(3):
                if at >= len(payload):
                    return out
                length = payload[at]
                at += 1
                if at + length > len(payload):
                    return out
                fields.append(payload[at : at + length].decode("utf-8", "replace"))
                at += length
            out.append(Peer(fields[1], name=fields[2], key=fields[0]))
        return out

    async def request_peer_list(self, idx: int):
        """Returns ``(version, items)``; v3 items are signed PeerAd objects."""
        peer = await self.ensure_peer(idx)
        if peer is None:
            raise ValueError("peer not resolved")
        reader, writer, version = await self.open_control(peer, REQUEST_TIMEOUT)
        try:
            if version >= 3:
                await P.write_frame(writer, P.frame(P.T_FED_PEERS3))
                typ, payload = await asyncio.wait_for(P.read_frame(reader, P.FED_MAX_FRAME), REQUEST_TIMEOUT)
                if typ == P.T_ERROR and len(payload) >= 4:
                    raise RemoteCode(struct.unpack("<I", payload[:4])[0])
                if typ != P.T_FED_PEERS3_SIG:
                    raise ValueError("not a signed peer list answer")
                signed = ads.parse_peers3_sig(payload)
                if signed is None:
                    raise ValueError("malformed signed peer list")
                if peer.cfg.key and signed.id != peer.cfg.key:
                    raise ValueError("peer list signed by another server")
                if not signed.verify():
                    raise ValueError("peer list signature is invalid")
                return 3, signed.peers()
            await P.write_frame(writer, P.frame(T_FED_PEERS))
            typ, payload = await asyncio.wait_for(P.read_frame(reader, P.FED_MAX_FRAME), REQUEST_TIMEOUT)
            if typ == P.T_ERROR and len(payload) >= 4:
                raise RemoteCode(struct.unpack("<I", payload[:4])[0])
            if typ == T_FED_PEERS3 or typ == P.T_FED_PEERS3_SIG:
                raise ValueError("unsigned peer list expected for v2")
            if typ != T_FED_PEERS:
                raise ValueError("not a peer list answer")
            return 2, self.parse_peer_list(payload)
        finally:
            writer.close()

    async def gossip_once(self):
        if not self.peers:
            return
        tasks = [asyncio.create_task(self.request_peer_list(i)) for i in range(len(self.peers))]
        answers = await asyncio.gather(*tasks, return_exceptions=True)
        self_id = self.identity.id
        self_addr = f"{self.srv.addr[0]}:{self.srv.addr[1]}"
        now = int(time.time())
        added = False
        for result in answers:
            if isinstance(result, Exception):
                continue
            version, items = result
            for p in items:
                if version >= 3:
                    if p.id == self_id or not p.fingerprint_ok():
                        continue
                    if not ads.in_window(p.issued_at, now):
                        continue
                    self.introduced[p.id] = p
                    self.origin_keys[p.id] = p.public
                    key, addr, control, public, name = p.id, p.addr, p.control, p.public, p.name
                else:
                    key, addr, control, public, name = p.key, p.addr, "", b"\0" * 32, p.name
                if not addr or not key or key == self_id or addr == self_addr:
                    continue
                self.candidates[key] = Candidate(key, name or key, addr, public, time.monotonic(),
                                                 self.has_peer(key, addr))
                if not self.srv.cfg.federation_auto:
                    continue
                if len(self.peers) >= self.srv.cfg.federation_auto_max:
                    break
                if self.has_peer(key, addr):
                    continue
                if not key.startswith(P.FED_ID_PREFIX):
                    continue
                peer = Peer(addr, name=name or addr, key=key, control=control)
                if key not in self.srv.cfg.federation_allow:
                    self.srv.cfg.federation_allow.append(key)
                self.srv.cfg.federate.append(peer)
                state = self.add_peer(peer)
                if state is not None:
                    state.public = public
                    state.control = control
                    state.version = version
                    state.degraded = version < 3
                candidate = self.candidates.get(key)
                if candidate is not None:
                    candidate.configured = True
                self.srv.note(f"federation: auto-added peer {peer.name} at {addr}")
                added = True
        if added:
            try:
                save_state(self.srv.cfg)
            except OSError as exc:
                log.warning("federation: saving auto peers: %s", exc)

    def has_peer(self, key: str, addr: str) -> bool:
        return any((key and p.cfg.key == key) or (addr and (p.cfg.addr == addr or p.addr == addr))
                   for p in self.peers)

    async def gossip_loop(self):
        while True:
            try:
                await self.gossip_once()
            except Exception:
                pass
            await asyncio.sleep(30)

    # ---- discovery / well-known / approvals -----------------------------

    def beacon(self, endpoint: str, name: str) -> bytes:
        ident = self.identity.id.encode()
        ep = endpoint.encode()
        nm = name.encode()[:64]
        body = (DISCOVERY_MAGIC + struct.pack("<H", 1) + bytes([len(ident)]) + ident
                + self.identity.public + bytes([len(ep)]) + ep + bytes([len(nm)]) + nm)
        return body + self.identity.sign(body)

    @staticmethod
    def parse_beacon(data: bytes):
        if len(data) < 8 + 2 + 1 + 1 + 32 + 1 + 1 + 64 or data[:8] != DISCOVERY_MAGIC:
            return None
        if struct.unpack("<H", data[8:10])[0] != 1:
            return None
        at = 10
        il = data[at]
        at += 1
        if at + il + 32 + 1 > len(data):
            return None
        ident = data[at : at + il].decode("utf-8", "replace")
        at += il
        public = data[at : at + 32]
        at += 32
        el = data[at]
        at += 1
        if at + el + 1 > len(data):
            return None
        endpoint = data[at : at + el].decode("utf-8", "replace")
        at += el
        nl = data[at]
        at += 1
        if at + nl + 64 > len(data):
            return None
        name = data[at : at + nl].decode("utf-8", "replace")
        at += nl
        sig = data[at : at + 64]
        if identity_id(public) != ident or not Identity.verify(public, sig, data[:at]):
            return None
        return ident, name, endpoint, public

    async def discovery(self):
        loop = asyncio.get_running_loop()
        transport = None

        class Proto(asyncio.DatagramProtocol):
            def connection_made(self_, tr):
                nonlocal transport
                transport = tr

            def datagram_received(self_, data, addr):
                parsed = Federation.parse_beacon(data)
                if not parsed:
                    return
                ident, name, endpoint, public = parsed
                if ident == self.identity.id:
                    return
                host, _, port = endpoint.rpartition(":")
                port = port if port.isdigit() else "39510"
                if host in ("", "0.0.0.0", "::"):
                    host = addr[0]
                caddr = f"{host}:{port}"
                configured = any(p.cfg.key == ident or p.cfg.addr == caddr for p in self.peers)
                new = ident not in self.candidates
                self.candidates[ident] = Candidate(ident, name or ident, caddr, public, time.monotonic(), configured)
                if new:
                    self.srv.note(f"federation: discovered candidate {ident} at {caddr}")

        try:
            await loop.create_datagram_endpoint(Proto, local_addr=("0.0.0.0", DISCOVERY_PORT))
        except OSError as exc:
            log.warning("LAN discovery off: UDP %d is in use (%s)", DISCOVERY_PORT, exc)
            return
        endpoint = self.srv.cfg.advertise or (
            ("0.0.0.0" + self.srv.cfg.addr) if self.srv.cfg.addr.startswith(":") else self.srv.cfg.addr
        )
        name = self.srv.cfg.federation_name or self.identity.id
        while True:
            beacon = self.beacon(endpoint, name)
            transport.sendto(beacon, ("255.255.255.255", DISCOVERY_PORT))
            transport.sendto(beacon, ("127.0.0.1", DISCOVERY_PORT))
            await asyncio.sleep(DISCOVERY_EVERY)

    def well_known(self) -> str:
        endpoint = self.srv.cfg.advertise or (
            ("127.0.0.1" + self.srv.cfg.addr) if self.srv.cfg.addr.startswith(":") else self.srv.cfg.addr
        )
        capabilities = ["list", "find", "join", "identity"]
        if self.srv.control_port:
            capabilities += ["tls-control", "signed-ads", "peers3"]
        return json.dumps({
            "server_id": self.identity.id,
            "endpoint": endpoint,
            "control_endpoint": self.well_known_control(),
            "versions": [3, 2],
            "min_version": self.srv.cfg.federation_min_version,
            "keys": [{"key_id": self.identity.id, "public_key": hex_bytes(self.identity.public)}],
            "capabilities": capabilities,
        }, separators=(",", ":"))

    def federation_views(self):
        return {
            "min_version": self.srv.cfg.federation_min_version,
            "control_endpoint": self.well_known_control(),
            "tls": bool(self.srv.control_port),
            "introduced": len(self.introduced),
        }

    def peer_views(self):
        return [{
            "name": p.name, "addr": p.cfg.addr,
            "control": p.control or self.control_endpoint(p),
            "version": p.version,
            "degraded": p.degraded or (p.version == 2),
            "signed": p.version >= 3,
            "online": bool(p.last_ok and not p.last_error),
            "rtt_ms": p.rtt_ms, "hubs": p.hubs, "error": p.last_error or None,
        } for p in self.peers]

    def candidate_views(self):
        now = time.monotonic()
        return [{
            "id": c.id, "name": c.name, "addr": c.addr, "age": int(now - c.seen),
            "configured": c.configured, "public_key": hex_bytes(c.public),
        } for c in self.candidates.values()]

    def approve_candidate(self, ident: str) -> str:
        candidate = self.candidates.get(ident)
        if candidate is None:
            raise ValueError("that candidate is no longer known")
        if ident not in self.srv.cfg.federation_allow:
            self.srv.cfg.federation_allow.append(ident)
        if not any(p.cfg.key == ident or p.cfg.addr == candidate.addr for p in self.peers):
            peer = Peer(candidate.addr, name=candidate.name, key=ident)
            self.srv.cfg.federate.append(peer)
            self.add_peer(peer)
        candidate.configured = True
        self.srv.note(f"admin: approved federation candidate {ident}")
        return save_state(self.srv.cfg)

    def load_state(self):
        before = len(self.srv.cfg.federate)
        load_state(self.srv.cfg, self)
        for peer in self.srv.cfg.federate[before:]:
            self.add_peer(peer)


class ExtUnsupported(Exception):
    """The peer does not accept extended (transitive) requests: fall back to a direct list."""


class RemoteCode(Exception):
    def __init__(self, code: int):
        super().__init__(f"peer error {code}")
        self.code = code


class _Bucket:
    """Small token bucket used by federation bridges (server.Bucket to avoid a cycle)."""

    def __init__(self, rate: float, burst: float):
        self.rate, self.burst = rate, burst
        self.tokens = burst
        self.last = time.monotonic()

    def take(self, n: float) -> bool:
        now = time.monotonic()
        self.tokens = min(self.burst, self.tokens + (now - self.last) * self.rate)
        self.last = now
        if self.tokens < n:
            return False
        self.tokens -= n
        return True


class _Outbound:
    def __init__(self, reader, writer):
        self.reader, self.writer = reader, writer
        self.ip = ""

    async def close(self):
        if not self.writer.is_closing():
            self.writer.close()
            try:
                await self.writer.wait_closed()
            except (ConnectionError, OSError):
                pass


def fetch_well_known(url: str) -> tuple[str, str, str, bytes]:
    if not url.startswith("http://"):
        raise ValueError("only http:// well-known URLs are supported (put TLS in front)")
    request = urllib.request.Request(url.rstrip("/") + "/.well-known/mhgu-federation")
    with urllib.request.urlopen(request, timeout=3) as response:
        doc = json.loads(response.read(64 << 10))
    key_hex = doc["keys"][0]["public_key"]
    public = unhex(key_hex)
    if public is None or len(public) != 32:
        raise ValueError("public_key is not 32 bytes of hex")
    control = doc.get("control_endpoint") or ""
    return doc["server_id"], doc["endpoint"], control, public


def load_state(cfg, fed: Federation):
    if not cfg.federation_state:
        return
    try:
        text = open(cfg.federation_state, encoding="utf-8").read()
    except FileNotFoundError:
        return
    except OSError as exc:
        log.warning("federation: %s: %s", cfg.federation_state, exc)
        return
    for line in text.splitlines():
        fields = line.strip().split()
        if not fields or fields[0].startswith("#") or len(fields) < 2 or not fields[1].startswith("ed25519:"):
            continue
        if fields[0] == "allow":
            if fields[1] not in cfg.federation_allow:
                cfg.federation_allow.append(fields[1])
        elif fields[0] == "peer" and len(fields) >= 3:
            addr = fields[2]
            rest = fields[3:]
            control = ""
            if rest and rest[-1].startswith("control="):
                control = rest[-1][len("control="):]
                rest = rest[:-1]
            name = " ".join(rest)
            if not any(p.key == fields[1] or p.addr == addr for p in cfg.federate):
                cfg.federate.append(Peer(addr, name=name, key=fields[1], control=control))


def save_state(cfg) -> str:
    if not cfg.federation_state:
        return ""
    lines = ["# mhgu-hub federation approvals (edited by the admin page; one id per line)"]
    seen = set()
    for ident in cfg.federation_allow:
        if ident not in seen:
            seen.add(ident)
            lines.append(f"allow {ident}")
    peers = set()
    for p in cfg.federate:
        if p.key.startswith("ed25519:") and p.key not in peers:
            peers.add(p.key)
            line = f"peer {p.key} {p.addr} {p.name}"
            if p.control:
                line += f" control={p.control}"
            lines.append(line)
    tmp = cfg.federation_state + ".new"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    os.chmod(tmp, 0o600)
    os.replace(tmp, cfg.federation_state)
    return ""


def normalize_endpoint(endpoint: str, from_ip: str) -> str:
    host, sep, port = endpoint.rpartition(":")
    if not sep or not port.isdigit():
        return endpoint
    host = host.strip("[]")
    if host in ("", "0.0.0.0", "::", "127.0.0.1"):
        host = from_ip
    return f"{host}:{port}"


def _addr_text(addr) -> str:
    return f"{addr[0]}:{addr[1]}"
