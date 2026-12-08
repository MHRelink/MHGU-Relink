# SPDX-License-Identifier: GPL-3.0-only
# Based on the MIT-licensed original hub server, Copyright (c) 2026 Rokk; MIT notice kept in LICENSE-MIT as attribution.

"""MHGF v3 signed advertisements: HubAd and PeerAd.

Wire formats follow ``docs/FEDERATION-V3.md`` section 4 and stay byte-compatible
with ``server/federated/rust/src/protocol.rs``:

    HubAd = u8 origin_len | origin | pk[32] | u8 hops | room[16]
            | u64 hub_id | u16 link_proto | code[8] | NetworkInfo[0x480]
            | u64 issued_at | sig[64]

``hops`` is deliberately outside the signature: a forwarding server may only
raise it, never touch the origin's metadata. The signature covers
``"MHGU federation hub ad v3"`` | origin | pk | room | hub_id | link_proto |
code | NetworkInfo | issued_at.
"""

from __future__ import annotations

import struct
import time
from dataclasses import dataclass

from . import protocol as P
from .identity import Identity, identity_id


def now_unix() -> int:
    return int(time.time())


def in_window(issued_at: int, now: int | None = None, window: int = P.FED_AD_WINDOW) -> bool:
    now = now_unix() if now is None else now
    return abs(now - issued_at) <= window


def _fit(data: bytes, size: int) -> bytes:
    return bytes(data)[:size].ljust(size, b"\0")


@dataclass
class HubAd:
    origin: str
    public: bytes
    hops: int
    room: bytes
    hub_id: int
    link_proto: int
    code: bytes
    info: bytes
    issued_at: int
    sig: bytes = b""

    @staticmethod
    def message(origin: str, public: bytes, room: bytes, hub_id: int, link_proto: int,
                code: bytes, info: bytes, issued_at: int) -> bytes:
        return (
            P.FED_HUB_AD_SALT
            + origin.encode()
            + bytes(public)[:32]
            + _fit(room, 16)
            + P.u64(hub_id)
            + struct.pack("<H", link_proto)
            + _fit(code, P.CODE_LEN)
            + _fit(info, P.NETINFO_SIZE)
            + P.u64(issued_at)
        )

    @classmethod
    def create(cls, identity: Identity, room: bytes, hub_id: int, link_proto: int, code: bytes,
               info: bytes, hops: int = 0, issued_at: int | None = None) -> "HubAd":
        issued = now_unix() if issued_at is None else int(issued_at)
        msg = cls.message(identity.id, identity.public, room, hub_id, link_proto, code, info, issued)
        return cls(
            origin=identity.id,
            public=identity.public,
            hops=int(hops) & 0xFF,
            room=_fit(room, 16),
            hub_id=hub_id,
            link_proto=link_proto,
            code=_fit(code, P.CODE_LEN),
            info=_fit(info, P.NETINFO_SIZE),
            issued_at=issued,
            sig=identity.sign(msg),
        )

    def signing_bytes(self) -> bytes:
        return self.message(self.origin, self.public, self.room, self.hub_id,
                            self.link_proto, self.code, self.info, self.issued_at)

    def verify(self, now: int | None = None) -> bool:
        if len(self.public) != 32 or len(self.sig) != 64:
            return False
        if identity_id(self.public) != self.origin:
            return False
        if not in_window(self.issued_at, now):
            return False
        if not P.info_ok(self.info):
            return False
        if any(self.code) and not P.code_ok(self.code):
            return False
        return Identity.verify(self.public, self.sig, self.signing_bytes())

    def encode(self) -> bytes:
        origin = self.origin.encode()[:255]
        return (
            bytes([len(origin)])
            + origin
            + bytes(self.public)[:32]
            + bytes([int(self.hops) & 0xFF])
            + _fit(self.room, 16)
            + P.u64(self.hub_id)
            + struct.pack("<H", self.link_proto)
            + _fit(self.code, P.CODE_LEN)
            + _fit(self.info, P.NETINFO_SIZE)
            + P.u64(self.issued_at)
            + bytes(self.sig)[:64]
        )

    @classmethod
    def decode(cls, payload: bytes, at: int = 0) -> tuple["HubAd", int] | None:
        fixed = 1 + 32 + 1 + 16 + 8 + 2 + P.CODE_LEN + P.NETINFO_SIZE + 8 + 64
        if len(payload) - at < fixed:
            return None
        start = at
        olen = payload[at]
        at += 1
        if at + olen + (fixed - 1) > len(payload):
            return None
        origin = payload[at : at + olen].decode("utf-8", "replace")
        at += olen
        public = payload[at : at + 32]
        at += 32
        hops = payload[at]
        at += 1
        room = payload[at : at + 16]
        at += 16
        hub_id = struct.unpack("<Q", payload[at : at + 8])[0]
        at += 8
        link_proto = struct.unpack("<H", payload[at : at + 2])[0]
        at += 2
        code = payload[at : at + P.CODE_LEN]
        at += P.CODE_LEN
        info = payload[at : at + P.NETINFO_SIZE]
        at += P.NETINFO_SIZE
        issued_at = struct.unpack("<Q", payload[at : at + 8])[0]
        at += 8
        sig = payload[at : at + 64]
        at += 64
        return cls(origin, public, hops, room, hub_id, link_proto, code, info, issued_at, sig), at - start


def encode_hubs3(ad_list: list[HubAd]) -> bytes:
    out = bytearray(P.u32(min(len(ad_list), P.FED_HUBS_MAX)))
    for ad in ad_list[: P.FED_HUBS_MAX]:
        out += ad.encode()
    return bytes(out)


def parse_hubs3(payload: bytes, verify: bool = True, now: int | None = None) -> list[HubAd]:
    if len(payload) < 4:
        return []
    count = min(struct.unpack("<I", payload[:4])[0], P.FED_HUBS_MAX)
    at = 4
    out = []
    for _ in range(count):
        decoded = HubAd.decode(payload, at)
        if decoded is None:
            break
        ad, used = decoded
        if verify and not ad.verify(now):
            break
        at += used
        out.append(ad)
    return out


@dataclass
class PeerAd:
    id: str
    public: bytes
    addr: str
    control: str
    name: str
    issued_at: int

    def fingerprint_ok(self) -> bool:
        return len(self.public) == 32 and identity_id(self.public) == self.id


def encode_peers3(peers: list[PeerAd]) -> bytes:
    peers = peers[:256]
    out = bytearray(P.u32(len(peers)))
    for p in peers:
        for field in (p.id.encode(), p.public, p.addr.encode(), p.control.encode(), p.name.encode()):
            field = bytes(field)[:255]
            out.append(len(field))
            out += field
        out += P.u64(p.issued_at)
    return bytes(out)


def parse_peers3(payload: bytes) -> list[PeerAd]:
    if len(payload) < 4:
        return []
    count = min(struct.unpack("<I", payload[:4])[0], 256)
    at = 4
    out = []
    for _ in range(count):
        fields = []
        for _ in range(5):
            if at >= len(payload):
                return out
            length = payload[at]
            at += 1
            if at + length > len(payload):
                return out
            fields.append(payload[at : at + length])
            at += length
        if at + 8 > len(payload):
            return out
        issued_at = struct.unpack("<Q", payload[at : at + 8])[0]
        at += 8
        out.append(PeerAd(
            id=fields[0].decode("utf-8", "replace"),
            public=fields[1],
            addr=fields[2].decode("utf-8", "replace"),
            control=fields[3].decode("utf-8", "replace"),
            name=fields[4].decode("utf-8", "replace"),
            issued_at=issued_at,
        ))
    return out


@dataclass
class SignedPeers:
    id: str
    public: bytes
    issued_at: int
    body: bytes
    sig: bytes

    def signing_bytes(self) -> bytes:
        return P.FED_PEER_AD_SALT + self.id.encode() + bytes(self.public)[:32] + P.u64(self.issued_at) + self.body

    def verify(self, now: int | None = None) -> bool:
        if len(self.public) != 32 or len(self.sig) != 64:
            return False
        if identity_id(self.public) != self.id:
            return False
        if not in_window(self.issued_at, now):
            return False
        return Identity.verify(self.public, self.sig, self.signing_bytes())

    def peers(self) -> list[PeerAd]:
        return parse_peers3(self.body)


def sign_peers3(identity: Identity, body: bytes, issued_at: int | None = None) -> bytes:
    issued = now_unix() if issued_at is None else int(issued_at)
    ident = identity.id.encode()[:255]
    msg = P.FED_PEER_AD_SALT + identity.id.encode() + identity.public + P.u64(issued) + body
    return (
        bytes([len(ident)])
        + ident
        + identity.public
        + P.u64(issued)
        + body
        + identity.sign(msg)
    )


def parse_peers3_sig(payload: bytes) -> SignedPeers | None:
    if not payload:
        return None
    il = payload[0]
    head = 1 + il + 32 + 8
    if len(payload) < head + 64:
        return None
    ident = payload[1 : 1 + il].decode("utf-8", "replace")
    public = payload[1 + il : 1 + il + 32]
    issued_at = struct.unpack("<Q", payload[1 + il + 32 : 1 + il + 40])[0]
    body = payload[head : len(payload) - 64]
    sig = payload[len(payload) - 64 :]
    return SignedPeers(ident, public, issued_at, body, sig)
