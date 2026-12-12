# SPDX-License-Identifier: GPL-3.0-only
# Based on the MIT-licensed original hub server, Copyright (c) 2026 Rokk; MIT notice kept in LICENSE-MIT as attribution.

"""Wire formats of the MHGU hub server protocol and MHGF federation.

Keep these byte-for-byte identical to server/ (Go), server/federated/go/ (Go) and
server/federated/rust/ (Rust); docs/FEDERATION.md is the normative description.
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass, field

SERVER_PROTO = 1  # MHGU's lobby protocol, header 24
SERVER_PROTO2 = 2  # MHXX's: a 16-byte port id after the room, header 40
HEADER_SIZE = 24
HEADER_SIZE2 = 40
PROTO_MHXX = 0x5802  # MHXX 1.5.1's link protocol, far above MHGU's
PROTO_RISE1 = 0x5201  # MH Rise before UDP links
PROTO_RISE2 = 0x5202  # MH Rise
PROTO_MH4U_US = 0x3401  # MH4U / 4G, USA
PROTO_MH4U_EU = 0x3402  # MH4U / 4G, Europe
PROTO_MH3U_US = 0x3501  # MH3U / 3G, USA
PROTO_MH3U_EU = 0x3502  # MH3U / 3G, Europe
NETINFO_SIZE = 0x480
MAX_FRAME = 4096

# client requests
T_LIST = 1
T_HOST = 2
T_ATTACH = 3
T_JOIN = 4
T_UPDATE = 5
T_PING = 6
T_FIND = 7
T_PRESENCE = 8
# answers
T_HUBS = 16
T_HOSTED = 17
T_INCOMING = 18
T_SPLICED = 19
T_ERROR = 20
T_HUBS4 = 21
T_FRIENDS = 22

ERR_NOT_FOUND = 1
ERR_NO_ANSWER = 2
ERR_BUSY = 3
ERR_VERSION = 4
ERR_BAD_REQ = 5
ERR_CODE_TAKEN = 6
ERR_FED_AUTH = 7

CODE_LEN = 8
CODE_ALPHABET = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ"
SECRET_LEN = 32
FRIEND_LEN = 10
MAX_FRIENDS = 64
PRESENCE_TTL = 90.0
STATE_ONLINE = 0
STATE_HOSTING = 1
STATE_IN_HUB = 2
STATE_DND = 3  # Do Not Disturb: passed on as it came
STATE_HIDDEN = 4  # appearing offline: left out of the other players' answers
STATE_INVITE = 0x80  # and up: a hub invite (FSTATE_INVITE + salt << 5 + hash), passed on as it came
NAME_MAX = 32
MAX_REQUESTS = 8
FRIEND_SALT = b"MHGURecomp friend:"
PROTO_SESSIONS = 4

UDP_MAGIC = b"MHGR"
UDP_HEADER = 16
UDP_MAX = UDP_HEADER + 12 + 16 + 8192
PEER_QUERY = b"MHGQ"
PEER_ANSWER = b"MHGP"
UDP_QUERY_SIZE = UDP_HEADER + 16

NI_SESSION_ID = 0x10
NI_BSSID = 0x20
NI_SSID = 0x26
NI_NET_TYPE = 0x4B
NI_NODE_MAX = 0x66
NI_NODE_COUNT = 0x67
NI_ADV_SIZE = 0x26A
NI_ADV = 0x26C
ADV_MAX = 0x180
ADV_PASSCODE = 0xC0
ADV_HUNT_SEARCH = 0x1C
MAX_NODES = 8

KEY_SALT = b"MHGURecomp matchmaking key:"
PHONE_KEY = "public-phone"

# MHGF
FED_MAGIC = b"MHGF"
FED_VERSION = 1
FED_VERSION2 = 2
FED_VERSION3 = 3
FED_NONCE = 16
FED_MAC = 32
FED_MAX_FRAME = 1 << 20
FED_HUBS_MAX = 64
FED_AUTH_SALT = b"MHGU federation auth v1"
FED_AUTH2_SALT = b"MHGU federation auth v2"
FED_AUTH3_SALT = b"MHGU federation auth v3"
FED_HUB_AD_SALT = b"MHGU federation hub ad v3"
FED_PEER_AD_SALT = b"MHGU federation peer ad v3"
FED_AD_WINDOW = 300
FED_ID_PREFIX = "ed25519:"
CONTROL_PORT = 39514

T_FED_HELLO = 32
T_FED_CHALLENGE = 33
T_FED_AUTH = 34
T_FED_OK = 35
T_FED_LIST = 36
T_FED_FIND = 37
T_FED_JOIN = 38
T_FED_HUBS = 39
T_FED_HELLO2 = 40
T_FED_CHALLENGE2 = 41
T_FED_AUTH2 = 42
T_FED_PRESENCE = 43
T_FED_PRESENCE_UPDATE = 44
T_FED_LIST_EXT = 45
T_FED_HUBS_EXT = 46
T_FED_JOIN_EXT = 47
T_FED_FIND_EXT = 48
T_FED_PRESENCE_EXT = 49
T_FED_PRESENCE_UPDATE_EXT = 50
# v3 reuses the v1/v2 hello frame numbers; the u16 inside the payload picks the version.
T_FED_HELLO3 = 32
T_FED_CHALLENGE3 = 33
T_FED_AUTH3 = 34
T_FED_HUBS3 = 60
T_FED_HUBS_EXT3 = 61
T_FED_PEERS3 = 62
T_FED_PEERS3_SIG = 63


def frame(typ: int, *payloads: bytes) -> bytes:
    body = bytes([typ]) + b"".join(payloads)
    return struct.pack("<I", len(body)) + body


def u32(v: int) -> bytes:
    return struct.pack("<I", v)


def u64(v: int) -> bytes:
    return struct.pack("<Q", v)


async def read_frame(reader, limit: int = MAX_FRAME) -> tuple[int, bytes]:
    head = await reader.readexactly(4)
    size = struct.unpack("<I", head)[0]
    if size < 1 or size > limit + 1:
        raise ValueError(f"bad frame size {size}")
    body = await reader.readexactly(size)
    return body[0], body[1:]


async def write_frame(writer, data: bytes) -> None:
    writer.write(data)
    await writer.drain()


def send_error(writer, code: int):
    return write_frame(writer, frame(T_ERROR, u32(code)))


@dataclass(frozen=True)
class Header:
    server_proto: int
    link_proto: int
    room: bytes
    size: int


def parse_header(payload: bytes) -> Header:
    if len(payload) < HEADER_SIZE or payload[:4] != b"MHGS":
        raise ValueError("bad magic")
    server_proto, link_proto = struct.unpack("<HH", payload[4:8])
    if server_proto == SERVER_PROTO:
        size = HEADER_SIZE
    elif server_proto == SERVER_PROTO2:
        size = HEADER_SIZE2
        if len(payload) < size:
            raise ValueError("short")
    else:
        raise ValueError("version")
    return Header(server_proto, link_proto, payload[8:24], size)


def info_ok(info: bytes) -> bool:
    if len(info) != NETINFO_SIZE:
        return False
    node_max, count = info[NI_NODE_MAX], info[NI_NODE_COUNT]
    adv = struct.unpack("<H", info[NI_ADV_SIZE : NI_ADV_SIZE + 2])[0]
    return (
        info[NI_NET_TYPE] == 2
        and info[NI_SSID] <= 32
        and 1 <= node_max <= MAX_NODES
        and 1 <= count <= node_max
        and adv <= ADV_MAX
    )


def passcoded(info: bytes) -> bool:
    adv = struct.unpack("<H", info[NI_ADV_SIZE : NI_ADV_SIZE + 2])[0]
    return adv >= ADV_PASSCODE + 2 and struct.unpack(
        "<H", info[NI_ADV + ADV_PASSCODE : NI_ADV + ADV_PASSCODE + 2]
    )[0] != 0xFFFF


def hunt_search(info: bytes) -> bool:
    adv = struct.unpack("<H", info[NI_ADV_SIZE : NI_ADV_SIZE + 2])[0]
    return info[NI_NODE_MAX] == 2 and adv > ADV_HUNT_SEARCH and info[NI_ADV + ADV_HUNT_SEARCH] == 0xFF


def code_ok(code: bytes) -> bool:
    return len(code) == CODE_LEN and all(c in CODE_ALPHABET for c in code)


def code_shown(code: bytes) -> str:
    s = code.decode("ascii")
    return s[:4] + "-" + s[4:]


def room_from_key(key: str) -> bytes:
    key = key.strip(" ")
    if not key:
        return b"\0" * 16
    return hashlib.sha256(KEY_SALT + key.encode()).digest()[:16]


PHONE_ROOM = room_from_key(PHONE_KEY)
PUBLIC_ROOM = b"\0" * 16
ZERO_CODE = b"\0" * CODE_LEN


def room_name(room: bytes) -> str:
    if room == PUBLIC_ROOM:
        return "public"
    if room == PHONE_ROOM:
        return "phone"
    return "key " + room.hex()


def friend_id(secret: bytes) -> bytes:
    return hashlib.sha256(FRIEND_SALT + secret).digest()[:FRIEND_LEN]


def clean_name(raw: bytes) -> str:
    text = raw.decode("utf-8", "replace")
    out = "".join(ch for ch in text if ord(ch) >= 0x20 and ord(ch) != 0x7F)
    encoded = out.encode()
    while len(encoded) > NAME_MAX:
        encoded = encoded[:-1].decode("utf-8", "ignore").encode()
    return encoded.decode()


def same_hub(a: bytes, b: bytes) -> bool:
    return a[NI_SESSION_ID : NI_BSSID + 6] == b[NI_SESSION_ID : NI_BSSID + 6]


@dataclass
class ListEntry:
    id: int
    info: bytes
    created: float
    link_proto: int
    code: bytes
    rank: int = 0


@dataclass
class RawHub:
    id: int
    link_proto: int
    code: bytes
    info: bytes
    origin: str = ""
    hops: int = 0
    ad: object | None = None  # ads.HubAd for v3, None for unsigned v2 listings


def encode_hubs(hubs: list[RawHub]) -> bytes:
    out = bytearray(u32(min(len(hubs), FED_HUBS_MAX)))
    for h in hubs[:FED_HUBS_MAX]:
        out += u64(h.id)
        out += struct.pack("<H", h.link_proto)
        out += h.code[:CODE_LEN].ljust(CODE_LEN, b"\0")
        out += h.info[:NETINFO_SIZE].ljust(NETINFO_SIZE, b"\0")
    return bytes(out)


def parse_hubs(payload: bytes) -> list[RawHub]:
    if len(payload) < 4:
        return []
    count = min(struct.unpack("<I", payload[:4])[0], FED_HUBS_MAX)
    entry = 8 + 2 + CODE_LEN + NETINFO_SIZE
    out = []
    for i in range(count):
        at = 4 + i * entry
        if at + entry > len(payload):
            break
        info = payload[at + 10 + CODE_LEN : at + entry]
        if info_ok(info):
            out.append(
                RawHub(
                    struct.unpack("<Q", payload[at : at + 8])[0],
                    struct.unpack("<H", payload[at + 8 : at + 10])[0],
                    payload[at + 10 : at + 10 + CODE_LEN],
                    info,
                )
            )
    return out


def encode_hubs_ext(hubs: list[RawHub]) -> bytes:
    out = bytearray(u32(min(len(hubs), FED_HUBS_MAX)))
    for h in hubs[:FED_HUBS_MAX]:
        origin = h.origin.encode()[:255]
        out.append(len(origin))
        out += origin
        out.append(h.hops & 0xFF)
        out += u64(h.id)
        out += struct.pack("<H", h.link_proto)
        out += h.code[:CODE_LEN].ljust(CODE_LEN, b"\0")
        out += h.info[:NETINFO_SIZE].ljust(NETINFO_SIZE, b"\0")
    return bytes(out)


def hello_version(payload: bytes) -> int:
    """The MHGF version inside a HELLO payload, or 0 when it is not one."""
    if len(payload) < 6 or payload[:4] != FED_MAGIC:
        return 0
    return struct.unpack("<H", payload[4:6])[0]


def parse_hello_strings(payload: bytes, at: int) -> tuple[str, str]:
    """Optional length-prefixed endpoint, control_endpoint pair after the nonce."""
    out = []
    for _ in range(2):
        if at >= len(payload):
            out.append("")
            continue
        length = payload[at]
        at += 1
        if at + length > len(payload):
            out.append("")
            continue
        out.append(payload[at : at + length].decode("utf-8", "replace"))
        at += length
    return out[0], out[1]


def parse_hubs_ext(payload: bytes) -> list[RawHub]:
    if len(payload) < 4:
        return []
    count = min(struct.unpack("<I", payload[:4])[0], FED_HUBS_MAX)
    at = 4
    out = []
    for _ in range(count):
        if at >= len(payload):
            break
        olen = payload[at]
        at += 1
        need = olen + 1 + 8 + 2 + CODE_LEN + NETINFO_SIZE
        if at + need > len(payload):
            break
        origin = payload[at : at + olen].decode("utf-8", "replace")
        at += olen
        hops = payload[at]
        at += 1
        hub_id = struct.unpack("<Q", payload[at : at + 8])[0]
        at += 8
        proto = struct.unpack("<H", payload[at : at + 2])[0]
        at += 2
        code = payload[at : at + CODE_LEN]
        at += CODE_LEN
        info = payload[at : at + NETINFO_SIZE]
        at += NETINFO_SIZE
        if info_ok(info):
            out.append(RawHub(hub_id, proto, code, info, origin, hops))
    return out


@dataclass
class PresenceUpdate:
    id: bytes
    state: int = 0
    code: bytes = ZERO_CODE
    friends: list[bytes] = field(default_factory=list)
    removed: list[bytes] = field(default_factory=list)
    name: str = ""
    origin: str = ""
    hops: int = 0
    gone: bool = False


def encode_presence_updates(items: list[PresenceUpdate], ext: bool) -> bytes:
    items = items[:65535]
    out = bytearray(struct.pack("<H", len(items)))
    for u in items:
        out += u.id[:FRIEND_LEN].ljust(FRIEND_LEN, b"\0")
        out.append(u.state & 0xFF)
        out += u.code[:CODE_LEN].ljust(CODE_LEN, b"\0")
        friends = u.friends[:MAX_FRIENDS]
        out.append(len(friends))
        for f in friends:
            out += f[:FRIEND_LEN].ljust(FRIEND_LEN, b"\0")
        removed = u.removed[:MAX_FRIENDS]
        out.append(len(removed))
        for f in removed:
            out += f[:FRIEND_LEN].ljust(FRIEND_LEN, b"\0")
        name = u.name.encode()[:NAME_MAX]
        out.append(len(name))
        out += name
        if ext:
            origin = u.origin.encode()[:255]
            out.append(len(origin))
            out += origin
            out.append(u.hops & 0xFF)
            out.append(1 if u.gone else 0)
    return bytes(out)


def parse_presence_updates(payload: bytes, ext: bool) -> list[PresenceUpdate]:
    if len(payload) < 2:
        return []
    count = struct.unpack("<H", payload[:2])[0]
    at = 2
    out = []
    for _ in range(count):
        if at + FRIEND_LEN + 1 + CODE_LEN + 1 > len(payload):
            break
        fid = payload[at : at + FRIEND_LEN]
        at += FRIEND_LEN
        state = payload[at]
        at += 1
        code = payload[at : at + CODE_LEN]
        at += CODE_LEN
        nf = payload[at]
        at += 1
        if nf > MAX_FRIENDS or at + nf * FRIEND_LEN + 1 > len(payload):
            break
        friends = []
        for _ in range(nf):
            friends.append(payload[at : at + FRIEND_LEN])
            at += FRIEND_LEN
        nr = payload[at]
        at += 1
        if nr > MAX_FRIENDS or at + nr * FRIEND_LEN + 1 > len(payload):
            break
        removed = []
        for _ in range(nr):
            removed.append(payload[at : at + FRIEND_LEN])
            at += FRIEND_LEN
        nl = payload[at]
        at += 1
        if at + nl > len(payload):
            break
        name = clean_name(payload[at : at + nl])
        at += nl
        origin, hops, gone = "", 0, False
        if ext:
            if at + 1 + 2 > len(payload):
                break
            olen = payload[at]
            at += 1
            if at + olen + 2 > len(payload):
                break
            origin = payload[at : at + olen].decode("utf-8", "replace")
            at += olen
            hops = payload[at]
            at += 1
            gone = payload[at] & 1 != 0
            at += 1
        if fid != b"\0" * FRIEND_LEN:
            out.append(PresenceUpdate(fid, state, code, friends, removed, name, origin, hops, gone))
    return out
