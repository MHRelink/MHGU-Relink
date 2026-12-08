# SPDX-License-Identifier: GPL-3.0-only
# Based on the MIT-licensed original hub server, Copyright (c) 2026 Rokk; MIT notice kept in LICENSE-MIT as attribution.

import asyncio
import socket
import struct

from mhgu_hub import protocol as P
from mhgu_hub.config import Config, Peer
from mhgu_hub.server import Server


def make_config(edit=None) -> Config:
    cfg = Config()
    cfg.addr = "127.0.0.1:0"
    cfg.control_addr = "127.0.0.1:0"
    cfg.web = ""
    cfg.identity_file = ""
    cfg.federation_state = ""
    cfg.handshake = 2.0
    cfg.ping_every = 5.0
    if edit:
        edit(cfg)
    return cfg


async def start(edit=None) -> Server:
    server = await Server(make_config(edit)).start()
    return server


def control_of(server) -> str:
    return f"{server.control_host}:{server.control_port}"


def peer_to(server, name="", key=None, control=True) -> Peer:
    """A federation peer pointing at a running test server."""
    return Peer(
        f"{server.addr[0]}:{server.addr[1]}",
        name=name or server.identity.id,
        key=key or server.identity.id,
        control=control_of(server) if control else "",
    )


def header(link_proto=4, room=0) -> bytes:
    return b"MHGS" + struct.pack("<HH", P.SERVER_PROTO, link_proto) + bytes([room]) * 16


def header2(link_proto=P.PROTO_MHXX, room=0) -> bytes:
    """MHXX's request header: lobby protocol 2, a 16-byte port id after the room."""
    return (b"MHGS" + struct.pack("<HH", P.SERVER_PROTO2, link_proto)
            + bytes([room]) * 16 + b"\x42" * 16)


async def host_hub_xx(server, room=0, session=8):
    conn = await connect(server.addr[1])
    await conn.send(P.T_HOST, header2(P.PROTO_MHXX, room), info(session))
    typ, payload = await conn.read()
    assert typ == P.T_HOSTED, typ
    return conn, struct.unpack("<Q", payload[:8])[0]


def info(session=7, players=1) -> bytes:
    data = bytearray(P.NETINFO_SIZE)
    data[P.NI_NET_TYPE] = 2
    data[P.NI_SSID] = 10
    data[P.NI_NODE_MAX] = 4
    data[P.NI_NODE_COUNT] = players
    data[P.NI_SESSION_ID] = session
    for i in range(6):
        data[P.NI_BSSID + i] = session
    return bytes(data)


class Conn:
    def __init__(self, reader, writer):
        self.reader = reader
        self.writer = writer

    async def send(self, typ, *payloads):
        await P.write_frame(self.writer, P.frame(typ, *payloads))

    async def read(self, limit=P.MAX_FRAME):
        return await P.read_frame(self.reader, limit)

    async def close(self):
        self.writer.close()
        try:
            await self.writer.wait_closed()
        except (ConnectionError, OSError):
            pass


async def connect(port: int, timeout=5.0) -> Conn:
    reader, writer = await asyncio.wait_for(asyncio.open_connection("127.0.0.1", port), timeout)
    return Conn(reader, writer)


async def host_hub(server, room=0, session=7, code=None):
    conn = await connect(server.addr[1])
    if code:
        await conn.send(P.T_HOST, header(4, room), info(session), code)
    else:
        await conn.send(P.T_HOST, header(4, room), info(session))
    typ, payload = await conn.read()
    assert typ == P.T_HOSTED, typ
    return conn, struct.unpack("<Q", payload[:8])[0]


async def list_hubs(server, room=0):
    conn = await connect(server.addr[1])
    try:
        await conn.send(P.T_LIST, header(4, room))
        typ, payload = await conn.read()
        assert typ == P.T_HUBS4, typ
        count = struct.unpack("<I", payload[:4])[0]
        entry = 8 + 2 + P.CODE_LEN + P.NETINFO_SIZE
        out = []
        for i in range(count):
            at = 4 + i * entry
            out.append((struct.unpack("<Q", payload[at : at + 8])[0],
                        struct.unpack("<H", payload[at + 8 : at + 10])[0],
                        payload[at + 10 : at + 18],
                        payload[at + 18 : at + entry]))
        return out
    finally:
        await conn.close()


async def join_through(player_server, host_server, host_conn, alias, room=0, code=None):
    """Join `alias` on player_server; service the host side on host_server."""
    player = await connect(player_server.addr[1])
    if code:
        await player.send(P.T_JOIN, header(4, room), struct.pack("<Q", alias), code)
    else:
        await player.send(P.T_JOIN, header(4, room), struct.pack("<Q", alias))
    typ, payload = await host_conn.read()
    assert typ == P.T_INCOMING, typ
    ticket = struct.unpack("<Q", payload[:8])[0]
    attach = await connect(host_server.addr[1])
    await attach.send(P.T_ATTACH, header(4, room), struct.pack("<Q", ticket))
    typ, hp = await attach.read()
    assert typ == P.T_SPLICED, typ
    typ, pp = await player.read()
    assert typ == P.T_SPLICED, typ
    peer_pair, host_secret = struct.unpack("<IQ", hp[:12])
    local_pair, local_secret = struct.unpack("<IQ", pp[:12])
    return player, attach, (peer_pair, host_secret), (local_pair, local_secret)


async def udp_roundtrip(server_a, server_b, player_pair, host_pair):
    """Relayed UDP through both hubs."""
    loop = asyncio.get_running_loop()
    pu = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    hu = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    pu.bind(("127.0.0.1", 0))
    hu.bind(("127.0.0.1", 0))
    pu.setblocking(False)
    hu.setblocking(False)
    try:
        prefix = lambda pair, secret: P.UDP_MAGIC + P.u32(pair) + P.u64(secret)
        hu.sendto(prefix(*host_pair), ("127.0.0.1", server_b.addr[1]))
        pu.sendto(prefix(*player_pair), ("127.0.0.1", server_a.addr[1]))
        await asyncio.sleep(0.1)
        pu.sendto(prefix(*player_pair) + b"up", ("127.0.0.1", server_a.addr[1]))
        data, _ = await asyncio.wait_for(loop.sock_recvfrom(hu, 64), 3)
        assert data == b"up", data
        hu.sendto(prefix(*host_pair) + b"down", ("127.0.0.1", server_b.addr[1]))
        data, _ = await asyncio.wait_for(loop.sock_recvfrom(pu, 64), 3)
        assert data == b"down", data
    finally:
        pu.close()
        hu.close()


async def _punch_answers(loop, sock):
    while True:
        data, _ = await asyncio.wait_for(loop.sock_recvfrom(sock, 64), 3)
        if len(data) == P.UDP_QUERY_SIZE and data[:4] == P.PEER_ANSWER:
            return (
                struct.unpack("<I", data[4:8])[0],
                struct.unpack("<Q", data[8:16])[0],
                (socket.inet_ntoa(data[16:20]), struct.unpack(">H", data[20:22])[0]),
                struct.unpack("<Q", data[24:32])[0],
            )


async def direct_roundtrip(server_a, server_b, player_pair, host_pair):
    """Direct UDP hole punching between two games with the shared dkey."""
    loop = asyncio.get_running_loop()
    pu = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    hu = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    pu.bind(("127.0.0.1", 0))
    hu.bind(("127.0.0.1", 0))
    pu.setblocking(False)
    hu.setblocking(False)
    try:
        prefix = lambda pair, secret: P.UDP_MAGIC + P.u32(pair) + P.u64(secret)
        query = lambda pair, secret: prefix(pair, secret) + P.PEER_QUERY + b"\0" * 12
        pu.sendto(query(*player_pair), ("127.0.0.1", server_a.addr[1]))
        hu.sendto(query(*host_pair), ("127.0.0.1", server_b.addr[1]))
        pa = await _punch_answers(loop, pu)
        ha = await _punch_answers(loop, hu)
        assert pa[0] == player_pair[0] and pa[1] == player_pair[1]
        assert ha[0] == host_pair[0] and ha[1] == host_pair[1]
        assert pa[3] and pa[3] == ha[3]
        pu.sendto(prefix(player_pair[0], pa[3]) + b"direct up", pa[2])
        data, _ = await asyncio.wait_for(loop.sock_recvfrom(hu, 64), 3)
        assert data[P.UDP_HEADER :] == b"direct up", data
        hu.sendto(prefix(host_pair[0], ha[3]) + b"direct down", ha[2])
        data, _ = await asyncio.wait_for(loop.sock_recvfrom(pu, 64), 3)
        assert data[P.UDP_HEADER :] == b"direct down", data
    finally:
        pu.close()
        hu.close()
