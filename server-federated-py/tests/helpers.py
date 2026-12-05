import asyncio
import struct

from mhgu_hub import protocol as P
from mhgu_hub.config import Config
from mhgu_hub.server import Server


def make_config(edit=None) -> Config:
    cfg = Config()
    cfg.addr = "127.0.0.1:0"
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


def header(link_proto=4, room=0) -> bytes:
    return b"MHGS" + struct.pack("<HH", P.SERVER_PROTO, link_proto) + bytes([room]) * 16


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
