import asyncio
import hashlib
import socket
import struct
import unittest

from mhgu_hub import protocol as P
from mhgu_hub.config import Peer

from tests.helpers import connect, header, host_hub, info, join_through, list_hubs, start


def friend(secret: byte) -> bytes:
    return hashlib.sha256(P.FRIEND_SALT + bytes([secret]) * 32).digest()[: P.FRIEND_LEN]


async def poll_presence(server, secret: byte, friends: list[bytes]) -> int:
    conn = await connect(server.addr[1])
    try:
        body = (bytes([secret]) * 32 + b"\0" + P.ZERO_CODE + bytes([len(friends)])
                + b"".join(friends) + b"\x06hunter" + b"\0")
        await conn.send(P.T_PRESENCE, header(4, 0), body)
        typ, payload = await conn.read()
        assert typ == P.T_FRIENDS, typ
        return payload[0]
    finally:
        await conn.close()


async def udp_roundtrip(server_a, server_b, player_pair, host_pair):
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


async def direct_roundtrip(server_a, server_b, player_pair, host_pair):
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

        async def answer(sock, port):
            pu.sendto if False else None
            while True:
                data, _ = await asyncio.wait_for(loop.sock_recvfrom(sock, 64), 3)
                if len(data) == P.UDP_QUERY_SIZE and data[:4] == P.PEER_ANSWER:
                    pair = struct.unpack("<I", data[4:8])[0]
                    secret = struct.unpack("<Q", data[8:16])[0]
                    addr = (socket.inet_ntoa(data[16:20]), struct.unpack(">H", data[20:22])[0])
                    dkey = struct.unpack("<Q", data[24:32])[0]
                    return pair, secret, addr, dkey

        pu.sendto(query(*player_pair), ("127.0.0.1", server_a.addr[1]))
        hu.sendto(query(*host_pair), ("127.0.0.1", server_b.addr[1]))
        pa = await answer(pu, server_a.addr[1])
        ha = await answer(hu, server_b.addr[1])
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


class FederationTests(unittest.IsolatedAsyncioTestCase):
    async def test_v1_list_join_tcp_udp(self):
        b = await start(lambda c: (setattr(c, "federation_token", "tok"), setattr(c, "federation_name", "B")))
        a = await start(lambda c: (
            setattr(c, "federation_token", "tok"),
            setattr(c, "federation_name", "A"),
            setattr(c, "federate", [Peer(b.addr[0] + ":" + str(b.addr[1]), token="tok", name="B")]),
        ))
        try:
            # Direct UDP needs mutual configuration.
            b.fed.add_peer(Peer(f"{a.addr[0]}:{a.addr[1]}", token="tok", name="A"))
            host, hub_id = await host_hub(b, session=7)
            try:
                hubs = await list_hubs(a)
                self.assertEqual(len(hubs), 1)
                alias = hubs[0][0]
                self.assertNotEqual(alias, hub_id)
                player, attach, host_pair, player_pair = await join_through(a, b, host, alias)
                try:
                    player.writer.write(b"from player")
                    await player.writer.drain()
                    self.assertEqual(await attach.reader.readexactly(11), b"from player")
                    attach.writer.write(b"from host")
                    await attach.writer.drain()
                    self.assertEqual(await player.reader.readexactly(9), b"from host")
                    await udp_roundtrip(a, b, player_pair, host_pair)
                    assert player_pair[0] == host_pair[0], "federated direct needs one pair id"
                    await direct_roundtrip(a, b, player_pair, host_pair)
                finally:
                    await player.close()
                    await attach.close()
            finally:
                await host.close()
        finally:
            await a.close()
            await b.close()

    async def test_find_by_code_and_invite(self):
        b = await start(lambda c: (setattr(c, "federation_token", "tok"), setattr(c, "federation_name", "B")))
        a = await start(lambda c: (
            setattr(c, "federation_token", "tok"), setattr(c, "federation_name", "A"),
            setattr(c, "federate", [Peer(f"{b.addr[0]}:{b.addr[1]}", token="tok", name="B")]),
        ))
        try:
            host, _ = await host_hub(b, room=5, session=12, code=b"ABCD2345")
            try:
                conn = await connect(a.addr[1])
                await conn.send(P.T_FIND, header(4, 0), b"ABCD2345")
                typ, payload = await conn.read()
                self.assertEqual(typ, P.T_HUBS4)
                self.assertEqual(struct.unpack("<I", payload[:4])[0], 1)
                alias = struct.unpack("<Q", payload[4:12])[0]
                await conn.close()
                # The code is an invitation: the room need not match.
                player, attach, _, _ = await join_through(a, b, host, alias, room=0, code=b"ABCD2345")
                player.writer.write(b"code")
                await player.writer.drain()
                self.assertEqual(await attach.reader.readexactly(4), b"code")
                await player.close()
                await attach.close()
            finally:
                await host.close()
        finally:
            await a.close()
            await b.close()

    async def test_v2_identity_list_join(self):
        b = await start(lambda c: (setattr(c, "federation_allow", ["*"]), setattr(c, "federation_name", "B")))
        a = await start(lambda c: (
            setattr(c, "federation_name", "A"),
            setattr(c, "federate", [Peer(f"{b.addr[0]}:{b.addr[1]}", key=b.identity.id, name="B")]),
        ))
        try:
            host, _ = await host_hub(b, session=11)
            try:
                hubs = await list_hubs(a)
                self.assertEqual(len(hubs), 1)
                player, attach, _, _ = await join_through(a, b, host, hubs[0][0])
                player.writer.write(b"v2")
                await player.writer.drain()
                self.assertEqual(await attach.reader.readexactly(2), b"v2")
                await player.close()
                await attach.close()
            finally:
                await host.close()
        finally:
            await a.close()
            await b.close()

    async def test_transitive_two_hops(self):
        c = await start(lambda cfg: (setattr(cfg, "federation_token", "tok"), setattr(cfg, "federation_name", "C")))
        b = await start(lambda cfg: (
            setattr(cfg, "federation_token", "tok"), setattr(cfg, "federation_name", "B"),
            setattr(cfg, "federation_transitive", 1),
            setattr(cfg, "federate", [Peer(f"{c.addr[0]}:{c.addr[1]}", token="tok", name="C")]),
        ))
        a = await start(lambda cfg: (
            setattr(cfg, "federation_token", "tok"), setattr(cfg, "federation_name", "A"),
            setattr(cfg, "federation_transitive", 1),
            setattr(cfg, "federate", [Peer(f"{b.addr[0]}:{b.addr[1]}", token="tok", name="B")]),
        ))
        try:
            # Direct punch needs every hop to know the next one.
            b.fed.add_peer(Peer(f"{a.addr[0]}:{a.addr[1]}", token="tok", name="A"))
            c.fed.add_peer(Peer(f"{b.addr[0]}:{b.addr[1]}", token="tok", name="B"))
            host, _ = await host_hub(c, session=41)
            try:
                hubs = await list_hubs(a)
                self.assertEqual(len(hubs), 1, "A sees C's hub two hops away")
                player, attach, host_pair, player_pair = await join_through(a, c, host, hubs[0][0])
                player.writer.write(b"chain")
                await player.writer.drain()
                self.assertEqual(await attach.reader.readexactly(5), b"chain")
                await udp_roundtrip(a, c, player_pair, host_pair)
                self.assertEqual(player_pair[0], host_pair[0], "all legs need one pair id")
                await direct_roundtrip(a, c, player_pair, host_pair)
                await player.close()
                await attach.close()
            finally:
                await host.close()
        finally:
            await a.close()
            await b.close()
            await c.close()

    async def test_presence_sync(self):
        b = await start(lambda c: (setattr(c, "federation_token", "tok"), setattr(c, "federation_name", "B")))
        a = await start(lambda c: (
            setattr(c, "federation_token", "tok"), setattr(c, "federation_name", "A"),
            setattr(c, "federate", [Peer(f"{b.addr[0]}:{b.addr[1]}", token="tok", name="B")]),
        ))
        try:
            await poll_presence(a, 0x11, [friend(0x22)])
            await poll_presence(b, 0x22, [friend(0x11)])
            deadline = asyncio.get_running_loop().time() + 8
            while True:
                if await poll_presence(a, 0x11, [friend(0x22)]) == 1:
                    break
                if asyncio.get_running_loop().time() > deadline:
                    self.fail("A never saw B's player")
                await asyncio.sleep(0.25)
        finally:
            await a.close()
            await b.close()

    async def test_auto_mesh_discovers_peers(self):
        b = await start(lambda c: (setattr(c, "federation_token", "tok"), setattr(c, "federation_name", "B"),
                                   setattr(c, "federation_auto", True)))
        a = await start(lambda c: (setattr(c, "federation_token", "tok"), setattr(c, "federation_name", "A"),
                                   setattr(c, "federation_auto", True),
                                   setattr(c, "federate", [Peer(f"{b.addr[0]}:{b.addr[1]}", token="tok", name="B")])))
        c = await start(lambda c: (setattr(c, "federation_token", "tok"), setattr(c, "federation_name", "C"),
                                   setattr(c, "federation_auto", True),
                                   setattr(c, "federate", [Peer(f"{b.addr[0]}:{b.addr[1]}", token="tok", name="B")])))
        try:
            b.fed.add_peer(Peer(f"{a.addr[0]}:{a.addr[1]}", token="tok", name="A"))
            b.fed.add_peer(Peer(f"{c.addr[0]}:{c.addr[1]}", token="tok", name="C"))
            deadline = asyncio.get_running_loop().time() + 5
            while True:
                await a.fed.gossip_once()
                await c.fed.gossip_once()
                if len(a.fed.peers) >= 2 and len(c.fed.peers) >= 2:
                    break
                if asyncio.get_running_loop().time() > deadline:
                    self.fail(f"auto mesh did not form: A={len(a.fed.peers)} C={len(c.fed.peers)}")
                await asyncio.sleep(0.1)
            host, _ = await host_hub(c, session=71)
            try:
                self.assertEqual(len(await list_hubs(a)), 1)
            finally:
                await host.close()
        finally:
            await a.close()
            await b.close()
            await c.close()


if __name__ == "__main__":
    unittest.main()
