# SPDX-License-Identifier: GPL-3.0-only
# Based on the MIT-licensed original hub server, Copyright (c) 2026 Rokk; MIT notice kept in LICENSE-MIT as attribution.

import asyncio
import hashlib
import struct
import unittest

from mhgu_hub import protocol as P
from mhgu_hub.config import Peer
from mhgu_hub.identity import Identity

from tests.helpers import (
    connect,
    direct_roundtrip,
    header,
    host_hub,
    join_through,
    list_hubs,
    peer_to,
    start,
    udp_roundtrip,
)


def friend(secret: byte) -> bytes:
    return hashlib.sha256(P.FRIEND_SALT + bytes([secret]) * 32).digest()[: P.FRIEND_LEN]


async def poll_presence(server, secret: byte, friends: list[bytes], state: int = 0) -> int:
    conn = await connect(server.addr[1])
    try:
        body = (bytes([secret]) * 32 + bytes([state]) + P.ZERO_CODE + bytes([len(friends)])
                + b"".join(friends) + b"\x06hunter" + b"\0")
        await conn.send(P.T_PRESENCE, header(4, 0), body)
        typ, payload = await conn.read()
        assert typ == P.T_FRIENDS, typ
        return payload[0]
    finally:
        await conn.close()


def hello2(identity: Identity) -> bytes:
    return (
        P.FED_MAGIC
        + struct.pack("<H", P.FED_VERSION2)
        + bytes([len(identity.id)])
        + identity.id.encode()
        + identity.public
        + b"\x01B"
        + b"\0" * P.FED_NONCE
    )


class VersionTests(unittest.IsolatedAsyncioTestCase):
    async def test_v1_hello_rejected(self):
        server = await start()
        try:
            conn = await connect(server.addr[1])
            await conn.send(P.T_FED_HELLO, P.FED_MAGIC + struct.pack("<H", 1) + b"\0" * 16)
            typ, payload = await conn.read(P.FED_MAX_FRAME)
            self.assertEqual(typ, P.T_ERROR)
            self.assertEqual(struct.unpack("<I", payload[:4])[0], P.ERR_VERSION)
            await conn.close()
        finally:
            await server.close()

    async def test_v2_hello_rejected_by_default(self):
        server = await start(lambda cfg: setattr(cfg, "federation_allow", ["*"]))
        try:
            conn = await connect(server.addr[1])
            await conn.send(P.T_FED_HELLO2, hello2(Identity.load("")))
            typ, payload = await conn.read(P.FED_MAX_FRAME)
            self.assertEqual(typ, P.T_ERROR)
            self.assertEqual(struct.unpack("<I", payload[:4])[0], P.ERR_VERSION)
            await conn.close()
        finally:
            await server.close()

    async def test_v2_accepted_with_min_version_2(self):
        b = await start(lambda cfg: (
            setattr(cfg, "federation_allow", ["*"]),
            setattr(cfg, "control_addr", ""),
            setattr(cfg, "federation_min_version", 2),
            setattr(cfg, "federation_presence", False),
        ))
        a = await start(lambda cfg: (
            setattr(cfg, "federation_min_version", 2),
            setattr(cfg, "federation_presence", False),
            setattr(cfg, "federate", [peer_to(b, "B", control=False)]),
        ))
        try:
            host, _ = await host_hub(b, session=11)
            try:
                hubs = await list_hubs(a)
                self.assertEqual(len(hubs), 1)
                self.assertEqual(a.fed.peers[0].version, 2)
                self.assertTrue(a.fed.peers[0].degraded)
                self.assertFalse(a.fed.peer_views()[0]["signed"])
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

    async def test_v3_refused_when_peer_only_speaks_v2(self):
        b = await start(lambda cfg: (
            setattr(cfg, "federation_allow", ["*"]),
            setattr(cfg, "control_addr", ""),
            setattr(cfg, "federation_min_version", 2),
            setattr(cfg, "federation_presence", False),
        ))
        a = await start(lambda cfg: (
            setattr(cfg, "federation_presence", False),
            setattr(cfg, "federate", [peer_to(b, "B", control=False)]),
        ))
        try:
            host, _ = await host_hub(b, session=3)
            try:
                self.assertEqual(await list_hubs(a), [])
                self.assertIsNotNone(a.fed.peers[0].last_error)
                self.assertEqual(a.fed.peers[0].version, 0)
            finally:
                await host.close()
        finally:
            await a.close()
            await b.close()


class FederationTests(unittest.IsolatedAsyncioTestCase):
    async def test_v3_list_join_tcp_udp_punch(self):
        b = await start(lambda cfg: (setattr(cfg, "federation_allow", ["*"]), setattr(cfg, "federation_name", "B")))
        a = await start(lambda cfg: (
            setattr(cfg, "federation_allow", ["*"]),
            setattr(cfg, "federation_name", "A"),
            setattr(cfg, "federate", [peer_to(b, "B")]),
        ))
        try:
            # Direct UDP needs mutual configuration.
            b.fed.add_peer(peer_to(a, "A"))
            host, hub_id = await host_hub(b, session=7)
            try:
                hubs = await list_hubs(a)
                self.assertEqual(len(hubs), 1)
                alias = hubs[0][0]
                self.assertNotEqual(alias, hub_id)
                self.assertEqual(a.fed.peers[0].version, 3)
                self.assertFalse(a.fed.peers[0].degraded)
                player, attach, host_pair, player_pair = await join_through(a, b, host, alias)
                try:
                    player.writer.write(b"from player")
                    await player.writer.drain()
                    self.assertEqual(await attach.reader.readexactly(11), b"from player")
                    attach.writer.write(b"from host")
                    await attach.writer.drain()
                    self.assertEqual(await player.reader.readexactly(9), b"from host")
                    await udp_roundtrip(a, b, player_pair, host_pair)
                    self.assertEqual(player_pair[0], host_pair[0], "federated direct needs one pair id")
                    await direct_roundtrip(a, b, player_pair, host_pair)
                finally:
                    await player.close()
                    await attach.close()
            finally:
                await host.close()
        finally:
            await a.close()
            await b.close()

    async def test_v3_find_by_code_and_invite(self):
        b = await start(lambda cfg: (setattr(cfg, "federation_allow", ["*"]), setattr(cfg, "federation_name", "B")))
        a = await start(lambda cfg: (
            setattr(cfg, "federation_allow", ["*"]),
            setattr(cfg, "federation_name", "A"),
            setattr(cfg, "federate", [peer_to(b, "B")]),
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

    async def test_v3_transitive_two_hops(self):
        c = await start(lambda cfg: (
            setattr(cfg, "federation_allow", ["*"]),
            setattr(cfg, "federation_name", "C"),
            setattr(cfg, "federation_transitive", 1),
        ))
        b = await start(lambda cfg: (
            setattr(cfg, "federation_allow", ["*"]),
            setattr(cfg, "federation_name", "B"),
            setattr(cfg, "federation_transitive", 1),
            setattr(cfg, "federate", [peer_to(c, "C")]),
        ))
        a = await start(lambda cfg: (
            setattr(cfg, "federation_allow", ["*"]),
            setattr(cfg, "federation_name", "A"),
            setattr(cfg, "federation_transitive", 1),
            setattr(cfg, "federate", [peer_to(b, "B")]),
        ))
        try:
            # Direct punch needs every hop to know the next one.
            b.fed.add_peer(peer_to(a, "A"))
            c.fed.add_peer(peer_to(b, "B"))
            host, _ = await host_hub(c, session=41)
            try:
                hubs = await list_hubs(a)
                self.assertEqual(len(hubs), 1, "A sees C's hub two hops away")
                remote = next(iter(a.fed.remote.values()))
                self.assertEqual(remote.hops, 1)
                self.assertEqual(remote.origin, c.identity.id)
                self.assertIsNotNone(remote.ad, "transitive ads stay signed")
                self.assertTrue(remote.ad.verify())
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

    async def test_v3_presence_sync(self):
        b = await start(lambda cfg: (setattr(cfg, "federation_allow", ["*"]), setattr(cfg, "federation_name", "B")))
        a = await start(lambda cfg: (
            setattr(cfg, "federation_allow", ["*"]),
            setattr(cfg, "federation_name", "A"),
            setattr(cfg, "federate", [peer_to(b, "B")]),
        ))
        try:
            await poll_presence(a, 0x11, [friend(0x22)])
            await poll_presence(b, 0x22, [friend(0x11)])
            deadline = asyncio.get_running_loop().time() + 8
            while True:
                if await poll_presence(a, 0x11, [friend(0x22)]) == 1:
                    break
                if asyncio.get_running_loop().time() > deadline:
                    self.fail("A never saw B's player over v3 presence")
                await asyncio.sleep(0.25)
        finally:
            await a.close()
            await b.close()

    async def test_v3_hidden_presence_is_not_answered(self):
        b = await start(lambda cfg: (setattr(cfg, "federation_allow", ["*"]), setattr(cfg, "req_rate", 100)))
        a = await start(lambda cfg: (
            setattr(cfg, "federation_allow", ["*"]),
            setattr(cfg, "req_rate", 100),
            setattr(cfg, "federate", [peer_to(b, "B")]),
        ))
        try:
            await poll_presence(a, 0x11, [friend(0x22)])
            await poll_presence(b, 0x22, [friend(0x11)])
            deadline = asyncio.get_running_loop().time() + 8
            while await poll_presence(a, 0x11, [friend(0x22)]) != 1:
                if asyncio.get_running_loop().time() > deadline:
                    self.fail("A never saw B's player over v3 presence")
                await asyncio.sleep(0.25)
            # B appears offline: A stops being told
            await poll_presence(b, 0x22, [friend(0x11)], state=P.STATE_HIDDEN)
            deadline = asyncio.get_running_loop().time() + 8
            while True:
                if await poll_presence(a, 0x11, [friend(0x22)]) == 0:
                    break
                if asyncio.get_running_loop().time() > deadline:
                    self.fail("A was still told B's hidden player")
                await asyncio.sleep(0.25)
        finally:
            await a.close()
            await b.close()

    async def test_v3_auto_mesh_discovers_peers(self):
        b = await start(lambda cfg: (
            setattr(cfg, "federation_allow", ["*"]),
            setattr(cfg, "federation_name", "B"),
            setattr(cfg, "federation_auto", True),
        ))
        a = await start(lambda cfg: (
            setattr(cfg, "federation_allow", ["*"]),
            setattr(cfg, "federation_name", "A"),
            setattr(cfg, "federation_auto", True),
            setattr(cfg, "federate", [peer_to(b, "B")]),
        ))
        c = await start(lambda cfg: (
            setattr(cfg, "federation_allow", ["*"]),
            setattr(cfg, "federation_name", "C"),
            setattr(cfg, "federation_auto", True),
            setattr(cfg, "federate", [peer_to(b, "B")]),
        ))
        try:
            deadline = asyncio.get_running_loop().time() + 8
            while True:
                await a.fed.gossip_once()
                await c.fed.gossip_once()
                if len(a.fed.peers) >= 2 and len(c.fed.peers) >= 2:
                    break
                if asyncio.get_running_loop().time() > deadline:
                    self.fail(f"auto mesh did not form: A={len(a.fed.peers)} C={len(c.fed.peers)}")
                await asyncio.sleep(0.1)
            self.assertIn(c.identity.id, a.fed.introduced, "C was introduced by signed PEERS3")
            self.assertIn(c.identity.id, a.cfg.federation_allow)
            self.assertEqual(a.fed.candidates[c.identity.id].public, c.identity.public)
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
