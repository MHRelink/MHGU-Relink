# SPDX-License-Identifier: GPL-3.0-only
# Based on the MIT-licensed original hub server, Copyright (c) 2026 Rokk; MIT notice kept in LICENSE-MIT as attribution.

import asyncio
import hashlib
import socket
import struct
import unittest

from mhgu_hub import protocol as P
from mhgu_hub.server import Server

from tests.helpers import connect, header, header2, host_hub, host_hub_xx, info, list_hubs, start


def friend(secret: int) -> bytes:
    return hashlib.sha256(P.FRIEND_SALT + bytes([secret]) * 32).digest()[: P.FRIEND_LEN]


def presence_body(secret: int, state: int = 0, friends=(), name: bytes = b"hunter") -> bytes:
    return (bytes([secret]) * 32 + bytes([state]) + P.ZERO_CODE + bytes([len(friends)])
            + b"".join(friends) + bytes([len(name)]) + name + b"\0")


async def ask_presence(server, secret: int, state: int = 0, friends=()) -> dict[bytes, tuple[int, bytes]]:
    """The answer to a PRESENCE: friend id -> (state, code)."""
    conn = await connect(server.addr[1])
    try:
        await conn.send(P.T_PRESENCE, header(4, 0), presence_body(secret, state, friends))
        typ, payload = await conn.read()
        assert typ == P.T_FRIENDS, typ
        out = {}
        entry = P.FRIEND_LEN + 1 + P.CODE_LEN
        for i in range(payload[0]):
            at = 1 + i * entry
            out[payload[at : at + P.FRIEND_LEN]] = (
                payload[at + P.FRIEND_LEN],
                payload[at + P.FRIEND_LEN + 1 : at + entry],
            )
        return out
    finally:
        await conn.close()


class ServerTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.server: Server = await start()

    async def asyncTearDown(self):
        await self.server.close()

    async def test_list_and_find(self):
        host, hub_id = await host_hub(self.server, session=7)
        try:
            hubs = await list_hubs(self.server)
            self.assertEqual(len(hubs), 1)
            self.assertEqual(hubs[0][0], hub_id)
            self.assertEqual(hubs[0][1], 4)
        finally:
            await host.close()

    async def test_mhxx_list_and_host(self):
        gu, gu_id = await host_hub(self.server, session=7)
        xx, xx_id = await host_hub_xx(self.server, session=8)
        try:
            conn = await connect(self.server.addr[1])
            try:
                await conn.send(P.T_LIST, header2(P.PROTO_MHXX, 0))
                typ, payload = await conn.read()
                self.assertEqual(typ, P.T_HUBS)  # XX still gets the old HUBS form
                self.assertEqual(struct.unpack("<I", payload[:4])[0], 1)
                self.assertEqual(struct.unpack("<Q", payload[4:12])[0], xx_id)
                self.assertEqual(len(payload), 4 + 8 + P.NETINFO_SIZE)
            finally:
                await conn.close()
            self.assertEqual([h[0] for h in await list_hubs(self.server)], [gu_id])
        finally:
            await gu.close()
            await xx.close()

    async def test_mh_rise_list(self):
        host = await connect(self.server.addr[1])
        try:
            await host.send(P.T_HOST, header(P.PROTO_RISE2, 0), info(9))
            typ, payload = await host.read()
            self.assertEqual(typ, P.T_HOSTED)
            rise2 = struct.unpack("<Q", payload[:8])[0]
            conn = await connect(self.server.addr[1])
            try:
                await conn.send(P.T_LIST, header(P.PROTO_RISE2, 0))
                typ, p = await conn.read()
                self.assertEqual(typ, P.T_HUBS)  # Rise still gets the old HUBS form
                self.assertEqual(struct.unpack("<I", p[:4])[0], 1)
                self.assertEqual(struct.unpack("<Q", p[4:12])[0], rise2)
                self.assertEqual(len(p), 4 + 8 + P.NETINFO_SIZE)
            finally:
                await conn.close()
            self.assertEqual(await list_hubs(self.server), [])  # MHGU never sees Rise hubs
        finally:
            await host.close()

    async def test_mh3g_4g_list(self):
        for proto in (P.PROTO_MH4U_US, P.PROTO_MH3U_US):
            host = await connect(self.server.addr[1])
            try:
                await host.send(P.T_HOST, header(proto, 0), info(10))
                typ, payload = await host.read()
                self.assertEqual(typ, P.T_HOSTED)
                hub_id = struct.unpack("<Q", payload[:8])[0]
                conn = await connect(self.server.addr[1])
                try:
                    await conn.send(P.T_LIST, header(proto, 0))
                    typ, p = await conn.read()
                    self.assertEqual(typ, P.T_HUBS)  # the old HUBS form, as for Rise and XX
                    self.assertEqual(struct.unpack("<I", p[:4])[0], 1)
                    self.assertEqual(struct.unpack("<Q", p[4:12])[0], hub_id)
                    self.assertEqual(len(p), 4 + 8 + P.NETINFO_SIZE)
                finally:
                    await conn.close()
            finally:
                await host.close()
        self.assertEqual(await list_hubs(self.server), [])  # MHGU never sees them

    async def test_join_tcp_and_udp(self):
        host, _ = await host_hub(self.server, session=9)
        player = await connect(self.server.addr[1])
        try:
            hub_id = next(iter(self.server.hubs))
            await player.send(P.T_JOIN, header(4, 0), struct.pack("<Q", hub_id))
            typ, payload = await host.read()
            self.assertEqual(typ, P.T_INCOMING)
            ticket = struct.unpack("<Q", payload[:8])[0]
            attach = await connect(self.server.addr[1])
            await attach.send(P.T_ATTACH, header(4, 0), struct.pack("<Q", ticket))
            typ, hp = await attach.read()
            self.assertEqual(typ, P.T_SPLICED)
            typ, pp = await player.read()
            self.assertEqual(typ, P.T_SPLICED)
            pair, host_secret = struct.unpack("<IQ", hp[:12])
            _, player_secret = struct.unpack("<IQ", pp[:12])
            await player.writer.drain()
            player.writer.write(b"up")
            await player.writer.drain()
            self.assertEqual(await attach.reader.readexactly(2), b"up")
            attach.writer.write(b"down")
            await attach.writer.drain()
            self.assertEqual(await player.reader.readexactly(4), b"down")

            loop = asyncio.get_running_loop()
            pu = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            hu = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            pu.bind(("127.0.0.1", 0))
            hu.bind(("127.0.0.1", 0))
            pu.setblocking(False)
            hu.setblocking(False)
            try:
                prefix = lambda pair, secret: P.UDP_MAGIC + P.u32(pair) + P.u64(secret)
                player.secret = player_secret
                hu.sendto(prefix(pair, host_secret), ("127.0.0.1", self.server.addr[1]))
                pu.sendto(prefix(pair, player_secret), ("127.0.0.1", self.server.addr[1]))
                await asyncio.sleep(0.1)
                pu.sendto(prefix(pair, player_secret) + b"udp-up", ("127.0.0.1", self.server.addr[1]))
                data, _ = await asyncio.wait_for(loop.sock_recvfrom(hu, 64), 3)
                self.assertEqual(data, b"udp-up")
                hu.sendto(prefix(pair, host_secret) + b"udp-down", ("127.0.0.1", self.server.addr[1]))
                data, _ = await asyncio.wait_for(loop.sock_recvfrom(pu, 64), 3)
                self.assertEqual(data, b"udp-down")
            finally:
                pu.close()
                hu.close()
            await attach.close()
        finally:
            await player.close()
            await host.close()

    async def test_session_code_find(self):
        host, _ = await host_hub(self.server, session=21, code=b"ABCD2345")
        try:
            player = await connect(self.server.addr[1])
            await player.send(P.T_FIND, header(4, 0), b"ABCD2345")
            typ, payload = await player.read()
            self.assertEqual(typ, P.T_HUBS4)
            self.assertEqual(struct.unpack("<I", payload[:4])[0], 1)
            await player.close()
        finally:
            await host.close()

    async def test_key_room(self):
        server = await start(lambda cfg: setattr(cfg, "key", "secret"))
        try:
            conn = await connect(server.addr[1])
            await conn.send(P.T_HOST, header(4, 0), info(31))
            typ, payload = await conn.read()
            self.assertEqual(typ, P.T_ERROR)
            self.assertEqual(struct.unpack("<I", payload[:4])[0], P.ERR_NOT_FOUND)
            await conn.close()

            room = P.room_from_key("secret")
            room_header = b"MHGS" + struct.pack("<HH", P.SERVER_PROTO, 4) + room
            conn = await connect(server.addr[1])
            await conn.send(P.T_HOST, room_header, info(32))
            typ, payload = await conn.read()
            self.assertEqual(typ, P.T_HOSTED)
            await conn.close()
        finally:
            await server.close()


class PresenceTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.server: Server = await start(lambda cfg: setattr(cfg, "req_rate", 100))

    async def asyncTearDown(self):
        await self.server.close()

    async def test_told_only_between_friends_that_list_back(self):
        a, b, c = friend(1), friend(2), friend(3)
        self.assertEqual(await ask_presence(self.server, 1, 0, [b, c]), {})
        got = await ask_presence(self.server, 2, P.STATE_HOSTING, [a])
        self.assertEqual(got, {a: (P.STATE_ONLINE, P.ZERO_CODE)})
        await ask_presence(self.server, 3, P.STATE_ONLINE, [b])
        got = await ask_presence(self.server, 1, P.STATE_IN_HUB, [b, c])
        self.assertEqual(got, {b: (P.STATE_HOSTING, P.ZERO_CODE)})

    async def test_hidden_player_is_left_out_of_the_answers(self):
        a, b = friend(1), friend(2)
        await ask_presence(self.server, 2, P.STATE_HOSTING, [a])
        seen = await ask_presence(self.server, 1, P.STATE_HIDDEN, [b])
        self.assertEqual(seen, {b: (P.STATE_HOSTING, P.ZERO_CODE)})
        self.assertEqual(await ask_presence(self.server, 2, P.STATE_ONLINE, [a]), {})

    async def test_dnd_and_invites_are_passed_on_as_they_came(self):
        a, b = friend(1), friend(2)
        for state in (P.STATE_DND, P.STATE_INVITE | 2 << 5 | 17):
            await ask_presence(self.server, 1, state, [b])
            got = await ask_presence(self.server, 2, P.STATE_ONLINE, [a])
            self.assertEqual(got, {a: (state, P.ZERO_CODE)}, hex(state))
