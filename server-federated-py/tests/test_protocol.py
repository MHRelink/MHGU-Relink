import unittest

from mhgu_hub import protocol as P
from mhgu_hub.config import Settings, parse_pool
from mhgu_hub.identity import Identity


class ProtocolTests(unittest.TestCase):
    def test_frame_roundtrip(self):
        data = P.frame(P.T_FED_JOIN, b"room", b"\x01\x02")
        self.assertEqual(data[:4], (1 + 4 + 2).to_bytes(4, "little"))
        self.assertEqual(data[4], P.T_FED_JOIN)

    def test_room_and_phone(self):
        self.assertEqual(P.room_from_key(""), P.PUBLIC_ROOM)
        self.assertEqual(P.room_from_key("public-phone"), P.PHONE_ROOM)
        self.assertNotEqual(P.room_from_key("secret"), P.PUBLIC_ROOM)

    def test_info_checks(self):
        info = bytearray(P.NETINFO_SIZE)
        info[P.NI_NET_TYPE] = 2
        info[P.NI_SSID] = 8
        info[P.NI_NODE_MAX] = 4
        info[P.NI_NODE_COUNT] = 1
        self.assertTrue(P.info_ok(bytes(info)))
        info[P.NI_NODE_COUNT] = 9
        self.assertFalse(P.info_ok(bytes(info)))

    def test_codes(self):
        self.assertTrue(P.code_ok(b"ABCD2345"))
        self.assertFalse(P.code_ok(b"ABCI2345"))
        self.assertEqual(P.code_shown(b"ABCD2345"), "ABCD-2345")
        self.assertEqual(P.friend_id(b"\x11" * 32), P.friend_id(b"\x11" * 32))
        self.assertEqual(len(P.friend_id(b"\x11" * 32)), P.FRIEND_LEN)

    def test_presence_roundtrip(self):
        u = P.PresenceUpdate(b"\x01" * 10, 2, b"ABCD2345", [b"\x02" * 10], [b"\x03" * 10], "hunter", "srv", 1)
        parsed = P.parse_presence_updates(P.encode_presence_updates([u], True), True)[0]
        self.assertEqual(parsed.id, u.id)
        self.assertEqual(parsed.friends, u.friends)
        self.assertEqual(parsed.origin, "srv")
        self.assertEqual(parsed.hops, 1)

    def test_pool(self):
        self.assertEqual(parse_pool("3-4"), (3, 4))
        self.assertEqual(parse_pool("off"), (0, 0))
        self.assertEqual(Settings(link_pool_low=3, link_pool_high=4).group(4), 3)
        self.assertEqual(Settings(link_pool_low=0).group(4), 4)

    def test_identity_roundtrip(self):
        ident = Identity.load("")
        self.assertTrue(ident.id.startswith("ed25519:"))
        self.assertEqual(len(ident.id), len("ed25519:") + 16)
        sig = ident.sign(b"hello")
        self.assertTrue(Identity.verify(ident.public, sig, b"hello"))
        self.assertFalse(Identity.verify(ident.public, sig, b"other"))


if __name__ == "__main__":
    unittest.main()
