# SPDX-License-Identifier: GPL-3.0-only
# Based on the MIT-licensed original hub server, Copyright (c) 2026 Rokk; MIT notice kept in LICENSE-MIT as attribution.

import time
import unittest

from mhgu_hub import ads
from mhgu_hub import protocol as P
from mhgu_hub.config import Settings, parse_pool
from mhgu_hub.identity import Identity


def netinfo(session=7):
    data = bytearray(P.NETINFO_SIZE)
    data[P.NI_NET_TYPE] = 2
    data[P.NI_SSID] = 10
    data[P.NI_NODE_MAX] = 4
    data[P.NI_NODE_COUNT] = 1
    data[P.NI_SESSION_ID] = session
    for i in range(6):
        data[P.NI_BSSID + i] = session
    return bytes(data)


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

    def test_hub_ad_sign_verify_and_tamper(self):
        ident = Identity.load("")
        room = bytes(range(16))
        ad = ads.HubAd.create(ident, room, 42, 4, b"ABCD2345", netinfo(7), hops=2)
        self.assertTrue(ad.verify())
        self.assertEqual(ad.origin, ident.id)
        self.assertEqual(ad.hops, 2)

        raw = ads.encode_hubs3([ad])
        parsed = ads.parse_hubs3(raw)
        self.assertEqual(len(parsed), 1)
        self.assertEqual(parsed[0].hub_id, 42)
        self.assertEqual(parsed[0].room, room)
        self.assertEqual(parsed[0].hops, 2)
        self.assertTrue(parsed[0].verify())

        changed = ads.HubAd(ad.origin, ad.public, ad.hops, ad.room, 43, ad.link_proto,
                            ad.code, ad.info, ad.issued_at, ad.sig)
        self.assertFalse(changed.verify())
        # hops are not signed: a forwarding server may raise them.
        forwarded = ads.HubAd(ad.origin, ad.public, 3, ad.room, ad.hub_id, ad.link_proto,
                              ad.code, ad.info, ad.issued_at, ad.sig)
        self.assertTrue(forwarded.verify())
        forged = ads.HubAd("ed25519:AAAAAAAAAAAAAAAA", ad.public, ad.hops, ad.room, ad.hub_id,
                           ad.link_proto, ad.code, ad.info, ad.issued_at, ad.sig)
        self.assertFalse(forged.verify())

    def test_hub_ad_issued_at_window(self):
        ident = Identity.load("")
        now = int(time.time())
        for offset, expected in ((-P.FED_AD_WINDOW, True), (P.FED_AD_WINDOW, True),
                                 (-P.FED_AD_WINDOW - 1, False), (P.FED_AD_WINDOW + 1, False)):
            ad = ads.HubAd.create(ident, b"\0" * 16, 1, 4, P.ZERO_CODE, netinfo(), issued_at=now + offset)
            self.assertEqual(ad.verify(), expected, offset)
        # A tampered timestamp invalidates the signature as well.
        ad = ads.HubAd.create(ident, b"\0" * 16, 1, 4, P.ZERO_CODE, netinfo(), issued_at=now)
        stale = ads.HubAd(ad.origin, ad.public, ad.hops, ad.room, ad.hub_id, ad.link_proto,
                          ad.code, ad.info, now - 3600, ad.sig)
        self.assertFalse(stale.verify())

    def test_peers3_signed_roundtrip_and_tamper(self):
        ident = Identity.load("")
        other = Identity.load("")
        now = int(time.time())
        peers = [
            ads.PeerAd(other.id, other.public, "10.0.0.2:39510", "10.0.0.2:39514", "B", now),
            ads.PeerAd(ident.id, ident.public, "10.0.0.1:39510", "", "A", now),
        ]
        body = ads.encode_peers3(peers)
        signed = ads.parse_peers3_sig(ads.sign_peers3(ident, body))
        self.assertIsNotNone(signed)
        self.assertEqual(signed.id, ident.id)
        self.assertTrue(signed.verify())
        parsed = signed.peers()
        self.assertEqual([p.id for p in parsed], [other.id, ident.id])
        self.assertEqual(parsed[0].control, "10.0.0.2:39514")
        self.assertTrue(parsed[0].fingerprint_ok())

        tampered = ads.SignedPeers(signed.id, signed.public, signed.issued_at, body[:-1] + b"X", signed.sig)
        self.assertFalse(tampered.verify())
        expired = ads.SignedPeers(signed.id, signed.public, now - 3600, signed.body, signed.sig)
        self.assertFalse(expired.verify())

    def test_hello_version_and_strings(self):
        payload = P.FED_MAGIC + b"\x03\x00" + b"tail"
        self.assertEqual(P.hello_version(payload), 3)
        self.assertEqual(P.hello_version(b"nope"), 0)
        strings = P.parse_hello_strings(b"\x03abc\x05x:123", 0)
        self.assertEqual(strings, ("abc", "x:123"))
        self.assertEqual(P.parse_hello_strings(b"\x03abc", 0), ("abc", ""))


if __name__ == "__main__":
    unittest.main()
