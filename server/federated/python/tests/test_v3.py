# SPDX-License-Identifier: GPL-3.0-only
# Based on the MIT-licensed original hub server, Copyright (c) 2026 Rokk; MIT notice kept in LICENSE-MIT as attribution.

import asyncio
import json
import os
import struct
import tempfile
import unittest

from mhgu_hub import ads
from mhgu_hub import protocol as P
from mhgu_hub.federation import PeerState
from mhgu_hub.identity import Identity
from mhgu_hub.web import admin, api

from tests.helpers import (
    connect,
    header,
    host_hub,
    list_hubs,
    peer_to,
    start,
)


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


class TLSControlTests(unittest.IsolatedAsyncioTestCase):
    async def test_tls_control_list_carries_signed_hubs(self):
        b = await start(lambda cfg: (setattr(cfg, "federation_allow", ["*"]), setattr(cfg, "federation_name", "B")))
        a = await start()
        try:
            host, hub_id = await host_hub(b, room=0, session=7)
            try:
                peer = a.fed.add_peer(peer_to(b, "B"))
                self.assertIsInstance(peer, PeerState)
                reader, writer, version = await a.fed.open_control(peer, 3.0)
                try:
                    self.assertEqual(version, 3)
                    ssl_object = writer.get_extra_info("ssl_object")
                    self.assertIsNotNone(ssl_object, "the control plane must be TLS")
                    self.assertEqual(ssl_object.version(), "TLSv1.3")
                    self.assertEqual(peer.version, 3)
                    self.assertEqual(a.fed.control_endpoint(peer), b.control_host + ":" + str(b.control_port))

                    await P.write_frame(writer, P.frame(P.T_FED_LIST, b"\0" * 16 + struct.pack("<H", 4)))
                    typ, payload = await P.read_frame(reader, P.FED_MAX_FRAME)
                finally:
                    writer.close()
                self.assertEqual(typ, P.T_FED_HUBS3)
                signed = ads.parse_hubs3(payload)
                self.assertEqual(len(signed), 1)
                ad = signed[0]
                self.assertTrue(ad.verify())
                self.assertEqual(ad.origin, b.identity.id)
                self.assertEqual(ad.hub_id, hub_id)
                self.assertEqual(ad.hops, 0)
                self.assertEqual(ad.link_proto, 4)

                view = a.fed.peer_views()[0]
                self.assertEqual(view["version"], 3)
                self.assertFalse(view["degraded"])
                self.assertTrue(view["signed"])
            finally:
                await host.close()
        finally:
            await a.close()
            await b.close()

    async def test_control_plane_rejects_v2_hello(self):
        b = await start(lambda cfg: setattr(cfg, "federation_allow", ["*"]))
        try:
            reader, writer = await asyncio.open_connection(
                b.control_host, b.control_port, ssl=b.tls.client_context(), server_hostname="mhgu-hub"
            )
            try:
                await P.write_frame(writer, P.frame(P.T_FED_HELLO2, hello2(Identity.load(""))))
                typ, payload = await P.read_frame(reader, P.FED_MAX_FRAME)
            finally:
                writer.close()
            self.assertEqual(typ, P.T_ERROR)
            self.assertEqual(struct.unpack("<I", payload[:4])[0], P.ERR_VERSION)
        finally:
            await b.close()

    async def test_control_plane_is_not_plaintext(self):
        b = await start(lambda cfg: setattr(cfg, "federation_allow", ["*"]))
        loop = asyncio.get_running_loop()
        loop.set_exception_handler(lambda _loop, _ctx: None)  # the TLS stack logs the failed handshake
        try:
            reader, writer = await asyncio.open_connection(b.control_host, b.control_port)
            try:
                writer.write(P.frame(P.T_FED_HELLO3, P.FED_MAGIC + struct.pack("<H", 3) + b"\0" * 16))
                await writer.drain()
                with self.assertRaises((asyncio.IncompleteReadError, ConnectionError, OSError)):
                    await asyncio.wait_for(P.read_frame(reader, P.FED_MAX_FRAME), 3)
            finally:
                writer.close()
        finally:
            await b.close()
            loop.set_exception_handler(None)

    async def test_control_plane_refuses_unknown_identity(self):
        b = await start(lambda cfg: setattr(cfg, "federation_name", "B"))
        a = await start()
        try:
            peer = a.fed.add_peer(peer_to(b, "B"))
            with self.assertRaises(Exception):
                await a.fed.open_control(peer, 3.0)
            self.assertEqual(peer.version, 0)
        finally:
            await a.close()
            await b.close()


class Peers3Tests(unittest.IsolatedAsyncioTestCase):
    async def test_peers3_is_signed_and_carries_control_endpoint(self):
        b = await start(lambda cfg: (
            setattr(cfg, "federation_allow", ["*"]),
            setattr(cfg, "federation_name", "B"),
            setattr(cfg, "federation_auto", True),
        ))
        c = await start(lambda cfg: (
            setattr(cfg, "federation_allow", ["*"]),
            setattr(cfg, "federation_name", "C"),
            setattr(cfg, "federation_presence", False),
            setattr(cfg, "federate", [peer_to(b, "B")]),
        ))
        a = await start(lambda cfg: (
            setattr(cfg, "federation_allow", ["*"]),
            setattr(cfg, "federation_presence", False),
        ))
        try:
            # C authenticates to B so B learns C's public key for its introduction.
            await c.fed.request_peer_list(0)
            peer = a.fed.add_peer(peer_to(b, "B"))
            reader, writer, version = await a.fed.open_control(peer, 3.0)
            try:
                self.assertEqual(version, 3)
                await P.write_frame(writer, P.frame(P.T_FED_PEERS3))
                typ, payload = await P.read_frame(reader, P.FED_MAX_FRAME)
            finally:
                writer.close()
            self.assertEqual(typ, P.T_FED_PEERS3_SIG)
            signed = ads.parse_peers3_sig(payload)
            self.assertIsNotNone(signed)
            self.assertEqual(signed.id, b.identity.id)
            self.assertTrue(signed.verify())

            introduced = {p.id: p for p in signed.peers()}
            self.assertIn(c.identity.id, introduced)
            item = introduced[c.identity.id]
            self.assertEqual(item.addr, f"{c.addr[0]}:{c.addr[1]}")
            self.assertEqual(item.control, f"{c.control_host}:{c.control_port}")
            self.assertEqual(item.public, c.identity.public)

            # Any edit to the signed body must invalidate the responder's signature.
            body = bytearray(signed.body)
            body[-1] ^= 0x01
            tampered = ads.SignedPeers(signed.id, signed.public, signed.issued_at, bytes(body), signed.sig)
            self.assertFalse(tampered.verify())
        finally:
            await a.close()
            await b.close()
            await c.close()

    async def test_signed_peer_introductions_persist(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = os.path.join(tmp, "federation.state")
            b = await start(lambda cfg: (
                setattr(cfg, "federation_allow", ["*"]),
                setattr(cfg, "federation_name", "B"),
                setattr(cfg, "federation_auto", True),
            ))
            c = await start(lambda cfg: (
                setattr(cfg, "federation_allow", ["*"]),
                setattr(cfg, "federation_name", "C"),
                setattr(cfg, "federation_presence", False),
                setattr(cfg, "federate", [peer_to(b, "B")]),
            ))
            a = await start(lambda cfg: (
                setattr(cfg, "federation_allow", ["*"]),
                setattr(cfg, "federation_name", "A"),
                setattr(cfg, "federation_presence", False),
                setattr(cfg, "federation_auto", True),
                setattr(cfg, "federation_state", state),
                setattr(cfg, "federate", [peer_to(b, "B")]),
            ))
            try:
                await c.fed.request_peer_list(0)
                await a.fed.gossip_once()
                ids = {p.cfg.key for p in a.fed.peers}
                self.assertIn(c.identity.id, ids, "signed PEERS3 auto-added C")
                with open(state, encoding="utf-8") as f:
                    text = f.read()
                self.assertIn(f"allow {c.identity.id}", text)
                self.assertIn(f"peer {c.identity.id}", text)
            finally:
                await a.close()
                await b.close()
                await c.close()


class StatusTests(unittest.IsolatedAsyncioTestCase):
    async def test_well_known_and_api_version_markers(self):
        b = await start(lambda cfg: (setattr(cfg, "federation_allow", ["*"]), setattr(cfg, "federation_name", "B"),
                                     setattr(cfg, "advertise", "")))
        a = await start(lambda cfg: (setattr(cfg, "federation_presence", False),
                                     setattr(cfg, "federate", [peer_to(b, "B")])))
        try:
            host, _ = await host_hub(b, session=5)
            try:
                await list_hubs(a)
            finally:
                await host.close()
            doc = json.loads(b.fed.well_known())
            self.assertEqual(doc["server_id"], b.identity.id)
            self.assertEqual(doc["versions"], [3, 2])
            self.assertEqual(doc["min_version"], 3)
            self.assertEqual(doc["control_endpoint"], f"{b.control_host}:{b.control_port}")
            self.assertIn("tls-control", doc["capabilities"])
            self.assertIn("signed-ads", doc["capabilities"])

            status = json.loads(api(b))
            self.assertEqual(status["federation"]["min_version"], 3)
            self.assertEqual(status["federation"]["control_endpoint"], f"{b.control_host}:{b.control_port}")
            peer_status = json.loads(api(a))
            self.assertEqual(peer_status["peers"][0]["version"], 3)
            self.assertTrue(peer_status["peers"][0]["signed"])
            self.assertIn("v3", admin(b).lower())
        finally:
            await a.close()
            await b.close()

    async def test_well_known_versions_follow_min_version(self):
        b = await start(lambda cfg: (setattr(cfg, "federation_min_version", 2),))
        try:
            doc = json.loads(b.fed.well_known())
            self.assertEqual(doc["versions"], [3, 2])
            self.assertEqual(doc["min_version"], 2)
        finally:
            await b.close()


class SignedAdTests(unittest.IsolatedAsyncioTestCase):
    async def test_tampered_hub_ad_is_not_ingested(self):
        b = await start(lambda cfg: (setattr(cfg, "federation_allow", ["*"]),))
        try:
            host, hub_id = await host_hub(b, session=8)
            try:
                ad = b.fed.local_hub_ads(b"\0" * 16)[0]
                self.assertTrue(ad.verify())
                raw = P.RawHub(ad.hub_id, ad.link_proto, ad.code, ad.info, ad.origin, ad.hops, ad)
                server = await start(lambda cfg: setattr(cfg, "federation_allow", ["*"]))
                try:
                    server.fed.ingest(0, b"\0" * 16, [raw], 1, None, set(), 3)
                    self.assertIn((b.identity.id, hub_id), server.fed.by_key)
                    # Wrong origin / broken signature must be refused before the cache.
                    bad = ads.HubAd(ad.origin, ad.public, ad.hops, ad.room, ad.hub_id + 1,
                                    ad.link_proto, ad.code, ad.info, ad.issued_at, ad.sig)
                    self.assertFalse(bad.verify())
                    server.fed.ingest(0, b"\0" * 16, [P.RawHub(bad.hub_id, bad.link_proto, bad.code,
                                                               bad.info, bad.origin, 0, bad)],
                                      1, None, set(), 3)
                    self.assertNotIn((b.identity.id, hub_id + 1), server.fed.by_key)
                finally:
                    await server.close()
            finally:
                await host.close()
        finally:
            await b.close()


if __name__ == "__main__":
    unittest.main()
