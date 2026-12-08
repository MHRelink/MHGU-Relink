// SPDX-License-Identifier: GPL-3.0-only
// Based on the MIT-licensed original hub server, Copyright (c) 2026 Rokk; MIT notice kept in LICENSE-MIT as attribution.

package main

import (
	"encoding/binary"
	"net"
	"testing"
)

// header2: an MHXX request header. Lobby protocol 2 carries the port id the player
// agreed to share after the room, so the header is 40 bytes and the body starts there.
func header2(proto uint16, room byte) []byte {
	h := make([]byte, headerSize2)
	copy(h, "MHGS")
	binary.LittleEndian.PutUint16(h[4:], serverProto2)
	binary.LittleEndian.PutUint16(h[6:], proto)
	for i := 8; i < 24; i++ {
		h[i] = room
	}
	for i := 24; i < headerSize2; i++ {
		h[i] = 0x42 // a port id: the server keeps it for the admin page, not for the protocol
	}
	return h
}

func hostXX(t *testing.T, s *Server, room byte, players byte) (*net.TCPConn, uint64) {
	c := dial(t, s)
	send(t, c, tHost, header2(protoMHXX, room), testInfo(players))
	return c, binary.LittleEndian.Uint64(expect(t, c, tHosted))
}

// MHXX sends lobby protocol 2 and link protocol 0x5802, and still expects the old HUBS
// answer (no link protocol or session code per entry). The two games' hubs never see
// each other: 0x5802 is in a group of its own.
func TestMHXXListAndJoin(t *testing.T) {
	s := start(t, nil)
	gc := dial(t, s)
	send(t, gc, tHost, header(4, 7), testInfo(1))
	guID := binary.LittleEndian.Uint64(expect(t, gc, tHosted))
	hc, xxID := hostXX(t, s, 7, 1)

	// XX's list: HUBS, the XX hub only, in the old form (hub id and NetworkInfo).
	c := dial(t, s)
	send(t, c, tList, header2(protoMHXX, 7))
	p := expect(t, c, tHubs)
	if n := binary.LittleEndian.Uint32(p); n != 1 {
		t.Fatalf("XX sees %d hub(s), want 1", n)
	}
	if id := binary.LittleEndian.Uint64(p[4:]); id != xxID || id == guID {
		t.Fatalf("XX listed hub %d, want %d", id, xxID)
	}
	if want := 4 + 8 + netInfoSize; len(p) != want {
		t.Fatalf("XX answer is %d bytes, want %d (the old HUBS form)", len(p), want)
	}

	// GU's list: HUBS4, the GU hub only.
	if hubs := list(t, s, 4, 7); len(hubs) != 1 || hubs[guID] == nil || hubs[xxID] != nil {
		t.Fatalf("GU sees %v", hubs)
	}

	// XX joins through the same relay.
	pc := dial(t, s)
	send(t, pc, tJoin, header2(protoMHXX, 7), u64(xxID))
	ticket := expect(t, hc, tIncoming)
	ac := dial(t, s)
	send(t, ac, tAttach, header2(protoMHXX, 7), ticket)
	expect(t, ac, tSpliced)
	expect(t, pc, tSpliced)
	ac.Write([]byte("xx host"))
	b := make([]byte, 32)
	if n, _ := pc.Read(b); string(b[:n]) != "xx host" {
		t.Fatalf("player got %q", b[:n])
	}
}

// An unknown lobby protocol is refused with errVersion, not read as MHGU's.
func TestUnknownLobbyProtocol(t *testing.T) {
	s := start(t, nil)
	c := dial(t, s)
	h := header(4, 0)
	binary.LittleEndian.PutUint16(h[4:], 3)
	send(t, c, tList, h)
	p := expect(t, c, tError)
	if code := binary.LittleEndian.Uint32(p); code != errVersion {
		t.Fatalf("error %d, want %d", code, errVersion)
	}
}

// MHXX is served although its link protocol is above max-proto (100 by default), which
// stays the limit for MHGU-compatible protocols.
func TestMHXXAboveMaxProto(t *testing.T) {
	s := start(t, func(c *Config) { c.MaxProto = 100 })
	if _, id := hostXX(t, s, 0, 1); id == 0 {
		t.Fatal("MHXX hub refused")
	}
}
