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

// MH Rise hosts under 0x5201/0x5202, searches both, and expects the old HUBS form. Its hubs stay
// in their own groups, apart from MHGU's and MHXX's.
func TestMHRiseList(t *testing.T) {
	s := start(t, nil)
	r2 := dial(t, s)
	send(t, r2, tHost, header(protoRise2, 3), testInfo(1))
	rise2 := binary.LittleEndian.Uint64(expect(t, r2, tHosted))
	r1 := dial(t, s)
	send(t, r1, tHost, header(protoRise1, 3), testInfo(2))
	rise1 := binary.LittleEndian.Uint64(expect(t, r1, tHosted))

	for _, tc := range []struct {
		proto uint16
		id    uint64
	}{{protoRise2, rise2}, {protoRise1, rise1}} {
		c := dial(t, s)
		send(t, c, tList, header(tc.proto, 3))
		p := expect(t, c, tHubs)
		if n := binary.LittleEndian.Uint32(p); n != 1 {
			t.Fatalf("Rise %#x sees %d hub(s), want 1", tc.proto, n)
		}
		if id := binary.LittleEndian.Uint64(p[4:]); id != tc.id {
			t.Fatalf("Rise %#x listed hub %d, want %d", tc.proto, id, tc.id)
		}
		if want := 4 + 8 + netInfoSize; len(p) != want {
			t.Fatalf("Rise %#x answer is %d bytes, want %d (the old HUBS form)", tc.proto, len(p), want)
		}
	}

	if hubs := list(t, s, 4, 3); len(hubs) != 0 {
		t.Fatalf("MHGU sees Rise hubs: %v", hubs)
	}
	c := dial(t, s)
	send(t, c, tList, header2(protoMHXX, 3))
	if n := binary.LittleEndian.Uint32(expect(t, c, tHubs)); n != 0 {
		t.Fatalf("MHXX sees %d Rise hub(s)", n)
	}
}

// MH3U and MH4U also use the old HUBS form, under their own per-region link protocols.
func TestMH3G4GList(t *testing.T) {
	s := start(t, nil)
	for _, proto := range []uint16{protoMH4UUS, protoMH3UUS} {
		c := dial(t, s)
		send(t, c, tHost, header(proto, 5), testInfo(1))
		id := binary.LittleEndian.Uint64(expect(t, c, tHosted))
		l := dial(t, s)
		send(t, l, tList, header(proto, 5))
		p := expect(t, l, tHubs)
		if n := binary.LittleEndian.Uint32(p); n != 1 {
			t.Fatalf("%#x sees %d hub(s), want 1", proto, n)
		}
		if got := binary.LittleEndian.Uint64(p[4:]); got != id {
			t.Fatalf("%#x listed hub %d, want %d", proto, got, id)
		}
		if want := 4 + 8 + netInfoSize; len(p) != want {
			t.Fatalf("%#x answer is %d bytes, want %d (the old HUBS form)", proto, len(p), want)
		}
	}
	if hubs := list(t, s, 4, 5); len(hubs) != 0 {
		t.Fatalf("MHGU sees MH3U/MH4U hubs: %v", hubs)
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
