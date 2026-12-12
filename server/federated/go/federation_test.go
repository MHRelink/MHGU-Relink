// SPDX-License-Identifier: GPL-3.0-only
// Based on the MIT-licensed original hub server, Copyright (c) 2026 Rokk; MIT notice kept in LICENSE-MIT as attribution.

package main

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"os"
	"testing"
	"time"
)

type fedTestServer struct {
	s       *Server
	addr    string
	control string
}

func startFedTest(t *testing.T, edit func(*Config)) *fedTestServer {
	t.Helper()
	cfg := DefaultConfig()
	cfg.Addr = "127.0.0.1:0"
	cfg.ControlAddr = "127.0.0.1:0"
	cfg.Web = ""
	cfg.IdentityFile = ""
	cfg.FederationState = ""
	cfg.HandshakeTime = 2 * time.Second
	cfg.PingEvery = 5 * time.Second
	if edit != nil {
		edit(&cfg)
	}
	s := NewServer(cfg)
	if err := s.Listen(); err != nil {
		t.Fatalf("listen: %v", err)
	}
	go s.Serve()
	t.Cleanup(s.Close)
	return &fedTestServer{s: s, addr: s.Addr().String(), control: s.controlAddr()}
}

func fedPeer(ts *fedTestServer, name string) Peer {
	return Peer{Addr: ts.addr, Control: ts.control, Key: ts.s.identity.ID, Name: name, Pub: ts.s.identity.Public}
}

func allowIdentity(t *testing.T, ts *fedTestServer, id string) {
	t.Helper()
	ts.s.mu.Lock()
	ts.s.cfg.FederationAllow = append(ts.s.cfg.FederationAllow, id)
	ts.s.mu.Unlock()
}

func fedHeader(linkProto uint16, room byte) []byte {
	h := make([]byte, headerSize)
	copy(h, "MHGS")
	binary.LittleEndian.PutUint16(h[4:], serverProto)
	binary.LittleEndian.PutUint16(h[6:], linkProto)
	for i := 8; i < 24; i++ {
		h[i] = room
	}
	return h
}

func fedInfo(players, session byte) []byte {
	i := make([]byte, netInfoSize)
	i[niNetType] = 2
	i[niSSID] = 10
	i[niNodeMax] = 4
	i[niNodeCount] = players
	i[niSessionID] = session
	for k := 0; k < 6; k++ {
		i[niBSSID+k] = session
	}
	return i
}

func dialFed(t *testing.T, addr string) *net.TCPConn {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	c.SetDeadline(time.Now().Add(5 * time.Second))
	return c.(*net.TCPConn)
}

func readFedFrame(t *testing.T, c net.Conn) (byte, []byte) {
	t.Helper()
	typ, p, err := readFrame(c, fedMaxFrame)
	if err != nil {
		t.Fatalf("read frame: %v", err)
	}
	return typ, p
}

func hostFedHub(t *testing.T, ts *fedTestServer, room, session byte) (*net.TCPConn, uint64) {
	return hostFedHubCode(t, ts, room, session, nil)
}

func hostFedHubCode(t *testing.T, ts *fedTestServer, room, session byte, code []byte) (*net.TCPConn, uint64) {
	t.Helper()
	c := dialFed(t, ts.addr)
	body := fedInfo(1, session)
	if code != nil {
		body = append(body, code...)
	}
	if err := writeFrame(c, frame(tHost, fedHeader(4, room), body)); err != nil {
		t.Fatal(err)
	}
	typ, p := readFedFrame(t, c)
	if typ != tHosted || len(p) < 8 {
		t.Fatalf("host answer type %d", typ)
	}
	return c, binary.LittleEndian.Uint64(p)
}

type listedHub struct {
	id    uint64
	proto uint16
	code  [8]byte
	info  []byte
}

func listFedHubs(t *testing.T, ts *fedTestServer, room byte) []listedHub {
	t.Helper()
	c := dialFed(t, ts.addr)
	defer c.Close()
	writeFrame(c, frame(tList, fedHeader(4, room)))
	typ, p := readFedFrame(t, c)
	if typ != tHubs4 || len(p) < 4 {
		t.Fatalf("list answer type %d", typ)
	}
	n := int(binary.LittleEndian.Uint32(p))
	entry := 8 + 2 + codeLen + netInfoSize
	var out []listedHub
	for i := 0; i < n; i++ {
		at := 4 + i*entry
		if at+entry > len(p) {
			t.Fatalf("short list answer")
		}
		e := listedHub{id: binary.LittleEndian.Uint64(p[at:]), proto: binary.LittleEndian.Uint16(p[at+8:])}
		copy(e.code[:], p[at+10:at+10+codeLen])
		e.info = append([]byte{}, p[at+10+codeLen:at+entry]...)
		out = append(out, e)
	}
	return out
}

func findFedHub(t *testing.T, ts *fedTestServer, code []byte) []listedHub {
	t.Helper()
	c := dialFed(t, ts.addr)
	defer c.Close()
	writeFrame(c, frame(tFind, fedHeader(4, 0), code))
	typ, p := readFedFrame(t, c)
	if typ != tHubs4 || len(p) < 4 {
		t.Fatalf("find answer type %d", typ)
	}
	n := int(binary.LittleEndian.Uint32(p))
	entry := 8 + 2 + codeLen + netInfoSize
	var out []listedHub
	for i := 0; i < n; i++ {
		at := 4 + i*entry
		if at+entry > len(p) {
			break
		}
		e := listedHub{id: binary.LittleEndian.Uint64(p[at:]), proto: binary.LittleEndian.Uint16(p[at+8:])}
		copy(e.code[:], p[at+10:at+10+codeLen])
		e.info = append([]byte{}, p[at+10+codeLen:at+entry]...)
		out = append(out, e)
	}
	return out
}

// TestFederationV3TLSControlList proves the LIST control path runs on TLS 1.3, returns HUBS3 and
// carries hub advertisements signed by their origin.
func TestFederationV3TLSControlList(t *testing.T) {
	b := startFedTest(t, nil)
	hostConn, hubID := hostFedHub(t, b, 0, 21)
	defer hostConn.Close()
	a := startFedTest(t, nil)
	allowIdentity(t, b, a.s.identity.ID)

	// The control certificate is self-signed from the Ed25519 identity (CN = ed25519:<id>).
	raw, err := tls.Dial("tcp", b.control, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13})
	if err != nil {
		t.Fatalf("tls dial: %v", err)
	}
	st := raw.ConnectionState()
	if st.Version != tls.VersionTLS13 {
		t.Fatalf("control port negotiated TLS %x, want TLS 1.3", st.Version)
	}
	if len(st.PeerCertificates) == 0 || st.PeerCertificates[0].Subject.CommonName != b.s.identity.ID {
		t.Fatalf("control certificate CN is not the identity: %+v", st.PeerCertificates)
	}
	raw.Close()

	p := &peerState{cfg: fedPeer(b, "B"), name: "B", addr: b.addr, control: b.control}
	c, version, err := a.s.openFed(p, 3*time.Second, true)
	if err != nil {
		t.Fatalf("v3 control handshake: %v", err)
	}
	defer c.Close()
	if version != fedVersion3 {
		t.Fatalf("negotiated v%d, want v3", version)
	}
	req := append(make([]byte, 16), 4, 0)
	if err := writeFrame(c, frame(tFedList, req)); err != nil {
		t.Fatal(err)
	}
	typ, payload := readFedFrame(t, c)
	if typ != tFedHubs3 {
		t.Fatalf("control LIST answer type %d, want HUBS3", typ)
	}
	ads := parseHubs3(payload)
	if len(ads) != 1 {
		t.Fatalf("signed LIST returned %d ads, want 1", len(ads))
	}
	if ads[0].id != hubID || ads[0].origin != b.s.identity.ID || !verifyHubAd(ads[0]) {
		t.Fatalf("bad signed ad: %+v", ads[0])
	}
}

// TestFederationV3HandshakeRejectsOldVersions: v1 is gone, v2 is refused unless min version is 2,
// and the control port accepts only HELLO3.
func TestFederationV3HandshakeRejectsOldVersions(t *testing.T) {
	b := startFedTest(t, func(c *Config) { c.FederationAllow = []string{"*"} })
	// Narrow the allow list after start so the "stranger" case below is refused.
	b.s.mu.Lock()
	b.s.cfg.FederationAllow = []string{b.s.identity.ID}
	b.s.mu.Unlock()

	// v1 HELLO (type 32, version 1) on the game port.
	c := dialFed(t, b.addr)
	defer c.Close()
	v1 := []byte(fedMagic)
	v1 = append(v1, 1, 0, byte(len("old")))
	v1 = append(v1, "old"...)
	v1 = append(v1, make([]byte, fedNonce)...)
	if err := writeFrame(c, frame(tFedHello3, v1)); err != nil {
		t.Fatal(err)
	}
	typ, p := readFedFrame(t, c)
	if typ != tError || len(p) < 4 || binary.LittleEndian.Uint32(p) != errVersion {
		t.Fatalf("v1 hello got frame %d, want ERROR(%d)", typ, errVersion)
	}

	// v2 HELLO2 on the game port, refused by the default min version 3.
	id, _ := loadIdentity("")
	h2 := []byte(fedMagic)
	h2 = append(h2, 2, 0, byte(len(id.ID)))
	h2 = append(h2, id.ID...)
	h2 = append(h2, id.Public[:]...)
	h2 = append(h2, 0)
	h2 = append(h2, make([]byte, fedNonce)...)
	c2 := dialFed(t, b.addr)
	defer c2.Close()
	if err := writeFrame(c2, frame(tFedHello2, h2)); err != nil {
		t.Fatal(err)
	}
	typ, p = readFedFrame(t, c2)
	if typ != tError || binary.LittleEndian.Uint32(p) != errVersion {
		t.Fatalf("v2 hello got frame %d, want ERROR(%d)", typ, errVersion)
	}

	// HELLO2 on the TLS control port is refused too.
	tc, err := tls.Dial("tcp", b.control, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13})
	if err != nil {
		t.Fatalf("tls dial: %v", err)
	}
	defer tc.Close()
	if err := writeFrame(tc, frame(tFedHello2, h2)); err != nil {
		t.Fatal(err)
	}
	typ, p = readFedFrame(t, tc)
	if typ != tError || binary.LittleEndian.Uint32(p) != errVersion {
		t.Fatalf("v2 control hello got frame %d, want ERROR(%d)", typ, errVersion)
	}

	// A v3 HELLO3 from an identity that is not allowed is an authentication failure.
	stranger, _ := loadIdentity("")
	h3 := helloPayload(stranger, "stranger", make([]byte, fedNonce), "", "")
	c3 := dialFed(t, b.addr)
	defer c3.Close()
	if err := writeFrame(c3, frame(tFedHello3, h3)); err != nil {
		t.Fatal(err)
	}
	typ, p = readFedFrame(t, c3)
	if typ != tError || binary.LittleEndian.Uint32(p) != errFedAuth {
		t.Fatalf("stranger hello got frame %d, want ERROR(%d)", typ, errFedAuth)
	}
}

func TestSignedHubAdTamper(t *testing.T) {
	cfg := DefaultConfig()
	cfg.IdentityFile = ""
	cfg.FederationState = ""
	s := NewServer(cfg)
	info := fedInfo(1, 7)
	var room [16]byte
	room[0] = 9
	hubs := s.signHubAds([]remoteHub{{
		room: room, id: 42, proto: 4, code: [codeLen]byte{'A', 'B', 'C', 'D', '2', '3', '4', '5'}, info: [netInfoSize]byte{},
	}})
	copy(hubs[0].info[:], info)
	hubs = s.signHubAds(hubs)
	encoded := encodeHubs3(hubs)
	parsed := parseHubs3(encoded)
	if len(parsed) != 1 || parsed[0].id != 42 || parsed[0].origin != s.identity.ID {
		t.Fatalf("valid signed ad did not round-trip: %+v", parsed)
	}

	tampered := append([]remoteHub{}, hubs...)
	tampered[0].id = 43
	if verifyHubAd(tampered[0]) {
		t.Fatal("a tampered hub id still verifies")
	}
	if got := parseHubs3(encodeHubs3(tampered)); len(got) != 0 {
		t.Fatalf("a tampered ad was accepted: %+v", got)
	}

	sig := hubs[0]
	sig.sig[0] ^= 0x40
	if verifyHubAd(sig) {
		t.Fatal("a tampered signature still verifies")
	}

	fp := hubs[0]
	fp.originPub[0] ^= 1
	if verifyHubAd(fp) {
		t.Fatal("an advertisement whose key does not match its origin still verifies")
	}

	old := hubs[0]
	old.issuedAt = uint64(time.Now().Add(-10 * time.Minute).Unix())
	copy(old.sig[:], s.identity.sign(hubAdParts(old.origin, old.originPub, old.room, old.id, old.proto, old.code, old.info, old.issuedAt)...))
	if verifyHubAd(old) {
		t.Fatal("an advertisement outside the ±5 minute window still verifies")
	}
}

func readDirectAnswer(t *testing.T, c *net.UDPConn) (uint32, uint64, *net.UDPAddr, uint64) {
	t.Helper()
	c.SetReadDeadline(time.Now().Add(10 * time.Second))
	for {
		b := make([]byte, 64)
		n, _, err := c.ReadFromUDP(b)
		if err != nil {
			t.Fatalf("no direct answer: %v", err)
		}
		if n != udpQuerySize || string(b[:4]) != peerAnswer {
			continue
		}
		return binary.LittleEndian.Uint32(b[4:]), binary.LittleEndian.Uint64(b[8:]),
			&net.UDPAddr{IP: net.IP(append([]byte{}, b[16:20]...)), Port: int(binary.BigEndian.Uint16(b[20:22]))},
			binary.LittleEndian.Uint64(b[24:])
	}
}

func directQuery(pair uint32, secret uint64) []byte {
	q := append(relayPrefix(pair, secret), []byte(peerQuery)...)
	return append(q, make([]byte, 12)...)
}

// TestFederationV3ListJoinFindAndPunch covers LIST, FIND, proxied JOIN, the TCP/UDP relay and the
// PUNCH_ASK/PUNCH_ADDR exchange over a v3 control connection.
func TestFederationV3ListJoinFindAndPunch(t *testing.T) {
	b := startFedTest(t, nil)
	code := []byte("ABCD2345")
	hostConn, hubID := hostFedHubCode(t, b, 0, 7, code)
	defer hostConn.Close()
	a := startFedTest(t, func(c *Config) { c.Federate = []Peer{fedPeer(b, "B")} })
	allowIdentity(t, b, a.s.identity.ID)
	allowIdentity(t, a, b.s.identity.ID)
	b.s.addPeer(fedPeer(a, "A"))

	hubs := listFedHubs(t, a, 0)
	if len(hubs) != 1 {
		t.Fatalf("A lists %d hubs, want 1", len(hubs))
	}
	alias := hubs[0].id
	if alias == hubID {
		t.Fatal("remote hub was not given a local alias")
	}
	views := a.s.peerViews()
	if len(views) != 1 || views[0].Version != fedVersion3 || views[0].Degraded {
		t.Fatalf("peer version markers: %+v", views)
	}

	// FIND by session code works across the federation.
	found := findFedHub(t, a, code)
	if len(found) != 1 || found[0].id != alias {
		t.Fatalf("federated FIND returned %+v", found)
	}

	player := dialFed(t, a.addr)
	defer player.Close()
	if err := writeFrame(player, frame(tJoin, fedHeader(4, 0), u64(alias))); err != nil {
		t.Fatal(err)
	}
	typ, p := readFedFrame(t, hostConn)
	if typ != tIncoming || len(p) < 8 {
		t.Fatalf("host got frame %d, want INCOMING", typ)
	}
	attach := dialFed(t, b.addr)
	defer attach.Close()
	if err := writeFrame(attach, frame(tAttach, fedHeader(4, 0), u64(binary.LittleEndian.Uint64(p)))); err != nil {
		t.Fatal(err)
	}
	typ, hp := readFedFrame(t, attach)
	if typ != tSpliced {
		t.Fatalf("host attach got %d, want SPLICED", typ)
	}
	typ, pp := readFedFrame(t, player)
	if typ != tSpliced {
		t.Fatalf("player got %d, want SPLICED", typ)
	}
	peerPair, hostSecret := binary.LittleEndian.Uint32(hp), binary.LittleEndian.Uint64(hp[4:])
	localPair, localSecret := binary.LittleEndian.Uint32(pp), binary.LittleEndian.Uint64(pp[4:])

	player.SetDeadline(time.Now().Add(5 * time.Second))
	attach.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := player.Write([]byte("from player")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len("from player"))
	if _, err := io.ReadFull(attach, got); err != nil || string(got) != "from player" {
		t.Fatalf("host read %q, %v", got, err)
	}
	attach.Write([]byte("from host"))
	got = make([]byte, len("from host"))
	if _, err := io.ReadFull(player, got); err != nil || string(got) != "from host" {
		t.Fatalf("player read %q, %v", got, err)
	}

	playerUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer playerUDP.Close()
	hostUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer hostUDP.Close()
	aUDP := a.s.udp.LocalAddr().(*net.UDPAddr)
	bUDP := b.s.udp.LocalAddr().(*net.UDPAddr)
	hostUDP.WriteToUDP(relayPrefix(peerPair, hostSecret), bUDP)
	playerUDP.WriteToUDP(relayPrefix(localPair, localSecret), aUDP)
	time.Sleep(100 * time.Millisecond)
	buf := make([]byte, 64)
	playerUDP.WriteToUDP(append(relayPrefix(localPair, localSecret), []byte("udp up")...), aUDP)
	n, _, err := hostUDP.ReadFromUDP(buf)
	if err != nil || string(buf[:n]) != "udp up" {
		t.Fatalf("host UDP read %q, %v", buf[:n], err)
	}
	hostUDP.WriteToUDP(append(relayPrefix(peerPair, hostSecret), []byte("udp down")...), bUDP)
	n, _, err = playerUDP.ReadFromUDP(buf)
	if err != nil || string(buf[:n]) != "udp down" {
		t.Fatalf("player UDP read %q, %v", buf[:n], err)
	}

	if localPair != peerPair {
		t.Fatalf("federated join used different pair ids (%08x/%08x)", localPair, peerPair)
	}
	playerUDP.WriteToUDP(directQuery(localPair, localSecret), aUDP)
	hostUDP.WriteToUDP(directQuery(peerPair, hostSecret), bUDP)
	pa, ps, paddr, dk := readDirectAnswer(t, playerUDP)
	ha, hs, haddr, dk2 := readDirectAnswer(t, hostUDP)
	if pa != localPair || ps != localSecret || ha != peerPair || hs != hostSecret {
		t.Fatalf("direct answers use the wrong pair/secret")
	}
	if dk == 0 || dk != dk2 {
		t.Fatalf("direct keys differ: %016x / %016x", dk, dk2)
	}
	playerUDP.WriteToUDP(append(relayPrefix(localPair, dk), []byte("direct up")...), paddr)
	hostUDP.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, _, err = hostUDP.ReadFromUDP(buf)
	if err != nil || binary.LittleEndian.Uint32(buf[4:]) != peerPair || string(buf[udpHeader:n]) != "direct up" {
		t.Fatalf("direct up datagram %q, %v", buf[:n], err)
	}
	hostUDP.WriteToUDP(append(relayPrefix(peerPair, dk), []byte("direct down")...), haddr)
	playerUDP.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, _, err = playerUDP.ReadFromUDP(buf)
	if err != nil || binary.LittleEndian.Uint32(buf[4:]) != localPair || string(buf[udpHeader:n]) != "direct down" {
		t.Fatalf("direct down datagram %q, %v", buf[:n], err)
	}
}

// TestFederationV3Transitive checks forwarded advertisements keep their origin signature and that
// joins and punches cross two hops.
func TestFederationV3Transitive(t *testing.T) {
	cSrv := startFedTest(t, func(c *Config) { c.FederationTransitive = 1 })
	hostConn, _ := hostFedHub(t, cSrv, 0, 41)
	defer hostConn.Close()
	b := startFedTest(t, func(c *Config) {
		c.FederationTransitive = 1
	})
	cSrv.s.mu.Lock()
	cSrv.s.cfg.FederationAllow = append(cSrv.s.cfg.FederationAllow, b.s.identity.ID)
	cSrv.s.mu.Unlock()
	b.s.addPeer(fedPeer(cSrv, "C"))
	a := startFedTest(t, func(c *Config) {
		c.FederationTransitive = 1
		c.Federate = []Peer{fedPeer(b, "B")}
	})
	allowIdentity(t, b, a.s.identity.ID)
	allowIdentity(t, a, b.s.identity.ID)
	b.s.addPeer(fedPeer(a, "A"))

	hubs := listFedHubs(t, a, 0)
	if len(hubs) != 1 {
		t.Fatalf("A sees %d hubs two hops away, want 1", len(hubs))
	}
	capital := hubs[0].id
	a.s.mu.Lock()
	rh := a.s.fed.get(capital)
	a.s.mu.Unlock()
	if rh == nil || rh.origin != cSrv.s.identity.ID || rh.hops != 1 || !verifyHubAd(*rh) {
		t.Fatalf("forwarded ad lost its origin signature: %+v", rh)
	}

	player := dialFed(t, a.addr)
	defer player.Close()
	if err := writeFrame(player, frame(tJoin, fedHeader(4, 0), u64(capital))); err != nil {
		t.Fatal(err)
	}
	typ, p := readFedFrame(t, hostConn)
	if typ != tIncoming {
		t.Fatalf("host got %d, want INCOMING", typ)
	}
	attach := dialFed(t, cSrv.addr)
	defer attach.Close()
	writeFrame(attach, frame(tAttach, fedHeader(4, 0), u64(binary.LittleEndian.Uint64(p))))
	typ, hp := readFedFrame(t, attach)
	if typ != tSpliced {
		t.Fatalf("host attach got %d", typ)
	}
	typ, pp := readFedFrame(t, player)
	if typ != tSpliced {
		t.Fatalf("player got %d", typ)
	}
	peerPair, hostSecret := binary.LittleEndian.Uint32(hp), binary.LittleEndian.Uint64(hp[4:])
	localPair, localSecret := binary.LittleEndian.Uint32(pp), binary.LittleEndian.Uint64(pp[4:])
	player.SetDeadline(time.Now().Add(5 * time.Second))
	attach.SetDeadline(time.Now().Add(5 * time.Second))
	player.Write([]byte("three hops"))
	got := make([]byte, 10)
	if _, err := io.ReadFull(attach, got); err != nil || string(got) != "three hops" {
		t.Fatalf("host read %q, %v", got, err)
	}
	attach.Write([]byte("back"))
	got = got[:4]
	if _, err := io.ReadFull(player, got); err != nil || string(got) != "back" {
		t.Fatalf("player read %q, %v", got, err)
	}
	if localPair != peerPair {
		t.Fatalf("transitive join used different pair ids (%08x/%08x)", localPair, peerPair)
	}

	playerUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer playerUDP.Close()
	hostUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer hostUDP.Close()
	aUDP := a.s.udp.LocalAddr().(*net.UDPAddr)
	cUDP := cSrv.s.udp.LocalAddr().(*net.UDPAddr)
	hostUDP.WriteToUDP(relayPrefix(peerPair, hostSecret), cUDP)
	playerUDP.WriteToUDP(relayPrefix(localPair, localSecret), aUDP)
	time.Sleep(100 * time.Millisecond)
	buf := make([]byte, 64)
	playerUDP.WriteToUDP(append(relayPrefix(localPair, localSecret), []byte("chain up")...), aUDP)
	n, _, err := hostUDP.ReadFromUDP(buf)
	if err != nil || string(buf[:n]) != "chain up" {
		t.Fatalf("host UDP read %q, %v", buf[:n], err)
	}
	hostUDP.WriteToUDP(append(relayPrefix(peerPair, hostSecret), []byte("chain down")...), cUDP)
	n, _, err = playerUDP.ReadFromUDP(buf)
	if err != nil || string(buf[:n]) != "chain down" {
		t.Fatalf("player UDP read %q, %v", buf[:n], err)
	}

	playerUDP.WriteToUDP(directQuery(localPair, localSecret), aUDP)
	hostUDP.WriteToUDP(directQuery(peerPair, hostSecret), cUDP)
	pa, ps, paddr, dk := readDirectAnswer(t, playerUDP)
	ha, hs, haddr, dk2 := readDirectAnswer(t, hostUDP)
	if pa != localPair || ps != localSecret || ha != peerPair || hs != hostSecret {
		t.Fatalf("transitive direct answers use wrong pair/secret")
	}
	if dk == 0 || dk != dk2 {
		t.Fatalf("transitive direct keys differ: %016x / %016x", dk, dk2)
	}
	playerUDP.WriteToUDP(append(relayPrefix(localPair, dk), []byte("chain direct up")...), paddr)
	hostUDP.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, _, err = hostUDP.ReadFromUDP(buf)
	if err != nil || binary.LittleEndian.Uint32(buf[4:]) != peerPair || string(buf[udpHeader:n]) != "chain direct up" {
		t.Fatalf("chain direct up %q, %v", buf[:n], err)
	}
	hostUDP.WriteToUDP(append(relayPrefix(peerPair, dk), []byte("chain direct down")...), haddr)
	playerUDP.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, _, err = playerUDP.ReadFromUDP(buf)
	if err != nil || binary.LittleEndian.Uint32(buf[4:]) != localPair || string(buf[udpHeader:n]) != "chain direct down" {
		t.Fatalf("chain direct down %q, %v", buf[:n], err)
	}
}

func pollPresenceTest(t *testing.T, addr string, secret byte, friends ...[friendLen]byte) byte {
	t.Helper()
	return pollPresenceStateTest(t, addr, secret, 0, friends...)[0]
}

// pollPresenceStateTest: a PRESENCE with any state byte (0 online, 1 hosting, 2 in a hub, 3 Do Not Disturb, 4
// appearing offline, 0x80 and up an invite), as the answer's payload.
func pollPresenceStateTest(t *testing.T, addr string, secret, state byte, friends ...[friendLen]byte) []byte {
	t.Helper()
	c := dialFed(t, addr)
	defer c.Close()
	body := make([]byte, 0, 32+1+codeLen+1+len(friends)*friendLen+1+8+1)
	body = append(body, bytes.Repeat([]byte{secret}, 32)...)
	body = append(body, state)
	body = append(body, make([]byte, codeLen)...)
	body = append(body, byte(len(friends)))
	for _, f := range friends {
		body = append(body, f[:]...)
	}
	name := []byte("hunter")
	body = append(body, byte(len(name)))
	body = append(body, name...)
	body = append(body, 0)
	if err := writeFrame(c, frame(tPresence, fedHeader(4, 0), body)); err != nil {
		t.Fatal(err)
	}
	typ, p := readFedFrame(t, c)
	if typ != tFriends {
		t.Fatalf("presence answer type %d", typ)
	}
	return p
}

func TestFederationV3Presence(t *testing.T) {
	b := startFedTest(t, nil)
	a := startFedTest(t, func(c *Config) { c.Federate = []Peer{fedPeer(b, "B")} })
	allowIdentity(t, b, a.s.identity.ID)
	secretA, secretB := byte(0x11), byte(0x22)
	fA := friendID(bytes.Repeat([]byte{secretA}, 32))
	fB := friendID(bytes.Repeat([]byte{secretB}, 32))
	pollPresenceTest(t, a.addr, secretA, fB)
	pollPresenceTest(t, b.addr, secretB, fA)

	deadline := time.Now().Add(8 * time.Second)
	for {
		count := pollPresenceTest(t, a.addr, secretA, fB)
		if count == 1 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("A never saw B's player (count %d)", count)
		}
		time.Sleep(250 * time.Millisecond)
	}
}

// TestFederationV3PeersAutoMesh: the seed learns inbound members from HELLO3 and the signed PEERS3
// introduction lets two members federate directly.
func TestFederationV3PeersAutoMesh(t *testing.T) {
	b := startFedTest(t, func(c *Config) {
		c.FederationAllow = []string{"*"}
		c.FederationAuto = true
	})
	a := startFedTest(t, func(c *Config) {
		c.FederationAuto = true
		c.Federate = []Peer{fedPeer(b, "B")}
	})
	cSrv := startFedTest(t, func(c *Config) {
		c.FederationAuto = true
		c.Federate = []Peer{fedPeer(b, "B")}
	})

	deadline := time.Now().Add(10 * time.Second)
	for {
		a.s.gossipOnce()
		cSrv.s.gossipOnce()
		a.s.mu.Lock()
		an := len(a.s.fed.peers)
		a.s.mu.Unlock()
		cSrv.s.mu.Lock()
		cn := len(cSrv.s.fed.peers)
		cSrv.s.mu.Unlock()
		if an >= 2 && cn >= 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("auto mesh did not form: A has %d peers, C has %d", an, cn)
		}
		time.Sleep(150 * time.Millisecond)
	}
	// The peer learned through PEERS3 knows the other member's TLS control endpoint.
	a.s.mu.Lock()
	foundControl := ""
	for _, p := range a.s.fed.peers {
		if p.cfg.Key == cSrv.s.identity.ID {
			foundControl = p.control
		}
	}
	a.s.mu.Unlock()
	if foundControl != cSrv.control {
		t.Fatalf("PEERS3 gave control %q, want %q", foundControl, cSrv.control)
	}
	host, _ := hostFedHub(t, cSrv, 0, 51)
	defer host.Close()
	hubs := listFedHubs(t, a, 0)
	if len(hubs) != 1 {
		t.Fatalf("A lists %d hubs after auto mesh, want 1", len(hubs))
	}
}

// TestFederationV2Fallback: with -federation-min-version 2 and no control port on the peer, the
// client falls back to plaintext HELLO2; the admin/API view marks the peer as degraded.
func TestFederationV2Fallback(t *testing.T) {
	b := startFedTest(t, func(c *Config) {
		c.ControlAddr = ""
		c.FederationMinVersion = 2
	})
	host, _ := hostFedHub(t, b, 0, 61)
	defer host.Close()
	a := startFedTest(t, func(c *Config) {
		c.FederationMinVersion = 2
		c.Federate = []Peer{{Addr: b.addr, Key: b.s.identity.ID, Name: "B"}}
	})
	allowIdentity(t, b, a.s.identity.ID)
	hubs := listFedHubs(t, a, 0)
	if len(hubs) != 1 {
		t.Fatalf("v2 fallback lists %d hubs, want 1", len(hubs))
	}
	views := a.s.peerViews()
	if len(views) != 1 || views[0].Version != fedVersion2 || !views[0].Degraded {
		t.Fatalf("v2 peer not marked degraded: %+v", views)
	}
	if a.s.wellKnown() == "" || b.s.controlAddr() != "" {
		t.Fatal("unexpected control listener state")
	}
}

func TestWellKnownV3(t *testing.T) {
	b := startFedTest(t, nil)
	var doc struct {
		ServerID        string   `json:"server_id"`
		Endpoint        string   `json:"endpoint"`
		ControlEndpoint string   `json:"control_endpoint"`
		Versions        []int    `json:"versions"`
		Capabilities    []string `json:"capabilities"`
	}
	if err := json.Unmarshal([]byte(b.s.wellKnown()), &doc); err != nil {
		t.Fatalf("well-known JSON: %v", err)
	}
	if doc.ServerID != b.s.identity.ID || doc.Endpoint != b.addr {
		t.Fatalf("well-known identity: %+v", doc)
	}
	if doc.ControlEndpoint != b.control {
		t.Fatalf("control_endpoint %q, want %q", doc.ControlEndpoint, b.control)
	}
	if len(doc.Versions) != 2 || doc.Versions[0] != 3 || doc.Versions[1] != 2 {
		t.Fatalf("versions %v, want [3 2]", doc.Versions)
	}
	caps := map[string]bool{}
	for _, c := range doc.Capabilities {
		caps[c] = true
	}
	for _, want := range []string{"tls-control", "signed-ads"} {
		if !caps[want] {
			t.Fatalf("capabilities lack %q: %v", want, doc.Capabilities)
		}
	}
}

// TestFederationV3AutoPersists: a zero-config seed learns an inbound member from HELLO3
// (game + control endpoint) and writes the approval to -federation-state.
func TestFederationV3AutoPersists(t *testing.T) {
	state := t.TempDir() + "/federation.state"
	b := startFedTest(t, func(c *Config) {
		c.FederationAllow = []string{"*"}
		c.FederationAuto = true
		c.FederationState = state
	})
	a := startFedTest(t, func(c *Config) {
		c.FederationAuto = true
		c.Federate = []Peer{fedPeer(b, "B")}
	})
	deadline := time.Now().Add(5 * time.Second)
	for {
		b.s.mu.Lock()
		n := len(b.s.fed.peers)
		b.s.mu.Unlock()
		if n >= 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("seed never learned the inbound member")
		}
		a.s.gossipOnce()
		time.Sleep(100 * time.Millisecond)
	}
	data, err := os.ReadFile(state)
	if err != nil {
		t.Fatalf("federation state: %v", err)
	}
	text := string(data)
	if !bytes.Contains(data, []byte("allow "+a.s.identity.ID)) {
		t.Fatalf("state lacks the introduced allow entry:\n%s", text)
	}
	if !bytes.Contains(data, []byte("peer "+a.s.identity.ID+" "+a.addr)) {
		t.Fatalf("state lacks the introduced peer:\n%s", text)
	}
	if !bytes.Contains(data, []byte("control:"+a.control)) {
		t.Fatalf("state lacks the control endpoint:\n%s", text)
	}
}
