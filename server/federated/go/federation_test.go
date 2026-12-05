package main

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"
)

type fedTestServer struct {
	s    *Server
	addr string
}

func startFedTest(t *testing.T, edit func(*Config)) *fedTestServer {
	t.Helper()
	cfg := DefaultConfig()
	cfg.Addr = "127.0.0.1:0"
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
	return &fedTestServer{s: s, addr: s.Addr().String()}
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
	t.Helper()
	c := dialFed(t, ts.addr)
	if err := writeFrame(c, frame(tHost, fedHeader(4, room), fedInfo(1, session))); err != nil {
		t.Fatal(err)
	}
	typ, p := readFedFrame(t, c)
	if typ != tHosted || len(p) < 8 {
		t.Fatalf("host answer type %d", typ)
	}
	return c, binary.LittleEndian.Uint64(p)
}

func listFedHubs(t *testing.T, ts *fedTestServer, room byte) []struct {
	id    uint64
	proto uint16
	code  [8]byte
	info  []byte
} {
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
	var out []struct {
		id    uint64
		proto uint16
		code  [8]byte
		info  []byte
	}
	for i := 0; i < n; i++ {
		at := 4 + i*entry
		if at+entry > len(p) {
			t.Fatalf("short list answer")
		}
		e := struct {
			id    uint64
			proto uint16
			code  [8]byte
			info  []byte
		}{id: binary.LittleEndian.Uint64(p[at:]), proto: binary.LittleEndian.Uint16(p[at+8:])}
		copy(e.code[:], p[at+10:at+10+codeLen])
		e.info = append([]byte{}, p[at+10+codeLen:at+entry]...)
		out = append(out, e)
	}
	return out
}

func TestFederationV1ListAndJoin(t *testing.T) {
	b := startFedTest(t, func(c *Config) { c.FederationToken = "tok"; c.FederationName = "B" })
	hostConn, hubID := hostFedHub(t, b, 0, 7)
	defer hostConn.Close()
	a := startFedTest(t, func(c *Config) {
		c.FederationToken = "tok"
		c.FederationName = "A"
		c.Federate = []Peer{{Addr: b.addr, Token: "tok", Name: "B"}}
	})

	// Direct UDP needs mutual configuration: B must know A's hub address too.
	b.s.addPeer(Peer{Addr: a.addr, Token: "tok", Name: "A"})
	hubs := listFedHubs(t, a, 0)
	if len(hubs) != 1 {
		t.Fatalf("A lists %d hubs, want 1", len(hubs))
	}
	alias := hubs[0].id
	if alias == hubID {
		t.Fatal("remote hub was not given a local alias")
	}
	if hubs[0].proto != 4 {
		t.Fatalf("link protocol %d", hubs[0].proto)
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
	ticket := binary.LittleEndian.Uint64(p)
	attach := dialFed(t, b.addr)
	defer attach.Close()
	if err := writeFrame(attach, frame(tAttach, fedHeader(4, 0), u64(ticket))); err != nil {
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

	// The link crosses both servers unchanged.
	player.SetDeadline(time.Now().Add(5 * time.Second))
	attach.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := player.Write([]byte("from player")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len("from player"))
	if _, err := io.ReadFull(attach, got); err != nil || string(got) != "from player" {
		t.Fatalf("host read %q, %v", got, err)
	}
	if _, err := attach.Write([]byte("from host")); err != nil {
		t.Fatal(err)
	}
	got = make([]byte, len("from host"))
	if _, err := io.ReadFull(player, got); err != nil || string(got) != "from host" {
		t.Fatalf("player read %q, %v", got, err)
	}

	// UDP crosses both servers: the player's pair on A, the host's pair on B.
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
	playerUDP.SetDeadline(time.Now().Add(5 * time.Second))
	hostUDP.SetDeadline(time.Now().Add(5 * time.Second))
	aUDP := a.s.udp.LocalAddr().(*net.UDPAddr)
	bUDP := b.s.udp.LocalAddr().(*net.UDPAddr)
	hostUDP.WriteToUDP(relayPrefix(peerPair, hostSecret), bUDP)
	playerUDP.WriteToUDP(relayPrefix(localPair, localSecret), aUDP)
	time.Sleep(100 * time.Millisecond)
	up := append(relayPrefix(localPair, localSecret), []byte("udp up")...)
	playerUDP.WriteToUDP(up, aUDP)
	buf := make([]byte, 64)
	n, _, err := hostUDP.ReadFromUDP(buf)
	if err != nil || string(buf[:n]) != "udp up" {
		t.Fatalf("host UDP read %q, %v", buf[:n], err)
	}
	down := append(relayPrefix(peerPair, hostSecret), []byte("udp down")...)
	hostUDP.WriteToUDP(down, bUDP)
	n, _, err = playerUDP.ReadFromUDP(buf)
	if err != nil || string(buf[:n]) != "udp down" {
		t.Fatalf("player UDP read %q, %v", buf[:n], err)
	}

	// Direct UDP between the two games: both sides get the same pair id and direct key.
	if localPair != peerPair {
		t.Fatalf("federated join used different pair ids (%08x/%08x): direct UDP cannot work", localPair, peerPair)
	}
	query := func(pair uint32, secret uint64) []byte {
		q := append(relayPrefix(pair, secret), []byte(peerQuery)...)
		return append(q, make([]byte, 12)...)
	}
	playerUDP.SetDeadline(time.Now().Add(5 * time.Second))
	hostUDP.SetDeadline(time.Now().Add(5 * time.Second))
	playerUDP.WriteToUDP(query(localPair, localSecret), aUDP)
	hostUDP.WriteToUDP(query(peerPair, hostSecret), bUDP)
	type answer struct {
		pair   uint32
		secret uint64
		addr   *net.UDPAddr
		dkey   uint64
	}
	readAnswer := func(c *net.UDPConn) answer {
		t.Helper()
		c.SetReadDeadline(time.Now().Add(5 * time.Second))
		for {
			b := make([]byte, 64)
			n, _, err := c.ReadFromUDP(b)
			if err != nil {
				t.Fatalf("no direct answer: %v", err)
			}
			if n != udpQuerySize || string(b[:4]) != peerAnswer {
				continue
			}
			a := answer{pair: binary.LittleEndian.Uint32(b[4:]), secret: binary.LittleEndian.Uint64(b[8:]),
				addr: &net.UDPAddr{IP: net.IP(append([]byte{}, b[16:20]...)), Port: int(binary.BigEndian.Uint16(b[20:22]))},
				dkey: binary.LittleEndian.Uint64(b[24:])}
			return a
		}
	}
	pa, ha := readAnswer(playerUDP), readAnswer(hostUDP)
	if pa.pair != localPair || pa.secret != localSecret || ha.pair != peerPair || ha.secret != hostSecret {
		t.Fatalf("direct answers use the wrong pair/secret: player %+v host %+v", pa, ha)
	}
	if pa.dkey == 0 || pa.dkey != ha.dkey {
		t.Fatalf("direct keys differ: %016x / %016x", pa.dkey, ha.dkey)
	}
	// The games now talk straight to each other with MHGR + pair + direct key.
	readDirect := func(c *net.UDPConn, wantPair uint32, wantDKey uint64, want string) {
		t.Helper()
		c.SetReadDeadline(time.Now().Add(5 * time.Second))
		for {
			n, _, err := c.ReadFromUDP(buf)
			if err != nil {
				t.Fatalf("no direct datagram: %v", err)
			}
			if n == udpQuerySize && string(buf[:4]) == peerAnswer {
				continue // a duplicate MHGP answer (the game accepts those too)
			}
			if n != udpHeader+len(want) || binary.LittleEndian.Uint32(buf[4:]) != wantPair ||
				binary.LittleEndian.Uint64(buf[8:]) != wantDKey || string(buf[udpHeader:n]) != want {
				t.Fatalf("direct datagram %q, %v", buf[:n], err)
			}
			return
		}
	}
	if _, err := playerUDP.WriteToUDP(append(relayPrefix(localPair, pa.dkey), []byte("direct up")...), pa.addr); err != nil {
		t.Fatalf("write direct: %v", err)
	}
	readDirect(hostUDP, peerPair, pa.dkey, "direct up")
	hostUDP.WriteToUDP(append(relayPrefix(peerPair, pa.dkey), []byte("direct down")...), ha.addr)
	readDirect(playerUDP, localPair, pa.dkey, "direct down")
}

func TestFederationV2Ed25519(t *testing.T) {
	b := startFedTest(t, func(c *Config) {
		c.FederationName = "B"
		// A is started below: the allow list is filled after its identity exists.
	})
	a := startFedTest(t, func(c *Config) {
		c.FederationName = "A"
		c.Federate = []Peer{{Addr: b.addr, Key: b.s.identity.ID, Name: "B"}}
	})
	// B trusts A's Ed25519 id.
	b.s.mu.Lock()
	b.s.cfg.FederationAllow = []string{a.s.identity.ID}
	b.s.mu.Unlock()

	hostConn, _ := hostFedHub(t, b, 0, 11)
	defer hostConn.Close()
	hubs := listFedHubs(t, a, 0)
	if len(hubs) != 1 {
		t.Fatalf("A lists %d hubs with Ed25519 federation, want 1", len(hubs))
	}
}

func TestFederationTransitive(t *testing.T) {
	cSrv := startFedTest(t, func(c *Config) { c.FederationToken = "tok"; c.FederationName = "C" })
	hostConn, _ := hostFedHub(t, cSrv, 0, 41)
	defer hostConn.Close()
	b := startFedTest(t, func(c *Config) {
		c.FederationToken = "tok"
		c.FederationName = "B"
		c.FederationTransitive = 1
		c.Federate = []Peer{{Addr: cSrv.addr, Token: "tok", Name: "C"}}
	})
	a := startFedTest(t, func(c *Config) {
		c.FederationToken = "tok"
		c.FederationName = "A"
		c.FederationTransitive = 1
		c.Federate = []Peer{{Addr: b.addr, Token: "tok", Name: "B"}}
	})
	// Direct punch needs every hop to know the next one.
	b.s.addPeer(Peer{Addr: a.addr, Token: "tok", Name: "A"})
	cSrv.s.addPeer(Peer{Addr: b.addr, Token: "tok", Name: "B"})

	hubs := listFedHubs(t, a, 0)
	if len(hubs) != 1 {
		t.Fatalf("A sees %d hubs two hops away, want 1", len(hubs))
	}
	alias := hubs[0].id
	player := dialFed(t, a.addr)
	defer player.Close()
	if err := writeFrame(player, frame(tJoin, fedHeader(4, 0), u64(alias))); err != nil {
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
	playerUDP.SetDeadline(time.Now().Add(5 * time.Second))
	hostUDP.SetDeadline(time.Now().Add(5 * time.Second))
	hostUDP.WriteToUDP(relayPrefix(peerPair, hostSecret), cSrv.s.udp.LocalAddr().(*net.UDPAddr))
	playerUDP.WriteToUDP(relayPrefix(localPair, localSecret), a.s.udp.LocalAddr().(*net.UDPAddr))
	time.Sleep(100 * time.Millisecond)
	playerUDP.WriteToUDP(append(relayPrefix(localPair, localSecret), []byte("chain up")...), a.s.udp.LocalAddr().(*net.UDPAddr))
	buf := make([]byte, 64)
	n, _, err := hostUDP.ReadFromUDP(buf)
	if err != nil || string(buf[:n]) != "chain up" {
		t.Fatalf("host UDP read %q, %v", buf[:n], err)
	}
	hostUDP.WriteToUDP(append(relayPrefix(peerPair, hostSecret), []byte("chain down")...), cSrv.s.udp.LocalAddr().(*net.UDPAddr))
	n, _, err = playerUDP.ReadFromUDP(buf)
	if err != nil || string(buf[:n]) != "chain down" {
		t.Fatalf("player UDP read %q, %v", buf[:n], err)
	}

	// The same games can also punch directly through the chain: all legs use one pair id.
	if localPair != peerPair {
		t.Fatalf("transitive join used different pair ids (%08x/%08x): direct UDP cannot work", localPair, peerPair)
	}
	query := func(pair uint32, secret uint64) []byte {
		q := append(relayPrefix(pair, secret), []byte(peerQuery)...)
		return append(q, make([]byte, 12)...)
	}
	playerUDP.WriteToUDP(query(localPair, localSecret), a.s.udp.LocalAddr().(*net.UDPAddr))
	hostUDP.WriteToUDP(query(peerPair, hostSecret), cSrv.s.udp.LocalAddr().(*net.UDPAddr))
	type answer struct {
		pair, secret uint64
		addr         *net.UDPAddr
		dkey         uint64
	}
	readAnswer := func(c *net.UDPConn) (uint32, uint64, *net.UDPAddr, uint64) {
		t.Helper()
		c.SetReadDeadline(time.Now().Add(10 * time.Second))
		for {
			b := make([]byte, 64)
			n, _, err := c.ReadFromUDP(b)
			if err != nil {
				t.Fatalf("no transitive direct answer: %v", err)
			}
			if n != udpQuerySize || string(b[:4]) != peerAnswer {
				continue
			}
			return binary.LittleEndian.Uint32(b[4:]), binary.LittleEndian.Uint64(b[8:]),
				&net.UDPAddr{IP: net.IP(append([]byte{}, b[16:20]...)), Port: int(binary.BigEndian.Uint16(b[20:22]))},
				binary.LittleEndian.Uint64(b[24:])
		}
	}
	pp2, ps2, pa2, dk2 := readAnswer(playerUDP)
	hp2, hs2, ha2, dk3 := readAnswer(hostUDP)
	if pp2 != localPair || ps2 != localSecret || hp2 != peerPair || hs2 != hostSecret {
		t.Fatalf("transitive direct answers use wrong pair/secret")
	}
	if dk2 == 0 || dk2 != dk3 {
		t.Fatalf("transitive direct keys differ: %016x / %016x", dk2, dk3)
	}
	readDirect := func(c *net.UDPConn, wantPair uint32, wantDKey uint64, want string) {
		t.Helper()
		c.SetReadDeadline(time.Now().Add(5 * time.Second))
		for {
			n, _, err := c.ReadFromUDP(buf)
			if err != nil {
				t.Fatalf("no transitive direct datagram: %v", err)
			}
			if n == udpQuerySize && string(buf[:4]) == peerAnswer {
				continue
			}
			if binary.LittleEndian.Uint32(buf[4:]) != wantPair || binary.LittleEndian.Uint64(buf[8:]) != wantDKey ||
				string(buf[udpHeader:n]) != want {
				t.Fatalf("transitive direct datagram %q, %v", buf[:n], err)
			}
			return
		}
	}
	playerUDP.WriteToUDP(append(relayPrefix(localPair, dk2), []byte("chain direct up")...), pa2)
	readDirect(hostUDP, peerPair, dk2, "chain direct up")
	hostUDP.WriteToUDP(append(relayPrefix(peerPair, dk2), []byte("chain direct down")...), ha2)
	readDirect(playerUDP, localPair, dk2, "chain direct down")
	_ = answer{}
}

func pollPresenceTest(t *testing.T, addr string, secret byte, friends ...[friendLen]byte) byte {
	t.Helper()
	c := dialFed(t, addr)
	defer c.Close()
	body := make([]byte, 0, 32+1+codeLen+1+len(friends)*friendLen+1+8+1)
	body = append(body, bytes.Repeat([]byte{secret}, 32)...)
	body = append(body, 0)
	body = append(body, make([]byte, codeLen)...)
	body = append(body, byte(len(friends)))
	for _, f := range friends {
		body = append(body, f[:]...)
	}
	name := []byte("hunter")
	body = append(body, byte(len(name)))
	body = append(body, name...)
	body = append(body, 0) // removed list
	if err := writeFrame(c, frame(tPresence, fedHeader(4, 0), body)); err != nil {
		t.Fatal(err)
	}
	typ, p := readFedFrame(t, c)
	if typ != tFriends {
		t.Fatalf("presence answer type %d", typ)
	}
	return p[0]
}

func TestFederationPresence(t *testing.T) {
	b := startFedTest(t, func(c *Config) { c.FederationToken = "tok"; c.FederationName = "B" })
	a := startFedTest(t, func(c *Config) {
		c.FederationToken = "tok"
		c.FederationName = "A"
		c.Federate = []Peer{{Addr: b.addr, Token: "tok", Name: "B"}}
	})
	secretA, secretB := byte(0x11), byte(0x22)
	fA := friendID(bytes.Repeat([]byte{secretA}, 32))
	fB := friendID(bytes.Repeat([]byte{secretB}, 32))
	// Both players poll first; the presence link then sends a full snapshot.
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

func TestFederationAutoMesh(t *testing.T) {
	b := startFedTest(t, func(c *Config) {
		c.FederationToken = "tok"
		c.FederationName = "B"
		c.FederationAuto = true
	})
	a := startFedTest(t, func(c *Config) {
		c.FederationToken = "tok"
		c.FederationName = "A"
		c.FederationAuto = true
		c.Federate = []Peer{{Addr: b.addr, Token: "tok", Name: "B"}}
	})
	cSrv := startFedTest(t, func(c *Config) {
		c.FederationToken = "tok"
		c.FederationName = "C"
		c.FederationAuto = true
		c.Federate = []Peer{{Addr: b.addr, Token: "tok", Name: "B"}}
	})
	b.s.addPeer(Peer{Addr: a.addr, Token: "tok", Name: "A"})
	b.s.addPeer(Peer{Addr: cSrv.addr, Token: "tok", Name: "C"})

	deadline := time.Now().Add(5 * time.Second)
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
		time.Sleep(100 * time.Millisecond)
	}
	host, _ := hostFedHub(t, cSrv, 0, 51)
	defer host.Close()
	hubs := listFedHubs(t, a, 0)
	if len(hubs) != 1 {
		t.Fatalf("A lists %d hubs after auto mesh, want 1", len(hubs))
	}
}
