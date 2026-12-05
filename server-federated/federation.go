// Hub federation (MHGF v1/v2): two servers that know each other share their hubs.
//
// A client still talks to one server. That server lists a peer's hubs under an alias it invents, and a
// JOIN for one is proxied: this server opens an authenticated connection to the peer, asks it to join the
// hub, and splices the player's stream to that connection. UDP is bridged by rewriting the MHGR relay
// prefix on each leg. Peers are direct by default; -federation-transitive N forwards advertisements (and
// joins) across up to N extra hops. Federated legs always stay on the relay (no hole punching).
//
// Wire format (MHGF): HELLO2 (version 2, id, public key, name, client nonce) / CHALLENGE2 (id, key,
// server nonce, signature) / AUTH2 (signature), or HELLO / CHALLENGE / AUTH (HMAC-SHA256 of a shared
// token), OK, then one request: LIST, FIND or JOIN. See docs/FEDERATION.md.
package main

import (
	"bytes"
	"crypto/hmac"
	crand "crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	fedMagic       = "MHGF"
	fedVersion     = 1
	fedVersion2    = 2
	fedMaxFrame    = 1 << 20
	fedHubsMax     = 64
	fedNonce       = 16
	fedCacheTTL    = 3 * time.Second
	fedRemoteTTL   = 30 * time.Second
	fedTimeout     = 1500 * time.Millisecond
	discoveryPort  = 39513
	discoveryMagic = "MHGFDISC"
	discoveryEvery = 30 * time.Second
	candidateTTL   = 90 * time.Second
	fedAuthSalt    = "MHGU federation auth v1"
	fedAuth2Salt   = "MHGU federation auth v2"
	fedIDPrefix    = "ed25519:"
)

// Federation frame types (see docs/FEDERATION.md).
const (
	tFedHello             = 32
	tFedChallenge         = 33
	tFedAuth              = 34
	tFedOK                = 35
	tFedList              = 36
	tFedFind              = 37
	tFedJoin              = 38
	tFedHubs              = 39
	tFedHello2            = 40
	tFedChallenge2        = 41
	tFedAuth2             = 42
	tFedPresence          = 43
	tFedPresenceUpdate    = 44
	tFedListExt           = 45
	tFedHubsExt           = 46
	tFedJoinExt           = 47
	tFedFindExt           = 48
	tFedPresenceExt       = 49
	tFedPresenceUpdateExt = 50
	tFedPunchAsk          = 51
	tFedPunchAddr         = 52
	tFedPeers             = 55
)

type Peer struct {
	Addr  string // host:port, or http://host:port (well-known)
	Token string // v1 shared token
	Name  string
	Key   string // expected ed25519:<id> (v2); empty: v1
}

type peerState struct {
	cfg          Peer
	name         string
	addr         string // resolved host:port after well-known
	url          string
	lastOK       time.Time
	lastErr      string
	rttMS        uint64
	hubs         int
	lastDiscover time.Time
}

type remoteHub struct {
	alias   uint64
	peer    int
	origin  string
	hops    uint8
	id      uint64
	proto   uint16
	code    [codeLen]byte
	info    [netInfoSize]byte
	room    [16]byte
	created time.Time
	seen    time.Time
}

type hubKey struct {
	origin string
	id     uint64
}

type fedCacheKey struct {
	peer int
	room [16]byte
}

type candidate struct {
	id         string
	name       string
	addr       string
	public     [32]byte
	seen       time.Time
	configured bool
}

type remotePresence struct {
	gen     uint64
	origin  string
	source  string
	hops    uint8
	state   uint8
	code    [codeLen]byte
	friends map[[friendLen]byte]bool
	removed map[[friendLen]byte]bool
	name    string
	seen    time.Time
}

type presenceUpdate struct {
	id      [friendLen]byte
	state   uint8
	code    [codeLen]byte
	friends [][friendLen]byte
	removed [][friendLen]byte
	name    string
	origin  string
	hops    uint8
	gone    bool
}

type bridgeKey struct {
	pair   uint32
	secret uint64
}

type bridge struct {
	local        uint32
	localSecret  uint64
	localPeer    int // peer index that owns the local side when playerIsPeer; -1 for a game
	playerIsPeer bool
	hops         uint8 // relays between the player side and the hub's origin
	remote       uint32
	remoteSecret uint64
	peer         int
	peerUDP      *net.UDPAddr
	peerIP       string
	playerMu     sync.Mutex
	player       *net.UDPAddr
	up, down     *bucket
	bytesUp      atomic.Uint64
	bytesDown    atomic.Uint64
	created      time.Time
}

type fedState struct {
	identity       *Identity
	peers          []*peerState
	remote         map[uint64]*remoteHub
	byKey          map[hubKey]uint64
	cache          map[fedCacheKey]time.Time
	candidates     map[string]*candidate
	remotePresence map[[friendLen]byte]*remotePresence
	presenceGen    uint64
	joins          uint64
	bytes          atomic.Uint64
}

func newFedState(id *Identity) *fedState {
	return &fedState{identity: id, remote: map[uint64]*remoteHub{}, byKey: map[hubKey]uint64{},
		cache: map[fedCacheKey]time.Time{}, candidates: map[string]*candidate{},
		remotePresence: map[[friendLen]byte]*remotePresence{}}
}

func (s *Server) peerTag(p *peerState) string {
	if p.cfg.Key != "" {
		return p.cfg.Key
	}
	return p.name
}

func (s *Server) addPeer(cfg Peer) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, p := range s.fed.peers {
		if (cfg.Key != "" && p.cfg.Key == cfg.Key) || (cfg.Addr != "" && p.cfg.Addr == cfg.Addr) {
			return
		}
	}
	if cfg.Name == "" {
		cfg.Name = cfg.Addr
	}
	url := ""
	if strings.HasPrefix(cfg.Addr, "http://") || strings.HasPrefix(cfg.Addr, "https://") {
		url = cfg.Addr
	}
	p := &peerState{cfg: cfg, name: cfg.Name, url: url}
	if url == "" {
		p.addr = cfg.Addr
	}
	s.fed.peers = append(s.fed.peers, p)
}

func (s *Server) peerSnapshot(idx int) (*peerState, error) {
	s.mu.Lock()
	if idx < 0 || idx >= len(s.fed.peers) {
		s.mu.Unlock()
		return nil, errors.New("no such peer")
	}
	p := *s.fed.peers[idx]
	s.mu.Unlock()
	if p.url != "" && (p.addr == "" || time.Since(p.lastDiscover) > time.Minute) {
		id, endpoint, pub, err := fetchWellKnown(p.url)
		if err != nil {
			s.peerError(idx, err)
			return nil, err
		}
		if p.cfg.Key != "" && p.cfg.Key != id {
			err := fmt.Errorf("well-known: the key does not match the expected id")
			s.peerError(idx, err)
			return nil, err
		}
		if identityID(pub) != id {
			err := fmt.Errorf("well-known: the key does not match its id")
			s.peerError(idx, err)
			return nil, err
		}
		p.addr = endpoint
		p.cfg.Key = id
		s.mu.Lock()
		if idx < len(s.fed.peers) {
			s.fed.peers[idx].addr = endpoint
			s.fed.peers[idx].cfg.Key = id
			s.fed.peers[idx].lastDiscover = time.Now()
			// The name of a URL peer becomes its id, for logs and presence.
			if s.fed.peers[idx].name == p.url {
				s.fed.peers[idx].name = id
				p.name = id
			}
		}
		s.mu.Unlock()
	}
	if p.addr == "" {
		return nil, errors.New("peer address not resolved")
	}
	return &p, nil
}

func (s *Server) peerError(idx int, err error) {
	s.mu.Lock()
	if idx >= 0 && idx < len(s.fed.peers) {
		s.fed.peers[idx].lastErr = err.Error()
	}
	s.mu.Unlock()
}

func resolvePeer(addr string, defaultPort int) (string, error) {
	if _, _, err := net.SplitHostPort(addr); err == nil {
		return addr, nil
	}
	// IPv6 without brackets: add the default port in brackets.
	if strings.Count(addr, ":") >= 2 && !strings.HasPrefix(addr, "[") {
		return "[" + addr + "]:" + strconv.Itoa(defaultPort), nil
	}
	return addr + ":" + strconv.Itoa(defaultPort), nil
}

func nonce() []byte {
	b := make([]byte, fedNonce)
	if _, err := crand.Read(b); err != nil {
		panic(err)
	}
	return b
}

func hmacSHA256(key, parts []byte) []byte {
	h := hmac.New(sha256.New, key)
	h.Write(parts)
	return h.Sum(nil)
}

func matchParts(parts ...[]byte) []byte {
	var b []byte
	for _, p := range parts {
		b = append(b, p...)
	}
	return b
}

func auth2Parts(bPub, aPub, aNonce, bNonce []byte, bID, aID string) [][]byte {
	return [][]byte{[]byte(fedAuth2Salt), bPub, aPub, aNonce, bNonce, []byte(bID), []byte(aID)}
}

// dialPeer opens the peer's hub port and sets the timeouts used for the handshake.
func dialPeer(p *peerState, timeout time.Duration) (*net.TCPConn, error) {
	addr, err := resolvePeer(p.addr, 39510)
	if err != nil {
		return nil, err
	}
	d := net.Dialer{Timeout: timeout}
	c, err := d.Dial("tcp", addr)
	if err != nil {
		return nil, err
	}
	tc := c.(*net.TCPConn)
	tc.SetNoDelay(true)
	tc.SetDeadline(time.Now().Add(timeout))
	return tc, nil
}

// handshake proves the peer's identity and leaves the connection ready for one request.
func (s *Server) handshake(c *net.TCPConn, p *peerState, timeout time.Duration) error {
	if p.cfg.Key == "" {
		return s.handshakeV1(c, p, timeout)
	}
	me := s.identity
	client := nonce()
	name := []byte(s.cfg.FederationName)
	if len(name) > 64 {
		name = name[:64]
	}
	hello := []byte(fedMagic)
	hello = binary.LittleEndian.AppendUint16(hello, fedVersion2)
	hello = append(hello, byte(len(me.ID)))
	hello = append(hello, me.ID...)
	hello = append(hello, me.Public[:]...)
	hello = append(hello, byte(len(name)))
	hello = append(hello, name...)
	hello = append(hello, client...)
	if ep := s.advertisedEndpoint(); ep != "" {
		hello = append(hello, byte(len(ep)))
		hello = append(hello, ep...)
	}
	if err := writeFrame(c, frame(tFedHello2, hello)); err != nil {
		return err
	}
	t, payload, err := readFrame(c, fedMaxFrame)
	if err != nil {
		return err
	}
	if t == tError && len(payload) >= 4 {
		return remoteCode(binary.LittleEndian.Uint32(payload))
	}
	if t != tFedChallenge2 || len(payload) < 1+32+fedNonce+64 {
		return errors.New("not an identity challenge")
	}
	il := int(payload[0])
	if len(payload) < 1+il+32+fedNonce+64 {
		return errors.New("short identity challenge")
	}
	bID := string(payload[1 : 1+il])
	var bPub [32]byte
	copy(bPub[:], payload[1+il:1+il+32])
	bNonce := payload[1+il+32 : 1+il+32+fedNonce]
	sigB := payload[1+il+32+fedNonce : 1+il+32+fedNonce+64]
	if identityID(bPub) != bID || p.cfg.Key != bID {
		return errors.New("the peer's identity is not the one expected")
	}
	parts := auth2Parts(bPub[:], me.Public[:], client, bNonce, bID, me.ID)
	if !verifyParts(bPub, sigB, parts...) {
		return errors.New("the peer's identity signature is invalid")
	}
	sigA := me.sign(parts...)
	if err := writeFrame(c, frame(tFedAuth2, sigA)); err != nil {
		return err
	}
	t, payload, err = readFrame(c, fedMaxFrame)
	if err != nil {
		return err
	}
	if t == tError && len(payload) >= 4 {
		return remoteCode(binary.LittleEndian.Uint32(payload))
	}
	if t != tFedOK {
		return errors.New("federation identity refused")
	}
	c.SetDeadline(time.Time{})
	return nil
}

func (s *Server) handshakeV1(c *net.TCPConn, p *peerState, timeout time.Duration) error {
	client := nonce()
	name := []byte(s.cfg.FederationName)
	if len(name) > 64 {
		name = name[:64]
	}
	hello := []byte(fedMagic)
	hello = binary.LittleEndian.AppendUint16(hello, fedVersion)
	hello = append(hello, byte(len(name)))
	hello = append(hello, name...)
	hello = append(hello, client...)
	if ep := s.advertisedEndpoint(); ep != "" {
		hello = append(hello, byte(len(ep)))
		hello = append(hello, ep...)
	}
	if err := writeFrame(c, frame(tFedHello, hello)); err != nil {
		return err
	}
	t, payload, err := readFrame(c, fedMaxFrame)
	if err != nil {
		return err
	}
	if t == tError && len(payload) >= 4 {
		return remoteCode(binary.LittleEndian.Uint32(payload))
	}
	if t != tFedChallenge || len(payload) < fedNonce {
		return errors.New("not a federation challenge")
	}
	server := payload[:fedNonce]
	mac := hmacSHA256([]byte(p.cfg.Token), matchParts([]byte(fedAuthSalt), client, server))
	if err := writeFrame(c, frame(tFedAuth, mac)); err != nil {
		return err
	}
	t, payload, err = readFrame(c, fedMaxFrame)
	if err != nil {
		return err
	}
	if t == tError && len(payload) >= 4 {
		return remoteCode(binary.LittleEndian.Uint32(payload))
	}
	if t != tFedOK {
		return errors.New("federation auth refused")
	}
	c.SetDeadline(time.Time{})
	return nil
}

type remoteCode uint32

func (e remoteCode) Error() string { return fmt.Sprintf("peer error %d", uint32(e)) }

func errorCode(err error) (uint32, bool) {
	var rc remoteCode
	if errors.As(err, &rc) {
		return uint32(rc), true
	}
	return 0, false
}

// ---- server side -----------------------------------------------------------

func (s *Server) serveFederation(c *net.TCPConn, ip string, t byte, p []byte) {
	if t == tFedHello2 {
		s.servePeer2(c, ip, p)
		return
	}
	s.servePeer1(c, ip, p)
}

func (s *Server) servePeer1(c *net.TCPConn, ip string, p []byte) {
	if len(p) < 7+fedNonce || string(p[:4]) != fedMagic {
		sendError(c, errBadReq)
		return
	}
	if binary.LittleEndian.Uint16(p[4:]) != fedVersion {
		sendError(c, errVersion)
		return
	}
	if s.cfg.FederationToken == "" {
		sendError(c, errFedAuth)
		return
	}
	nl := int(p[6])
	if len(p) < 7+nl+fedNonce {
		sendError(c, errBadReq)
		return
	}
	client := p[7+nl : 7+nl+fedNonce]
	server := nonce()
	if err := writeFrame(c, frame(tFedChallenge, server)); err != nil {
		return
	}
	at, ap, err := readFrame(c, fedMaxFrame)
	if err != nil || at != tFedAuth || len(ap) < 32 {
		sendError(c, errFedAuth)
		return
	}
	want := hmacSHA256([]byte(s.cfg.FederationToken), matchParts([]byte(fedAuthSalt), client, server))
	if !hmac.Equal(ap[:32], want) {
		sendError(c, errFedAuth)
		return
	}
	if err := writeFrame(c, frame(tFedOK)); err != nil {
		return
	}
	name := string(p[7 : 7+nl])
	tag := name
	if tag == "" {
		tag = ip
	}
	if ep := parseHelloEndpoint(p, 7+nl+fedNonce); ep != "" {
		s.autoAddInbound(Peer{Addr: normalizeEndpoint(ep, ip), Token: s.cfg.FederationToken, Name: tag})
	}
	s.vlog("federation: %s authenticated from %s", tag, ip)
	s.serveRequests(c, ip, tag)
}

func (s *Server) servePeer2(c *net.TCPConn, ip string, p []byte) {
	if len(p) < 4+2+1+32+1+fedNonce || string(p[:4]) != fedMagic {
		sendError(c, errBadReq)
		return
	}
	if binary.LittleEndian.Uint16(p[4:]) != fedVersion2 {
		sendError(c, errVersion)
		return
	}
	il := int(p[6])
	at := 7
	if len(p) < at+il+32+1+fedNonce {
		sendError(c, errBadReq)
		return
	}
	peerID := string(p[at : at+il])
	at += il
	var peerPub [32]byte
	copy(peerPub[:], p[at:at+32])
	at += 32
	nl := int(p[at])
	at++
	if len(p) < at+nl+fedNonce {
		sendError(c, errBadReq)
		return
	}
	peerName := string(p[at : at+nl])
	at += nl
	peerNonce := p[at : at+fedNonce]
	if identityID(peerPub) != peerID {
		sendError(c, errFedAuth)
		return
	}
	s.mu.Lock()
	allow := append([]string{}, s.cfg.FederationAllow...)
	s.mu.Unlock()
	allowed := false
	for _, a := range allow {
		if a == "*" || a == peerID {
			allowed = true
			break
		}
	}
	if !allowed {
		s.note("federation: refused identity " + peerID + " (not in -federation-allow)")
		sendError(c, errFedAuth)
		return
	}
	serverNonce := nonce()
	parts := auth2Parts(s.identity.Public[:], peerPub[:], peerNonce, serverNonce, s.identity.ID, peerID)
	challenge := []byte{byte(len(s.identity.ID))}
	challenge = append(challenge, s.identity.ID...)
	challenge = append(challenge, s.identity.Public[:]...)
	challenge = append(challenge, serverNonce...)
	challenge = append(challenge, s.identity.sign(parts...)...)
	if err := writeFrame(c, frame(tFedChallenge2, challenge)); err != nil {
		return
	}
	rt, ap, err := readFrame(c, fedMaxFrame)
	if err != nil || rt != tFedAuth2 || len(ap) < 64 {
		sendError(c, errFedAuth)
		return
	}
	parts = auth2Parts(s.identity.Public[:], peerPub[:], peerNonce, serverNonce, s.identity.ID, peerID)
	if !verifyParts(peerPub, ap[:64], parts...) {
		sendError(c, errFedAuth)
		return
	}
	if err := writeFrame(c, frame(tFedOK)); err != nil {
		return
	}
	if ep := parseHelloEndpoint(p, at+fedNonce); ep != "" {
		s.autoAddInbound(Peer{Addr: normalizeEndpoint(ep, ip), Name: peerName, Key: peerID})
	}
	if peerName != "" {
		s.vlog("federation: %s (%s) authenticated from %s", peerName, peerID, ip)
	}
	s.serveRequests(c, ip, peerID)
}

func (s *Server) serveRequests(c *net.TCPConn, ip, peerTag string) {
	c.SetReadDeadline(time.Now().Add(s.cfg.HandshakeTime))
	t, p, err := readFrame(c, fedMaxFrame)
	if err != nil {
		return
	}
	switch t {
	case tFedPresence:
		if !s.cfg.FederationPresence || len(p) != 0 {
			sendError(c, errBadReq)
			return
		}
		s.mu.Lock()
		s.fed.presenceGen++
		gen := s.fed.presenceGen
		s.mu.Unlock()
		if writeFrame(c, frame(tFedOK)) != nil {
			return
		}
		s.presenceSession(c, gen, false, 0, peerTag, peerTag)
	case tFedPresenceExt:
		if !s.cfg.FederationPresence || len(p) < 2 {
			sendError(c, errBadReq)
			return
		}
		depth := p[0]
		rl := int(p[1])
		if len(p) < 2+rl {
			sendError(c, errBadReq)
			return
		}
		requester := string(p[2 : 2+rl])
		s.mu.Lock()
		s.fed.presenceGen++
		gen := s.fed.presenceGen
		s.mu.Unlock()
		if writeFrame(c, frame(tFedOK)) != nil {
			return
		}
		s.presenceSession(c, gen, true, depth, requester, peerTag)
	case tFedList:
		if len(p) < 16 {
			sendError(c, errBadReq)
			return
		}
		if !s.allowRequest(ip) {
			sendError(c, errBusy)
			return
		}
		var room [16]byte
		copy(room[:], p[:16])
		payload := encodeHubs(s.fedLocalHubs(room))
		writeFrame(c, frame(tFedHubs, payload))
	case tFedListExt:
		if len(p) < 20 {
			sendError(c, errBadReq)
			return
		}
		if !s.allowRequest(ip) {
			sendError(c, errBusy)
			return
		}
		var room [16]byte
		copy(room[:], p[:16])
		depth := p[18]
		n := int(p[19])
		at := 20
		var path []string
		for i := 0; i < n; i++ {
			if at >= len(p) {
				sendError(c, errBadReq)
				return
			}
			l := int(p[at])
			at++
			if at+l > len(p) {
				sendError(c, errBadReq)
				return
			}
			path = append(path, string(p[at:at+l]))
			at += l
		}
		payload := encodeHubsExt(s.listExtHubs(room, depth, path))
		writeFrame(c, frame(tFedHubsExt, payload))
	case tFedJoin:
		if len(p) < 27 {
			sendError(c, errBadReq)
			return
		}
		if !s.allowRequest(ip) {
			sendError(c, errBusy)
			return
		}
		var room [16]byte
		copy(room[:], p[:16])
		lp := binary.LittleEndian.Uint16(p[16:])
		hubID := binary.LittleEndian.Uint64(p[18:])
		has := p[26] != 0
		var code []byte
		if has && len(p) >= 27+codeLen {
			code = p[27 : 27+codeLen]
		}
		s.mu.Lock()
		_, local := s.hubs[hubID]
		rh := s.fed.get(hubID)
		s.mu.Unlock()
		if local {
			s.join(c, lp, room, hubID, code, true, s.peerIndexByTag(peerTag))
		} else if rh != nil {
			s.federatedJoin(c, *rh, room, lp, code, rh.hops, true, s.peerIndexByTag(peerTag))
		} else {
			sendError(c, errNotFound)
		}
	case tFedJoinExt:
		if len(p) < 20+8+1+codeLen {
			sendError(c, errBadReq)
			return
		}
		if !s.allowRequest(ip) {
			sendError(c, errBusy)
			return
		}
		var room [16]byte
		copy(room[:], p[:16])
		lp := binary.LittleEndian.Uint16(p[16:])
		hops := p[18]
		olen := int(p[19])
		at := 20
		if at+olen+8+1+codeLen > len(p) {
			sendError(c, errBadReq)
			return
		}
		origin := string(p[at : at+olen])
		at += olen
		hubID := binary.LittleEndian.Uint64(p[at:])
		at += 8
		has := p[at] != 0
		at++
		var code []byte
		if has {
			code = p[at : at+codeLen]
		}
		if origin == s.identity.ID {
			s.join(c, lp, room, hubID, code, true, s.peerIndexByTag(peerTag))
			return
		}
		if hops == 0 || hops > s.cfg.FederationTransitive {
			sendError(c, errNotFound)
			return
		}
		s.mu.Lock()
		rh := s.fed.findByOrigin(origin, hubID)
		s.mu.Unlock()
		if rh == nil && s.cfg.FederationTransitive > 0 {
			s.listExtHubs(room, s.cfg.FederationTransitive, []string{s.identity.ID})
			s.mu.Lock()
			rh = s.fed.findByOrigin(origin, hubID)
			s.mu.Unlock()
			if rh == nil && code != nil {
				var c8 [codeLen]byte
				copy(c8[:], code)
				s.findExtHubs(c8, s.cfg.FederationTransitive, []string{s.identity.ID})
				s.mu.Lock()
				rh = s.fed.findByOrigin(origin, hubID)
				s.mu.Unlock()
			}
		}
		if rh != nil {
			s.federatedJoin(c, *rh, room, lp, code, hops-1, true, s.peerIndexByTag(peerTag))
		} else {
			sendError(c, errNotFound)
		}
	case tFedFind:
		if len(p) < codeLen {
			sendError(c, errBadReq)
			return
		}
		if !s.allowRequest(ip) {
			sendError(c, errBusy)
			return
		}
		var code [codeLen]byte
		copy(code[:], p[:codeLen])
		writeFrame(c, frame(tFedHubs, encodeHubs(s.fedLocalCode(code))))
	case tFedPunchAsk, tFedPunchAskExt:
		if len(p) < 12 {
			sendError(c, errBadReq)
			return
		}
		pair := binary.LittleEndian.Uint32(p)
		secret := binary.LittleEndian.Uint64(p[4:])
		ext := t == tFedPunchAskExt && len(p) >= 14
		var hops, back uint8
		if ext {
			hops, back = p[12], p[13]
		}
		s.servePunchAsk(c, peerTag, bridgeKey{pair, secret}, ext, hops, back)
	case tFedPunchAddr, tFedPunchAddrExt:
		if len(p) < 26 {
			sendError(c, errBadReq)
			return
		}
		pair := binary.LittleEndian.Uint32(p)
		secret := binary.LittleEndian.Uint64(p[4:])
		addr, dkey, _ := parsePunchAddr(p)
		ext := t == tFedPunchAddrExt && len(p) >= 28
		var hops, back uint8
		if ext {
			hops, back = p[26], p[27]
		}
		s.servePunchAddr(c, peerTag, bridgeKey{pair, secret}, addr, dkey, ext, hops, back)
	case tFedPeers:
		if len(p) != 0 {
			sendError(c, errBadReq)
			return
		}
		writeFrame(c, frame(tFedPeers, encodePeerList(s.peerList(peerTag))))
	case tFedFindExt:
		if len(p) < 10 {
			sendError(c, errBadReq)
			return
		}
		if !s.allowRequest(ip) {
			sendError(c, errBusy)
			return
		}
		var code [codeLen]byte
		copy(code[:], p[:codeLen])
		depth := p[codeLen]
		n := int(p[codeLen+1])
		at := codeLen + 2
		var path []string
		for i := 0; i < n; i++ {
			if at >= len(p) {
				sendError(c, errBadReq)
				return
			}
			l := int(p[at])
			at++
			if at+l > len(p) {
				sendError(c, errBadReq)
				return
			}
			path = append(path, string(p[at:at+l]))
			at += l
		}
		writeFrame(c, frame(tFedHubsExt, encodeHubsExt(s.findExtHubs(code, depth, path))))
	default:
		sendError(c, errBadReq)
	}
}

// ---- remote hubs -----------------------------------------------------------

func (fs *fedState) fresh(peer int, room [16]byte, now time.Time) bool {
	at, ok := fs.cache[fedCacheKey{peer, room}]
	return ok && now.Sub(at) < fedCacheTTL
}

func (fs *fedState) aliasFor(origin string, id uint64, avoid map[uint64]bool) uint64 {
	if a, ok := fs.byKey[hubKey{origin, id}]; ok {
		return a
	}
	var a uint64
	for a == 0 || fs.remote[a] != nil || avoid[a] {
		a = rand64()
	}
	fs.byKey[hubKey{origin, id}] = a
	return a
}

func (fs *fedState) ingest(peer int, room [16]byte, hubs []remoteHub, rttMS uint64, err error, avoid map[uint64]bool) {
	now := time.Now()
	if peer >= 0 && peer < len(fs.peers) {
		if err != nil {
			fs.peers[peer].lastErr = err.Error()
			fs.peers[peer].rttMS = rttMS
			fs.peers[peer].hubs = 0
		} else {
			fs.peers[peer].lastOK = now
			fs.peers[peer].lastErr = ""
			fs.peers[peer].rttMS = rttMS
			fs.peers[peer].hubs = len(hubs)
		}
	}
	fs.cache[fedCacheKey{peer, room}] = now
	keep := map[uint64]bool{}
	for _, h := range hubs {
		keep[h.id] = true
	}
	for alias, r := range fs.remote {
		if r.peer == peer && r.room == room && !keep[r.id] {
			delete(fs.remote, alias)
		}
	}
	for _, h := range hubs {
		origin := h.origin
		if origin == "" && peer < len(fs.peers) {
			origin = fs.peers[peer].cfg.Key
			if origin == "" {
				origin = fs.peers[peer].name
			}
		}
		alias := fs.aliasFor(origin, h.id, avoid)
		created := now
		if old := fs.remote[alias]; old != nil {
			created = old.created
			if old.hops < h.hops {
				old.seen = now
				continue
			}
		}
		r := h
		r.alias, r.peer, r.origin, r.room, r.created, r.seen = alias, peer, origin, room, created, now
		fs.remote[alias] = &r
	}
}

func (fs *fedState) ingestFind(peer int, hubs []remoteHub, avoid map[uint64]bool) []uint64 {
	now := time.Now()
	var out []uint64
	for _, h := range hubs {
		origin := h.origin
		if origin == "" && peer < len(fs.peers) {
			origin = fs.peers[peer].cfg.Key
			if origin == "" {
				origin = fs.peers[peer].name
			}
		}
		alias := fs.aliasFor(origin, h.id, avoid)
		created := now
		if old := fs.remote[alias]; old != nil {
			created = old.created
			if old.hops < h.hops {
				old.seen = now
				out = append(out, alias)
				continue
			}
		}
		r := h
		r.alias, r.peer, r.origin, r.created, r.seen = alias, peer, origin, created, now
		fs.remote[alias] = &r
		out = append(out, alias)
	}
	return out
}

func (fs *fedState) get(alias uint64) *remoteHub {
	r := fs.remote[alias]
	if r == nil || time.Since(r.seen) >= fedRemoteTTL {
		return nil
	}
	c := *r
	return &c
}

func (fs *fedState) findByOrigin(origin string, id uint64) *remoteHub {
	for _, r := range fs.remote {
		if r.origin == origin && r.id == id && time.Since(r.seen) < fedRemoteTTL {
			c := *r
			return &c
		}
	}
	return nil
}

func (fs *fedState) inRoom(room [16]byte) []remoteHub {
	now := time.Now()
	var out []remoteHub
	for _, r := range fs.remote {
		if r.room == room && now.Sub(r.seen) < fedRemoteTTL {
			out = append(out, *r)
		}
	}
	return out
}

func (fs *fedState) prune(ttl time.Duration) []presenceUpdate {
	if ttl <= 0 {
		ttl = presenceTTL
	}
	now := time.Now()
	var gone []presenceUpdate
	for id, p := range fs.remotePresence {
		if now.Sub(p.seen) >= ttl {
			delete(fs.remotePresence, id)
			gone = append(gone, presenceUpdate{id: id, origin: p.origin, hops: p.hops, gone: true})
		}
	}
	for alias, r := range fs.remote {
		if now.Sub(r.seen) >= fedRemoteTTL {
			delete(fs.remote, alias)
		}
	}
	for k, at := range fs.cache {
		if now.Sub(at) >= fedRemoteTTL {
			delete(fs.cache, k)
		}
	}
	for id, c := range fs.candidates {
		if now.Sub(c.seen) >= candidateTTL {
			delete(fs.candidates, id)
		}
	}
	for k, alias := range fs.byKey {
		r := fs.remote[alias]
		if r == nil || r.origin != k.origin || r.id != k.id {
			delete(fs.byKey, k)
		}
	}
	return gone
}

// ---- wire encoding ---------------------------------------------------------

func encodeHubs(hubs []remoteHub) []byte {
	out := binary.LittleEndian.AppendUint32(nil, uint32(min(len(hubs), fedHubsMax)))
	for i := 0; i < len(hubs) && i < fedHubsMax; i++ {
		h := &hubs[i]
		out = binary.LittleEndian.AppendUint64(out, h.id)
		out = binary.LittleEndian.AppendUint16(out, h.proto)
		out = append(out, h.code[:]...)
		out = append(out, h.info[:]...)
	}
	return out
}

func parseHubs(p []byte) []remoteHub {
	if len(p) < 4 {
		return nil
	}
	n := int(binary.LittleEndian.Uint32(p[:4]))
	if n > fedHubsMax {
		n = fedHubsMax
	}
	entry := 8 + 2 + codeLen + netInfoSize
	var out []remoteHub
	for i := 0; i < n; i++ {
		at := 4 + i*entry
		if at+entry > len(p) {
			break
		}
		h := remoteHub{id: binary.LittleEndian.Uint64(p[at:]), proto: binary.LittleEndian.Uint16(p[at+8:])}
		copy(h.code[:], p[at+10:at+10+codeLen])
		copy(h.info[:], p[at+10+codeLen:at+entry])
		if infoOK(h.info[:]) {
			out = append(out, h)
		}
	}
	return out
}

func encodeHubsExt(hubs []remoteHub) []byte {
	out := binary.LittleEndian.AppendUint32(nil, uint32(min(len(hubs), fedHubsMax)))
	for i := 0; i < len(hubs) && i < fedHubsMax; i++ {
		h := &hubs[i]
		ob := []byte(h.origin)
		if len(ob) > 255 {
			ob = ob[:255]
		}
		out = append(out, byte(len(ob)))
		out = append(out, ob...)
		out = append(out, h.hops)
		out = binary.LittleEndian.AppendUint64(out, h.id)
		out = binary.LittleEndian.AppendUint16(out, h.proto)
		out = append(out, h.code[:]...)
		out = append(out, h.info[:]...)
	}
	return out
}

func parseHubsExt(p []byte) []remoteHub {
	if len(p) < 4 {
		return nil
	}
	n := int(binary.LittleEndian.Uint32(p[:4]))
	if n > fedHubsMax {
		n = fedHubsMax
	}
	at := 4
	var out []remoteHub
	for i := 0; i < n; i++ {
		if at+1 > len(p) {
			break
		}
		ol := int(p[at])
		at++
		if at+ol+1+8+2+codeLen+netInfoSize > len(p) {
			break
		}
		h := remoteHub{origin: string(p[at : at+ol])}
		at += ol
		h.hops = p[at]
		at++
		h.id = binary.LittleEndian.Uint64(p[at:])
		at += 8
		h.proto = binary.LittleEndian.Uint16(p[at:])
		at += 2
		copy(h.code[:], p[at:at+codeLen])
		at += codeLen
		copy(h.info[:], p[at:at+netInfoSize])
		at += netInfoSize
		if infoOK(h.info[:]) {
			out = append(out, h)
		}
	}
	return out
}

// ---- local data for peers --------------------------------------------------

func (s *Server) fedLocalHubs(room [16]byte) []remoteHub {
	s.mu.Lock()
	defer s.mu.Unlock()
	set := s.Settings()
	var out []remoteHub
	for _, h := range s.hubs {
		if h.room != room || !set.serves(h.proto) {
			continue
		}
		out = append(out, remoteHub{id: h.id, proto: h.proto, code: h.code, info: h.info,
			origin: s.identity.ID})
		if len(out) >= fedHubsMax {
			break
		}
	}
	return out
}

func (s *Server) fedLocalCode(code [codeLen]byte) []remoteHub {
	s.mu.Lock()
	defer s.mu.Unlock()
	h := s.codes[code]
	if h == nil || !s.Settings().serves(h.proto) {
		return nil
	}
	return []remoteHub{{id: h.id, proto: h.proto, code: h.code, info: h.info, origin: s.identity.ID}}
}

// ---- client side: LIST / FIND / JOIN ---------------------------------------

func (s *Server) refreshFederation(room [16]byte) {
	s.mu.Lock()
	now := time.Now()
	var stale []int
	for i := range s.fed.peers {
		if !s.fed.fresh(i, room, now) {
			stale = append(stale, i)
		}
	}
	if len(stale) == 0 {
		s.mu.Unlock()
		return
	}
	avoid := map[uint64]bool{}
	for id := range s.hubs {
		avoid[id] = true
	}
	transitive := s.cfg.FederationTransitive
	name := s.cfg.FederationName
	selfID := s.identity.ID
	s.mu.Unlock()

	timeout := fedTimeout
	if transitive > 0 {
		timeout = extTimeout(transitive) + 300*time.Millisecond
	} else {
		timeout += 150 * time.Millisecond
	}
	type result struct {
		idx  int
		hubs []remoteHub
		rtt  uint64
		err  error
	}
	ch := make(chan result, len(stale))
	for _, idx := range stale {
		go func(idx int) {
			p, err := s.peerSnapshot(idx)
			if err != nil {
				ch <- result{idx: idx, err: err}
				return
			}
			start := time.Now()
			var hubs []remoteHub
			if transitive > 0 {
				hubs, err = s.listExt(p, room, transitive, []string{selfID}, name)
			} else {
				hubs, err = s.listPeer(p, room, name)
			}
			ch <- result{idx: idx, hubs: hubs, rtt: uint64(time.Since(start).Milliseconds()), err: err}
		}(idx)
	}
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	answered := map[int]bool{}
	for len(answered) < len(stale) {
		select {
		case r := <-ch:
			answered[r.idx] = true
			s.mu.Lock()
			s.fed.ingest(r.idx, room, r.hubs, r.rtt, r.err, avoid)
			s.mu.Unlock()
		case <-deadline.C:
			s.mu.Lock()
			for _, idx := range stale {
				if !answered[idx] {
					s.fed.ingest(idx, room, nil, 0, errors.New("timeout"), avoid)
				}
			}
			s.mu.Unlock()
			return
		}
	}
}

func (s *Server) federatedListEntries(room [16]byte, linkProto uint16, local []listEntry) []listEntry {
	s.mu.Lock()
	set := s.Settings()
	group := set.group(linkProto)
	remote := s.fed.inRoom(room)
	s.mu.Unlock()
	seen := map[string]bool{}
	for _, e := range local {
		seen[string(e.info[niSessionID:niBSSID+6])] = true
	}
	var out []listEntry
	for _, r := range remote {
		if !set.serves(r.proto) || set.group(r.proto) != group {
			continue
		}
		k := string(r.info[niSessionID : niBSSID+6])
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, listEntry{id: r.alias, info: r.info, created: r.created, proto: r.proto, code: r.code})
	}
	return out
}

func (s *Server) federatedFind(code [codeLen]byte) *remoteHub {
	s.mu.Lock()
	if len(s.fed.peers) == 0 {
		s.mu.Unlock()
		return nil
	}
	avoid := map[uint64]bool{}
	for id := range s.hubs {
		avoid[id] = true
	}
	n := len(s.fed.peers)
	transitive := s.cfg.FederationTransitive
	name := s.cfg.FederationName
	selfID := s.identity.ID
	s.mu.Unlock()
	type result struct {
		idx  int
		hubs []remoteHub
		err  error
	}
	ch := make(chan result, n)
	for idx := 0; idx < n; idx++ {
		go func(idx int) {
			p, err := s.peerSnapshot(idx)
			if err != nil {
				ch <- result{idx: idx, err: err}
				return
			}
			var hubs []remoteHub
			if transitive > 0 {
				hubs, err = s.findExt(p, code, transitive, []string{selfID}, name)
			} else {
				hubs, err = s.findPeer(p, code, name)
			}
			ch <- result{idx: idx, hubs: hubs, err: err}
		}(idx)
	}
	wait := fedTimeout + 150*time.Millisecond
	if transitive > 0 {
		wait = extTimeout(transitive) + 450*time.Millisecond
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	for i := 0; i < n; i++ {
		select {
		case r := <-ch:
			if r.err == nil && len(r.hubs) > 0 {
				s.mu.Lock()
				aliases := s.fed.ingestFind(r.idx, r.hubs, avoid)
				var found *remoteHub
				if len(aliases) > 0 {
					found = s.fed.get(aliases[0])
				}
				s.mu.Unlock()
				if found != nil {
					return found
				}
			}
		case <-timer.C:
			return nil
		}
	}
	return nil
}

func extTimeout(depth uint8) time.Duration {
	d := fedTimeout * time.Duration(int(depth)+2)
	if d > 10*time.Second {
		d = 10 * time.Second
	}
	return d
}

func (s *Server) listPeer(p *peerState, room [16]byte, name string) ([]remoteHub, error) {
	c, err := dialPeer(p, fedTimeout)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	if err := s.handshake(c, p, fedTimeout); err != nil {
		return nil, err
	}
	req := append(append([]byte{}, room[:]...), 0, 0)
	binary.LittleEndian.PutUint16(req[16:], 4)
	if err := writeFrame(c, frame(tFedList, req)); err != nil {
		return nil, err
	}
	t, payload, err := readFrame(c, fedMaxFrame)
	if err != nil {
		return nil, err
	}
	if t == tError && len(payload) >= 4 {
		return nil, remoteCode(binary.LittleEndian.Uint32(payload))
	}
	if t != tFedHubs {
		return nil, errors.New("not a federation hubs answer")
	}
	return parseHubs(payload), nil
}

func (s *Server) findPeer(p *peerState, code [codeLen]byte, name string) ([]remoteHub, error) {
	c, err := dialPeer(p, fedTimeout)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	if err := s.handshake(c, p, fedTimeout); err != nil {
		return nil, err
	}
	if err := writeFrame(c, frame(tFedFind, code[:])); err != nil {
		return nil, err
	}
	t, payload, err := readFrame(c, fedMaxFrame)
	if err != nil {
		return nil, err
	}
	if t == tError && len(payload) >= 4 {
		return nil, remoteCode(binary.LittleEndian.Uint32(payload))
	}
	if t != tFedHubs {
		return nil, errors.New("not a federation hubs answer")
	}
	return parseHubs(payload), nil
}

func (s *Server) listExt(p *peerState, room [16]byte, depth uint8, path []string, name string) ([]remoteHub, error) {
	timeout := extTimeout(depth) + 300*time.Millisecond
	c, err := dialPeer(p, timeout)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	if err := s.handshake(c, p, timeout); err != nil {
		return nil, err
	}
	req := append([]byte{}, room[:]...)
	req = binary.LittleEndian.AppendUint16(req, 4)
	req = append(req, depth, byte(min(len(path), 255)))
	for i, x := range path {
		if i >= 255 {
			break
		}
		b := []byte(x)
		if len(b) > 255 {
			b = b[:255]
		}
		req = append(req, byte(len(b)))
		req = append(req, b...)
	}
	if err := writeFrame(c, frame(tFedListExt, req)); err != nil {
		return nil, err
	}
	t, payload, err := readFrame(c, fedMaxFrame)
	if err != nil {
		return nil, err
	}
	if t == tError && len(payload) >= 4 {
		code := binary.LittleEndian.Uint32(payload)
		if code == errBadReq || code == errVersion {
			return s.listPeer(p, room, name)
		}
		return nil, remoteCode(code)
	}
	if t != tFedHubsExt {
		return nil, errors.New("not an extended hubs answer")
	}
	tag := s.peerTag(p)
	hubs := parseHubsExt(payload)
	for i := range hubs {
		if hubs[i].origin == "" {
			hubs[i].origin = tag
			hubs[i].hops = 0
		}
	}
	return hubs, nil
}

func (s *Server) findExt(p *peerState, code [codeLen]byte, depth uint8, path []string, name string) ([]remoteHub, error) {
	timeout := extTimeout(depth) + 300*time.Millisecond
	c, err := dialPeer(p, timeout)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	if err := s.handshake(c, p, timeout); err != nil {
		return nil, err
	}
	req := append([]byte{}, code[:]...)
	req = append(req, depth, byte(min(len(path), 255)))
	for i, x := range path {
		if i >= 255 {
			break
		}
		b := []byte(x)
		if len(b) > 255 {
			b = b[:255]
		}
		req = append(req, byte(len(b)))
		req = append(req, b...)
	}
	if err := writeFrame(c, frame(tFedFindExt, req)); err != nil {
		return nil, err
	}
	t, payload, err := readFrame(c, fedMaxFrame)
	if err != nil {
		return nil, err
	}
	if t == tError && len(payload) >= 4 {
		e := binary.LittleEndian.Uint32(payload)
		if e == errBadReq || e == errVersion {
			return s.findPeer(p, code, name)
		}
		return nil, remoteCode(e)
	}
	if t != tFedHubsExt {
		return nil, errors.New("not an extended find answer")
	}
	tag := s.peerTag(p)
	hubs := parseHubsExt(payload)
	for i := range hubs {
		if hubs[i].origin == "" {
			hubs[i].origin = tag
			hubs[i].hops = 0
		}
	}
	return hubs, nil
}

func (s *Server) listExtHubs(room [16]byte, depth uint8, path []string) []remoteHub {
	local := s.fedLocalHubs(room)
	maxDepth := s.cfg.FederationTransitive
	if depth == 0 || maxDepth == 0 {
		return local
	}
	for _, p := range path {
		if p == s.identity.ID {
			return local
		}
	}
	if depth > maxDepth {
		depth = maxDepth
	}
	s.mu.Lock()
	peers := make([]*peerState, len(s.fed.peers))
	copy(peers, s.fed.peers)
	avoid := map[uint64]bool{}
	for id := range s.hubs {
		avoid[id] = true
	}
	name := s.cfg.FederationName
	s.mu.Unlock()
	if len(peers) == 0 {
		return local
	}
	nextPath := append(append([]string{}, path...), s.identity.ID)
	type result struct {
		idx  int
		hubs []remoteHub
		err  error
	}
	ch := make(chan result, len(peers))
	for idx, p0 := range peers {
		p := *p0
		if p.name == s.identity.ID {
			continue
		}
		skip := false
		for _, x := range path {
			if x == s.peerTag(&p) {
				skip = true
			}
		}
		if skip {
			continue
		}
		go func(idx int, p *peerState) {
			hubs, err := s.listExt(p, room, depth-1, nextPath, name)
			ch <- result{idx: idx, hubs: hubs, err: err}
		}(idx, &p)
	}
	deadline := time.NewTimer(extTimeout(depth) - 300*time.Millisecond)
	defer deadline.Stop()
	out := local
	seen := map[hubKey]bool{}
	for _, h := range out {
		seen[hubKey{h.origin, h.id}] = true
	}
	for len(out) < fedHubsMax {
		select {
		case r := <-ch:
			if r.err != nil || len(r.hubs) == 0 {
				continue
			}
			s.mu.Lock()
			s.fed.ingest(r.idx, room, r.hubs, 0, nil, avoid)
			tag := ""
			if r.idx < len(s.fed.peers) {
				tag = s.peerTag(s.fed.peers[r.idx])
			}
			s.mu.Unlock()
			for _, h := range r.hubs {
				if h.origin == "" {
					h.origin = tag
				}
				h.hops++
				if h.hops > maxDepth || seen[hubKey{h.origin, h.id}] {
					continue
				}
				seen[hubKey{h.origin, h.id}] = true
				out = append(out, h)
				if len(out) >= fedHubsMax {
					return out
				}
			}
		case <-deadline.C:
			return out
		}
	}
	return out
}

func (s *Server) findExtHubs(code [codeLen]byte, depth uint8, path []string) []remoteHub {
	local := s.fedLocalCode(code)
	maxDepth := s.cfg.FederationTransitive
	if depth == 0 || maxDepth == 0 {
		return local
	}
	for _, p := range path {
		if p == s.identity.ID {
			return local
		}
	}
	if depth > maxDepth {
		depth = maxDepth
	}
	s.mu.Lock()
	peers := make([]*peerState, len(s.fed.peers))
	copy(peers, s.fed.peers)
	avoid := map[uint64]bool{}
	for id := range s.hubs {
		avoid[id] = true
	}
	name := s.cfg.FederationName
	s.mu.Unlock()
	if len(peers) == 0 {
		return local
	}
	nextPath := append(append([]string{}, path...), s.identity.ID)
	type result struct {
		idx  int
		hubs []remoteHub
		err  error
	}
	ch := make(chan result, len(peers))
	for idx, p0 := range peers {
		p := *p0
		skip := false
		for _, x := range path {
			if x == s.peerTag(&p) {
				skip = true
			}
		}
		if skip {
			continue
		}
		go func(idx int, p *peerState) {
			hubs, err := s.findExt(p, code, depth-1, nextPath, name)
			ch <- result{idx: idx, hubs: hubs, err: err}
		}(idx, &p)
	}
	deadline := time.NewTimer(extTimeout(depth) - 300*time.Millisecond)
	defer deadline.Stop()
	out := local
	seen := map[hubKey]bool{}
	for _, h := range out {
		seen[hubKey{h.origin, h.id}] = true
	}
	for len(out) < fedHubsMax {
		select {
		case r := <-ch:
			if r.err != nil || len(r.hubs) == 0 {
				continue
			}
			s.mu.Lock()
			s.fed.ingestFind(r.idx, r.hubs, avoid)
			tag := ""
			if r.idx < len(s.fed.peers) {
				tag = s.peerTag(s.fed.peers[r.idx])
			}
			s.mu.Unlock()
			for _, h := range r.hubs {
				if h.origin == "" {
					h.origin = tag
				}
				h.hops++
				if h.hops > maxDepth || seen[hubKey{h.origin, h.id}] {
					continue
				}
				seen[hubKey{h.origin, h.id}] = true
				out = append(out, h)
				if len(out) >= fedHubsMax {
					return out
				}
			}
		case <-deadline.C:
			return out
		}
	}
	return out
}

// ---- proxied joins ---------------------------------------------------------

func (s *Server) joinPeer(p *peerState, room [16]byte, linkProto uint16, hub uint64, code []byte, timeout time.Duration) (*net.TCPConn, uint32, uint64, error) {
	c, err := dialPeer(p, fedTimeout)
	if err != nil {
		return nil, 0, 0, err
	}
	if err := s.handshake(c, p, fedTimeout); err != nil {
		c.Close()
		return nil, 0, 0, err
	}
	c.SetReadDeadline(time.Now().Add(timeout))
	has := byte(0)
	var code8 [codeLen]byte
	if code != nil {
		has = 1
		copy(code8[:], code)
	}
	req := append([]byte{}, room[:]...)
	req = binary.LittleEndian.AppendUint16(req, linkProto)
	req = binary.LittleEndian.AppendUint64(req, hub)
	req = append(req, has)
	req = append(req, code8[:]...)
	if err := writeFrame(c, frame(tFedJoin, req)); err != nil {
		c.Close()
		return nil, 0, 0, err
	}
	t, payload, err := readFrame(c, fedMaxFrame)
	if err != nil {
		c.Close()
		return nil, 0, 0, err
	}
	if t == tError && len(payload) >= 4 {
		c.Close()
		return nil, 0, 0, remoteCode(binary.LittleEndian.Uint32(payload))
	}
	if t != tSpliced || len(payload) < 12 {
		c.Close()
		return nil, 0, 0, errors.New("not a federation spliced answer")
	}
	c.SetDeadline(time.Time{})
	return c, binary.LittleEndian.Uint32(payload), binary.LittleEndian.Uint64(payload[4:]), nil
}

func (s *Server) joinExtPeer(p *peerState, room [16]byte, linkProto uint16, origin string, hub uint64, code []byte, hops uint8, timeout time.Duration) (*net.TCPConn, uint32, uint64, error) {
	c, err := dialPeer(p, timeout)
	if err != nil {
		return nil, 0, 0, err
	}
	if err := s.handshake(c, p, timeout); err != nil {
		c.Close()
		return nil, 0, 0, err
	}
	c.SetReadDeadline(time.Now().Add(timeout))
	ob := []byte(origin)
	if len(ob) > 255 {
		ob = ob[:255]
	}
	has := byte(0)
	var code8 [codeLen]byte
	if code != nil {
		has = 1
		copy(code8[:], code)
	}
	req := append([]byte{}, room[:]...)
	req = binary.LittleEndian.AppendUint16(req, linkProto)
	req = append(req, hops, byte(len(ob)))
	req = append(req, ob...)
	req = binary.LittleEndian.AppendUint64(req, hub)
	req = append(req, has)
	req = append(req, code8[:]...)
	if err := writeFrame(c, frame(tFedJoinExt, req)); err != nil {
		c.Close()
		return nil, 0, 0, err
	}
	t, payload, err := readFrame(c, fedMaxFrame)
	if err != nil {
		c.Close()
		return nil, 0, 0, err
	}
	if t == tError && len(payload) >= 4 {
		c.Close()
		return nil, 0, 0, remoteCode(binary.LittleEndian.Uint32(payload))
	}
	if t != tSpliced || len(payload) < 12 {
		c.Close()
		return nil, 0, 0, errors.New("join_ext: no spliced answer")
	}
	c.SetDeadline(time.Time{})
	return c, binary.LittleEndian.Uint32(payload), binary.LittleEndian.Uint64(payload[4:]), nil
}

func (s *Server) federatedJoin(c *net.TCPConn, hub remoteHub, room [16]byte, linkProto uint16, code []byte, budget uint8, fedPlayer bool, srcPeer int) {
	s.mu.Lock()
	if hub.peer < 0 || hub.peer >= len(s.fed.peers) {
		s.mu.Unlock()
		sendError(c, errNotFound)
		return
	}
	p := *s.fed.peers[hub.peer]
	s.mu.Unlock()
	set := s.Settings()
	if !set.serves(linkProto) || set.group(hub.proto) != set.group(linkProto) {
		sendError(c, errNotFound)
		return
	}
	invited := code != nil && codeOK(code) && hub.code != [codeLen]byte{} && bytes.Equal(code[:codeLen], hub.code[:])
	if !invited && hub.room != room {
		sendError(c, errNotFound)
		return
	}
	timeout := s.cfg.HandshakeTime + 5*time.Second
	if budget > 0 {
		timeout += extTimeout(budget)
	}
	var (
		stream       *net.TCPConn
		remotePair   uint32
		remoteSecret uint64
		err          error
	)
	if hub.hops == 0 {
		stream, remotePair, remoteSecret, err = s.joinPeer(&p, room, linkProto, hub.id, code, timeout)
	} else if budget > 0 {
		stream, remotePair, remoteSecret, err = s.joinExtPeer(&p, room, linkProto, hub.origin, hub.id, code, budget, timeout)
	} else {
		err = remoteCode(errNotFound)
	}
	if err != nil {
		codeOut := uint32(errNoAnswer)
		if e, ok := errorCode(err); ok {
			switch e {
			case errNotFound, errBusy, errVersion:
				codeOut = e
			}
		}
		s.vlog("federation: join on %s: %v", p.name, err)
		sendError(c, codeOut)
		return
	}
	peerUDP, err := net.ResolveUDPAddr("udp", mustHostPort(p.addr, 39510))
	if err != nil {
		stream.Close()
		sendError(c, errNotFound)
		return
	}
	var localPair uint32
	var localSecret uint64
	s.mu.Lock()
	// Direct UDP needs both games to know the same pair id. Reuse the peer's pair id when it is
	// free here; a collision (very unlikely) keeps the legs distinct and relay-only.
	if remotePair != 0 && s.pairs[remotePair] == nil && s.bridges[remotePair] == nil {
		localPair = remotePair
	}
	for localPair == 0 || s.pairs[localPair] != nil || s.bridges[localPair] != nil {
		localPair = uint32(rand64())
	}
	for localSecret == 0 {
		localSecret = rand64()
	}
	localPeer := -1
	if fedPlayer {
		localPeer = srcPeer
	}
	b := &bridge{local: localPair, localSecret: localSecret, localPeer: localPeer,
		playerIsPeer: fedPlayer, hops: hub.hops,
		remote: remotePair, remoteSecret: remoteSecret, peer: hub.peer, peerUDP: peerUDP,
		peerIP: peerUDP.IP.String(), up: newBucket(s.cfg.Bandwidth, s.cfg.Bandwidth),
		down: newBucket(s.cfg.Bandwidth, s.cfg.Bandwidth), created: time.Now()}
	s.bridges[localPair] = b
	s.bridgeByRemote[bridgeKey{remotePair, remoteSecret}] = localPair
	s.fed.joins++
	s.mu.Unlock()
	if writeFrame(c, frame(tSpliced, u32(localPair), u64(localSecret))) != nil {
		s.mu.Lock()
		delete(s.bridges, localPair)
		delete(s.bridgeByRemote, bridgeKey{remotePair, remoteSecret})
		s.mu.Unlock()
		stream.Close()
		return
	}
	// Tell the peer where our UDP is (an empty relayed datagram, as a game registers).
	s.udp.WriteToUDP(relayPrefix(remotePair, remoteSecret), peerUDP)
	s.vlog("federation: joined hub %016x on %s", hub.id, p.name)
	s.splice(c, stream)
	s.mu.Lock()
	delete(s.bridges, localPair)
	delete(s.bridgeByRemote, bridgeKey{remotePair, remoteSecret})
	s.mu.Unlock()
}

func mustHostPort(addr string, port int) string {
	a, err := resolvePeer(addr, port)
	if err != nil {
		return addr
	}
	return a
}

// ---- presence --------------------------------------------------------------

type presenceSub struct {
	id        uint64
	ext       bool
	depth     uint8
	requester string
	sourceTag string
	ch        chan presenceUpdate
}

func keySet(m map[[friendLen]byte]bool) [][friendLen]byte {
	out := make([][friendLen]byte, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Slice(out, func(i, j int) bool { return bytes.Compare(out[i][:], out[j][:]) < 0 })
	return out
}

func encodePresenceUpdates(items []presenceUpdate, ext bool) []byte {
	n := min(len(items), 65535)
	out := binary.LittleEndian.AppendUint16(nil, uint16(n))
	for i := 0; i < n; i++ {
		u := &items[i]
		out = append(out, u.id[:]...)
		out = append(out, u.state)
		out = append(out, u.code[:]...)
		nf := min(len(u.friends), maxFriends)
		out = append(out, byte(nf))
		for j := 0; j < nf; j++ {
			out = append(out, u.friends[j][:]...)
		}
		nr := min(len(u.removed), maxFriends)
		out = append(out, byte(nr))
		for j := 0; j < nr; j++ {
			out = append(out, u.removed[j][:]...)
		}
		nb := []byte(u.name)
		if len(nb) > nameMax {
			nb = nb[:nameMax]
		}
		out = append(out, byte(len(nb)))
		out = append(out, nb...)
		if ext {
			ob := []byte(u.origin)
			if len(ob) > 255 {
				ob = ob[:255]
			}
			out = append(out, byte(len(ob)))
			out = append(out, ob...)
			out = append(out, u.hops)
			if u.gone {
				out = append(out, 1)
			} else {
				out = append(out, 0)
			}
		}
	}
	return out
}

func parsePresenceUpdates(p []byte, ext bool) []presenceUpdate {
	if len(p) < 2 {
		return nil
	}
	n := int(binary.LittleEndian.Uint16(p))
	at := 2
	var out []presenceUpdate
	for i := 0; i < n; i++ {
		if at+friendLen+1+codeLen+1 > len(p) {
			break
		}
		u := presenceUpdate{}
		copy(u.id[:], p[at:])
		at += friendLen
		u.state = p[at]
		at++
		copy(u.code[:], p[at:])
		at += codeLen
		nf := int(p[at])
		at++
		if nf > maxFriends || at+nf*friendLen+1 > len(p) {
			break
		}
		for j := 0; j < nf; j++ {
			var f [friendLen]byte
			copy(f[:], p[at:])
			at += friendLen
			u.friends = append(u.friends, f)
		}
		nr := int(p[at])
		at++
		if nr > maxFriends || at+nr*friendLen+1 > len(p) {
			break
		}
		for j := 0; j < nr; j++ {
			var f [friendLen]byte
			copy(f[:], p[at:])
			at += friendLen
			u.removed = append(u.removed, f)
		}
		nl := int(p[at])
		at++
		if at+nl > len(p) {
			break
		}
		u.name = cleanName(p[at : at+nl])
		at += nl
		if ext {
			if at+1+2 > len(p) {
				break
			}
			ol := int(p[at])
			at++
			if at+ol+2 > len(p) {
				break
			}
			u.origin = string(p[at : at+ol])
			at += ol
			u.hops = p[at]
			at++
			u.gone = p[at]&1 != 0
			at++
		}
		if u.id != [friendLen]byte{} {
			out = append(out, u)
		}
	}
	return out
}

func (s *Server) writePresenceFrame(c net.Conn, ext bool, items []presenceUpdate) error {
	t := byte(tFedPresenceUpdate)
	if ext {
		t = tFedPresenceUpdateExt
	}
	return writeFrame(c, frame(t, encodePresenceUpdates(items, ext)))
}

// broadcastPresenceLocked queues a local/remote update for the outbound presence streams. Local updates
// go to plain and extended streams; tombstones only to extended ones.
func (s *Server) broadcastPresenceLocked(u presenceUpdate, tombstonesOnly bool) {
	for _, sub := range s.presenceSubs {
		if tombstonesOnly && !sub.ext {
			continue
		}
		select {
		case sub.ch <- u:
		default: // (full: this update is lost, the next poll arrives)
		}
	}
}

func (s *Server) forwardRemoteLocked(u presenceUpdate, source string) {
	if u.origin == "" || u.origin == s.identity.ID {
		return
	}
	maxDepth := s.cfg.FederationTransitive
	if maxDepth == 0 {
		return
	}
	for _, sub := range s.presenceSubs {
		if !sub.ext || sub.requester == u.origin || sub.requester == source ||
			sub.sourceTag == source || sub.sourceTag == u.origin {
			continue
		}
		hops := u.hops + 1
		if hops > sub.depth || hops > maxDepth {
			continue
		}
		out := u
		out.hops = hops
		select {
		case sub.ch <- out:
		default:
		}
	}
}

func (s *Server) presenceSession(c *net.TCPConn, gen uint64, ext bool, depth uint8, requester, peerTag string) {
	c.SetReadDeadline(time.Now().Add(120 * time.Second))
	sub := &presenceSub{ext: ext, depth: depth, requester: requester, sourceTag: peerTag,
		ch: make(chan presenceUpdate, 1024)}
	s.mu.Lock()
	s.nextSub++
	sub.id = s.nextSub
	s.presenceSubs[sub.id] = sub
	selfID := s.identity.ID
	var snapshot []presenceUpdate
	localIDs := map[[friendLen]byte]bool{}
	for id, p := range s.online {
		localIDs[id] = true
		snapshot = append(snapshot, presenceUpdate{id: id, state: p.state, code: p.code,
			friends: keySet(p.friends), removed: keySet(p.removed), name: p.name, origin: selfID})
	}
	if ext {
		maxd := depth
		if maxd > s.cfg.FederationTransitive {
			maxd = s.cfg.FederationTransitive
		}
		for id, r := range s.fed.remotePresence {
			if localIDs[id] || r.origin == requester || r.origin == selfID ||
				r.source == requester || r.source == peerTag {
				continue
			}
			hops := r.hops + 1
			if hops > maxd {
				continue
			}
			snapshot = append(snapshot, presenceUpdate{id: id, state: r.state, code: r.code,
				friends: keySet(r.friends), removed: keySet(r.removed), name: r.name,
				origin: r.origin, hops: hops})
		}
	}
	s.mu.Unlock()

	stop := make(chan struct{})
	writerDone := make(chan struct{})
	go func() {
		defer close(writerDone)
		for i := 0; i < len(snapshot); i += 128 {
			end := min(i+128, len(snapshot))
			if s.writePresenceFrame(c, ext, snapshot[i:end]) != nil {
				c.Close()
				return
			}
		}
		if s.writePresenceFrame(c, ext, nil) != nil {
			c.Close()
			return
		}
		tick := time.NewTicker(20 * time.Second)
		defer tick.Stop()
		for {
			select {
			case <-stop:
				return
			case <-tick.C:
				if s.writePresenceFrame(c, ext, nil) != nil {
					c.Close()
					return
				}
			case u := <-sub.ch:
				batch := []presenceUpdate{u}
			drain:
				for len(batch) < 128 {
					select {
					case v := <-sub.ch:
						batch = append(batch, v)
					default:
						break drain
					}
				}
				if s.writePresenceFrame(c, ext, batch) != nil {
					c.Close()
					return
				}
			}
		}
	}()

	for {
		t, p, err := readFrame(c, fedMaxFrame)
		if err != nil {
			break
		}
		c.SetReadDeadline(time.Now().Add(120 * time.Second))
		base := t == tFedPresenceUpdate
		if !base && t != tFedPresenceUpdateExt {
			break
		}
		updates := parsePresenceUpdates(p, t == tFedPresenceUpdateExt)
		if len(updates) == 0 {
			continue
		}
		s.mu.Lock()
		maxDepth := s.cfg.FederationTransitive
		now := time.Now()
		for _, u := range updates {
			if base || u.origin == "" {
				u.origin = peerTag
				u.hops = 0
			}
			if u.origin == selfID {
				continue // a loop: our own players stay authoritative locally
			}
			if u.hops > maxDepth {
				continue
			}
			if u.gone {
				if old := s.fed.remotePresence[u.id]; old != nil {
					if old.origin == u.origin && old.hops >= u.hops {
						delete(s.fed.remotePresence, u.id)
						s.forwardRemoteLocked(presenceUpdate{id: u.id, origin: old.origin, hops: old.hops, gone: true}, peerTag)
					}
				}
				continue
			}
			if len(s.fed.remotePresence) >= s.cfg.MaxPresence && s.fed.remotePresence[u.id] == nil {
				continue
			}
			old := s.fed.remotePresence[u.id]
			if old != nil && u.hops > old.hops {
				old.seen = now
				continue
			}
			s.fed.remotePresence[u.id] = &remotePresence{
				gen: gen, origin: u.origin, source: peerTag, hops: u.hops, state: u.state,
				code: u.code, friends: mapSet(u.friends), removed: mapSet(u.removed),
				name: u.name, seen: now,
			}
			s.forwardRemoteLocked(u, peerTag)
		}
		s.mu.Unlock()
	}
	close(stop)
	c.Close()
	<-writerDone
	s.mu.Lock()
	delete(s.presenceSubs, sub.id)
	for id, r := range s.fed.remotePresence {
		if r.gen == gen {
			delete(s.fed.remotePresence, id)
			s.forwardRemoteLocked(presenceUpdate{id: id, origin: r.origin, hops: r.hops, gone: true}, peerTag)
		}
	}
	s.mu.Unlock()
}

func mapSet(items [][friendLen]byte) map[[friendLen]byte]bool {
	m := make(map[[friendLen]byte]bool, len(items))
	for _, x := range items {
		m[x] = true
	}
	return m
}

func (s *Server) presenceSupervisor() {
	started := map[int]bool{}
	for {
		if !s.cfg.FederationPresence {
			return
		}
		s.mu.Lock()
		n := len(s.fed.peers)
		s.mu.Unlock()
		for i := 0; i < n; i++ {
			if !started[i] {
				started[i] = true
				go s.presenceLink(i)
			}
		}
		time.Sleep(5 * time.Second)
	}
}

func (s *Server) presenceLink(idx int) {
	for {
		if !s.cfg.FederationPresence {
			return
		}
		s.mu.Lock()
		if idx >= len(s.fed.peers) {
			s.mu.Unlock()
			return
		}
		p0 := *s.fed.peers[idx]
		s.mu.Unlock()
		p, err := s.peerSnapshot(idx)
		if err == nil {
			err = s.runPresence(p)
		}
		if err != nil {
			log.Printf("federation: presence link %s: %v", p0.name, err)
		}
		time.Sleep(10 * time.Second)
	}
}

func (s *Server) runPresence(p *peerState) error {
	ext := true
	c, err := dialPeer(p, fedTimeout)
	if err != nil {
		return err
	}
	if err := s.handshake(c, p, fedTimeout); err != nil {
		c.Close()
		return err
	}
	c.SetDeadline(time.Time{})
	id := []byte(s.identity.ID)
	if len(id) > 255 {
		id = id[:255]
	}
	if err := writeFrame(c, frame(tFedPresenceExt, []byte{s.cfg.FederationTransitive, byte(len(id))}, id)); err != nil {
		c.Close()
		return err
	}
	t, payload, err := readFrame(c, fedMaxFrame)
	if err != nil {
		c.Close()
		return err
	}
	if t == tError && len(payload) >= 4 {
		e := binary.LittleEndian.Uint32(payload)
		if e == errBadReq || e == errVersion {
			ext = false
			c.Close()
			var err2 error
			c, err2 = dialPeer(p, fedTimeout)
			if err2 != nil {
				return err2
			}
			if err2 = s.handshake(c, p, fedTimeout); err2 != nil {
				c.Close()
				return err2
			}
			c.SetDeadline(time.Time{})
			if err2 = writeFrame(c, frame(tFedPresence)); err2 != nil {
				c.Close()
				return err2
			}
			t, payload, err = readFrame(c, fedMaxFrame)
			if err != nil {
				c.Close()
				return err
			}
		} else {
			c.Close()
			return remoteCode(e)
		}
	}
	if t == tError && len(payload) >= 4 {
		c.Close()
		return remoteCode(binary.LittleEndian.Uint32(payload))
	}
	if t != tFedOK {
		c.Close()
		return errors.New("peer does not accept presence")
	}
	depth := uint8(0)
	if ext {
		depth = s.cfg.FederationTransitive
	}
	tag := s.peerTag(p)
	s.mu.Lock()
	s.fed.presenceGen++
	gen := s.fed.presenceGen
	s.mu.Unlock()
	s.presenceSession(c, gen, ext, depth, tag, tag)
	return nil
}

// ---- discovery, well-known, approvals, views -------------------------------

func (s *Server) discovery() {
	addr := &net.UDPAddr{IP: net.IPv4zero, Port: discoveryPort}
	conn, err := net.ListenUDP("udp4", addr)
	if err != nil {
		log.Printf("federation: LAN discovery off: UDP %d is in use (%v)", discoveryPort, err)
		return
	}
	defer conn.Close()
	conn.SetReadBuffer(64 << 10)
	next := time.Now()
	buf := make([]byte, 2048)
	for {
		if time.Now().After(next) {
			next = time.Now().Add(discoveryEvery)
			endpoint := s.cfg.Advertise
			if endpoint == "" {
				if strings.HasPrefix(s.cfg.Addr, ":") {
					endpoint = "0.0.0.0" + s.cfg.Addr
				} else {
					endpoint = s.cfg.Addr
				}
			}
			name := s.cfg.FederationName
			if name == "" {
				name = s.identity.ID
			}
			b := s.beacon(endpoint, name)
			conn.WriteToUDP(b, &net.UDPAddr{IP: net.IPv4bcast, Port: discoveryPort})
			conn.WriteToUDP(b, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: discoveryPort})
		}
		conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		n, from, err := conn.ReadFromUDP(buf)
		if err != nil {
			continue
		}
		id, name, endpoint, pub, ok := parseBeacon(buf[:n])
		if !ok || id == s.identity.ID {
			continue
		}
		caddr := candidateAddr(endpoint, from)
		if caddr == "" {
			continue
		}
		s.mu.Lock()
		_, known := s.fed.candidates[id]
		configured := false
		for _, p := range s.fed.peers {
			if p.cfg.Key == id || p.cfg.Addr == caddr {
				configured = true
			}
		}
		s.fed.candidates[id] = &candidate{id: id, name: name, addr: caddr, public: pub,
			seen: time.Now(), configured: configured}
		s.mu.Unlock()
		if !known {
			s.note("federation: discovered candidate " + id + " at " + caddr)
		}
	}
}

func (s *Server) beacon(endpoint, name string) []byte {
	id := []byte(s.identity.ID)
	ep := []byte(endpoint)
	nm := []byte(name)
	if len(nm) > 64 {
		nm = nm[:64]
	}
	b := []byte(discoveryMagic)
	b = binary.LittleEndian.AppendUint16(b, 1)
	b = append(b, byte(len(id)))
	b = append(b, id...)
	b = append(b, s.identity.Public[:]...)
	b = append(b, byte(len(ep)))
	b = append(b, ep...)
	b = append(b, byte(len(nm)))
	b = append(b, nm...)
	b = append(b, s.identity.sign(b)...)
	return b
}

func parseBeacon(b []byte) (string, string, string, [32]byte, bool) {
	var pub [32]byte
	if len(b) < 8+2+1+1+32+1+1+64 || string(b[:8]) != discoveryMagic {
		return "", "", "", pub, false
	}
	if binary.LittleEndian.Uint16(b[8:]) != 1 {
		return "", "", "", pub, false
	}
	at := 10
	il := int(b[at])
	at++
	if at+il+32+1 > len(b) {
		return "", "", "", pub, false
	}
	id := string(b[at : at+il])
	at += il
	copy(pub[:], b[at:at+32])
	at += 32
	el := int(b[at])
	at++
	if at+el+1 > len(b) {
		return "", "", "", pub, false
	}
	endpoint := string(b[at : at+el])
	at += el
	nl := int(b[at])
	at++
	if at+nl+64 > len(b) {
		return "", "", "", pub, false
	}
	name := string(b[at : at+nl])
	at += nl
	sig := b[at : at+64]
	if identityID(pub) != id || !verifyParts(pub, sig, b[:at]) {
		return "", "", "", pub, false
	}
	return id, name, endpoint, pub, true
}

func candidateAddr(endpoint string, from *net.UDPAddr) string {
	host, portText, err := net.SplitHostPort(endpoint)
	if err != nil {
		host, portText = endpoint, "39510"
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		port = 39510
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		return net.JoinHostPort(from.IP.String(), strconv.Itoa(port))
	}
	return net.JoinHostPort(host, strconv.Itoa(port))
}

type wellKnownDoc struct {
	ServerID string `json:"server_id"`
	Endpoint string `json:"endpoint"`
	Versions []int  `json:"versions"`
	Keys     []struct {
		KeyID     string `json:"key_id"`
		PublicKey string `json:"public_key"`
	} `json:"keys"`
	Capabilities []string `json:"capabilities"`
}

func fetchWellKnown(url string) (string, string, [32]byte, error) {
	var pub [32]byte
	if !strings.HasPrefix(url, "http://") {
		return "", "", pub, errors.New("only http:// well-known URLs are supported (put TLS in front)")
	}
	u := strings.TrimRight(url, "/") + "/.well-known/mhgu-federation"
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get(u)
	if err != nil {
		return "", "", pub, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return "", "", pub, err
	}
	var doc wellKnownDoc
	if err := json.Unmarshal(body, &doc); err != nil {
		return "", "", pub, fmt.Errorf("well-known: %v", err)
	}
	if doc.ServerID == "" || doc.Endpoint == "" || len(doc.Keys) == 0 {
		return "", "", pub, errors.New("well-known: missing server_id, endpoint or key")
	}
	raw, ok := unhex(doc.Keys[0].PublicKey)
	if !ok || len(raw) != 32 {
		return "", "", pub, errors.New("well-known: public_key is not 32 bytes of hex")
	}
	copy(pub[:], raw)
	return doc.ServerID, doc.Endpoint, pub, nil
}

func (s *Server) wellKnown() string {
	endpoint := s.cfg.Advertise
	if endpoint == "" {
		if strings.HasPrefix(s.cfg.Addr, ":") {
			endpoint = "127.0.0.1" + s.cfg.Addr
		} else {
			endpoint = s.cfg.Addr
		}
	}
	doc := wellKnownDoc{ServerID: s.identity.ID, Endpoint: endpoint, Versions: []int{2, 1},
		Capabilities: []string{"list", "find", "join", "identity"}}
	doc.Keys = append(doc.Keys, struct {
		KeyID     string `json:"key_id"`
		PublicKey string `json:"public_key"`
	}{s.identity.ID, hexBytes(s.identity.Public[:])})
	b, _ := json.Marshal(doc)
	return string(b)
}

// loadFederationState adds the admin page's approvals (federation_state) to the configuration.
func loadFederationState(cfg *Config) {
	if cfg.FederationState == "" {
		return
	}
	b, err := os.ReadFile(cfg.FederationState)
	if os.IsNotExist(err) {
		return
	}
	if err != nil {
		log.Printf("federation: %s: %v", cfg.FederationState, err)
		return
	}
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 || !strings.HasPrefix(fields[1], fedIDPrefix) {
			continue
		}
		switch fields[0] {
		case "allow":
			found := false
			for _, a := range cfg.FederationAllow {
				if a == fields[1] {
					found = true
				}
			}
			if !found {
				cfg.FederationAllow = append(cfg.FederationAllow, fields[1])
			}
		case "peer":
			if len(fields) < 3 {
				continue
			}
			addr := fields[2]
			name := ""
			if len(fields) > 3 {
				name = strings.Join(fields[3:], " ")
			}
			exists := false
			for _, p := range cfg.Federate {
				if p.Key == fields[1] || p.Addr == addr {
					exists = true
				}
			}
			if !exists {
				cfg.Federate = append(cfg.Federate, Peer{Addr: addr, Name: name, Key: fields[1]})
			}
		}
	}
}

// saveFederationState writes the allowlist and key-based peers (tokens are never written).
func saveFederationState(cfg Config) error {
	if cfg.FederationState == "" {
		return nil
	}
	var out strings.Builder
	out.WriteString("# mhgu-hub federation approvals (edited by the admin page; one id per line)\n")
	seen := map[string]bool{}
	for _, id := range cfg.FederationAllow {
		if !seen[id] {
			seen[id] = true
			out.WriteString("allow " + id + "\n")
		}
	}
	peers := map[string]bool{}
	for _, p := range cfg.Federate {
		if strings.HasPrefix(p.Key, fedIDPrefix) && !peers[p.Key] {
			peers[p.Key] = true
			out.WriteString("peer " + p.Key + " " + p.Addr + " " + p.Name + "\n")
		}
	}
	tmp := cfg.FederationState + ".new"
	if err := os.WriteFile(tmp, []byte(out.String()), 0600); err != nil {
		return err
	}
	return os.Rename(tmp, cfg.FederationState)
}

func (s *Server) approveCandidate(id string) error {
	s.mu.Lock()
	c := s.fed.candidates[id]
	if c == nil {
		s.mu.Unlock()
		return errors.New("that candidate is no longer known")
	}
	allowed := false
	for _, a := range s.cfg.FederationAllow {
		if a == id {
			allowed = true
		}
	}
	if !allowed {
		s.cfg.FederationAllow = append(s.cfg.FederationAllow, id)
	}
	exists := false
	for _, p := range s.cfg.Federate {
		if p.Key == id || p.Addr == c.addr {
			exists = true
		}
	}
	if !exists {
		peer := Peer{Addr: c.addr, Name: c.name, Key: id}
		s.cfg.Federate = append(s.cfg.Federate, peer)
		s.fed.peers = append(s.fed.peers, &peerState{cfg: peer, name: c.name, addr: c.addr})
	}
	c.configured = true
	s.note("admin: approved federation candidate " + id)
	cfg := s.cfg
	s.mu.Unlock()
	return saveFederationState(cfg)
}

type peerView struct {
	Name   string
	Addr   string
	Online bool
	RTTMS  uint64
	Hubs   int
	Error  string
}

func (s *Server) peerViews() []peerView {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []peerView
	for _, p := range s.fed.peers {
		out = append(out, peerView{Name: p.name, Addr: p.cfg.Addr, Online: p.lastErr == "" && !p.lastOK.IsZero(),
			RTTMS: p.rttMS, Hubs: p.hubs, Error: p.lastErr})
	}
	return out
}

type candidateView struct {
	ID         string
	Name       string
	Addr       string
	Age        uint64
	Configured bool
	PublicKey  string
}

func (s *Server) candidateViews() []candidateView {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []candidateView
	for _, c := range s.fed.candidates {
		out = append(out, candidateView{ID: c.id, Name: c.name, Addr: c.addr,
			Age: uint64(time.Since(c.seen).Seconds()), Configured: c.configured,
			PublicKey: hexBytes(c.public[:])})
	}
	return out
}

// ---- federated direct UDP (hole punching) ---------------------------------
//
// The relay pair stays as the fallback. Each game asks its own server for the other end's public UDP
// address (MHGQ). Only after both ends have asked do the servers exchange addresses (PUNCH_ADDR) and
// give each game the other's address with one shared direct key. Direct datagrams then go straight
// between the two games; each side keeps its own relay pair id, as the client expects.
//
// Across a transitive chain (A-B-C) the player-side server sends PUNCH_*_EXT with a hop budget. Middle
// servers forward them to the next hop; the origin host server is the direct-key authority.

const (
	tFedPunchAskExt  = 53
	tFedPunchAddrExt = 54
)

type punchState struct {
	key         bridgeKey
	peer        int
	localPair   uint32
	localSecret uint64
	localAddr   *net.UDPAddr
	remoteAddr  *net.UDPAddr
	localAsked  bool
	remoteAsked bool
	sentAddr    string
	hops        uint8 // relays between the player server and the hub's origin
	dkey        uint64
}

type punchHit struct {
	game        bool
	localPair   uint32
	localSecret uint64
	localAddr   *net.UDPAddr
	nextPeer    int
	nextKey     bridgeKey
	hops        uint8
}

func (s *Server) peerIndexByTag(tag string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, p := range s.fed.peers {
		if p.cfg.Key == tag || p.name == tag || (p.cfg.Key == "" && p.cfg.Name == tag) {
			return i
		}
	}
	return -1
}

func punchDKey(key bridgeKey) uint64 {
	var raw [12]byte
	binary.LittleEndian.PutUint32(raw[:], key.pair)
	binary.LittleEndian.PutUint64(raw[4:], key.secret)
	h := sha256.Sum256(append([]byte("MHGU federation direct:"), raw[:]...))
	d := binary.LittleEndian.Uint64(h[:8])
	if d == 0 {
		d = 1
	}
	return d
}

// punchResolve maps a bridge key to either a local game (answer MHGP) or the next hop (forward).
func (s *Server) punchResolve(key bridgeKey) (punchHit, bool) {
	if local, found := s.bridgeByRemote[key]; found {
		if b := s.bridges[local]; b != nil {
			if b.playerIsPeer {
				if b.localPeer >= 0 {
					return punchHit{nextPeer: b.localPeer, nextKey: bridgeKey{b.local, b.localSecret}, hops: b.hops}, true
				}
			} else {
				return punchHit{game: true, localPair: b.local, localSecret: b.localSecret,
					localAddr: b.player, hops: b.hops}, true
			}
		}
	}
	if b := s.bridges[key.pair]; b != nil && b.localSecret == key.secret {
		if b.playerIsPeer {
			if b.peer >= 0 {
				return punchHit{nextPeer: b.peer, nextKey: bridgeKey{b.remote, b.remoteSecret}, hops: b.hops}, true
			}
		} else {
			return punchHit{game: true, localPair: b.local, localSecret: b.localSecret,
				localAddr: b.player, hops: b.hops}, true
		}
	}
	if p := s.pairs[key.pair]; p != nil && p.fedPlayer && p.secret[1] == key.secret {
		return punchHit{game: true, localPair: p.id, localSecret: p.secret[0], localAddr: p.addr[0]}, true
	}
	return punchHit{}, false
}

func cloneUDP(a *net.UDPAddr) *net.UDPAddr {
	if a == nil {
		return nil
	}
	c := *a
	return &c
}

func punchTTL(s *Server) uint8 {
	if s.cfg.FederationTransitive > 0 {
		return s.cfg.FederationTransitive + 1
	}
	return 1
}

// startLocalPunch runs when a local game sends MHGQ: it records consent and tells the peer (or the
// next hop of a transitive chain), or sends our address when the peer asked too.
func (s *Server) startLocalPunch(key bridgeKey, localPair uint32, localSecret uint64, localAddr *net.UDPAddr, hops uint8, peer int) {
	if localAddr == nil || localAddr.IP.To4() == nil || localPair != key.pair {
		return // direct needs the same pair id on both legs; otherwise the relay carries the game
	}
	s.mu.Lock()
	st := s.punches[key]
	if st == nil {
		st = &punchState{key: key, peer: -1}
		s.punches[key] = st
	}
	st.localAsked = true
	st.localPair, st.localSecret, st.localAddr, st.hops = localPair, localSecret, cloneUDP(localAddr), hops
	if st.peer < 0 {
		st.peer = peer
	}
	if peer >= 0 {
		st.peer = peer
	}
	if st.dkey == 0 && hops == 0 {
		st.dkey = punchDKey(key)
	}
	remote := cloneUDP(st.remoteAddr)
	dkey := st.dkey
	ext := hops > 0
	// In a chain the origin host server chooses the key: the player side waits for its address.
	needAddr := st.remoteAsked && st.sentAddr != localAddr.String() && (!ext || dkey != 0)
	needAsk := !st.remoteAsked
	s.mu.Unlock()
	if needAddr {
		go s.sendPunchAddr(st.peer, key, localAddr, dkey, ext, hops, hops)
	}
	if remote != nil {
		s.sendDirectAnswer(localPair, localSecret, localAddr, remote, dkey)
	}
	if needAsk {
		go s.sendPunchAsk(st.peer, key, ext, hops, hops)
	}
}

func (s *Server) fedPunchConnect(peer int) (*net.TCPConn, error) {
	p, err := s.peerSnapshot(peer)
	if err != nil {
		return nil, err
	}
	c, err := dialPeer(p, fedTimeout)
	if err != nil {
		return nil, err
	}
	if err := s.handshake(c, p, fedTimeout); err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}

func (s *Server) sendPunchAsk(peer int, key bridgeKey, ext bool, hops, back uint8) {
	if peer < 0 {
		return
	}
	c, err := s.fedPunchConnect(peer)
	if err != nil {
		return
	}
	defer c.Close()
	payload := binary.LittleEndian.AppendUint32(nil, key.pair)
	payload = binary.LittleEndian.AppendUint64(payload, key.secret)
	typ := byte(tFedPunchAsk)
	if ext {
		typ = tFedPunchAskExt
		payload = append(payload, hops, back)
	}
	if writeFrame(c, frame(typ, payload)) != nil {
		return
	}
	t, p, err := readFrame(c, fedMaxFrame)
	if err != nil {
		return
	}
	if t == tFedPunchAddr || t == tFedPunchAddrExt {
		s.punchAddrReceived(peer, key, p, t == tFedPunchAddrExt)
	}
}

func (s *Server) sendPunchAddr(peer int, key bridgeKey, addr *net.UDPAddr, dkey uint64, ext bool, hops, back uint8) {
	if peer < 0 || addr == nil || addr.IP.To4() == nil {
		return
	}
	c, err := s.fedPunchConnect(peer)
	if err != nil {
		return
	}
	defer c.Close()
	payload := binary.LittleEndian.AppendUint32(nil, key.pair)
	payload = binary.LittleEndian.AppendUint64(payload, key.secret)
	payload = append(payload, addr.IP.To4()...)
	payload = binary.BigEndian.AppendUint16(payload, uint16(addr.Port))
	payload = binary.LittleEndian.AppendUint64(payload, dkey)
	typ := byte(tFedPunchAddr)
	if ext {
		typ = tFedPunchAddrExt
		payload = append(payload, hops, back)
	}
	if writeFrame(c, frame(typ, payload)) != nil {
		return
	}
	if t, p, err := readFrame(c, fedMaxFrame); err == nil && t == tError && len(p) >= 4 {
		return
	}
	s.mu.Lock()
	if st := s.punches[key]; st != nil {
		st.sentAddr = addr.String()
	}
	s.mu.Unlock()
}

func parsePunchAddr(p []byte) (*net.UDPAddr, uint64, bool) {
	if len(p) < 26 {
		return nil, 0, false
	}
	var ip4 [4]byte
	copy(ip4[:], p[12:16])
	return &net.UDPAddr{IP: net.IP(ip4[:]), Port: int(binary.BigEndian.Uint16(p[16:18]))},
		binary.LittleEndian.Uint64(p[18:26]), true
}

func (s *Server) servePunchAsk(c *net.TCPConn, peerTag string, key bridgeKey, ext bool, hops, back uint8) {
	hit, ok := func() (punchHit, bool) {
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.punchResolve(key)
	}()
	if !ok {
		sendError(c, errNotFound)
		return
	}
	srcPeer := s.peerIndexByTag(peerTag)
	if !hit.game {
		// A middle server has no game here: forward to the next hop.
		if srcPeer < 0 {
			writeFrame(c, frame(tFedOK))
			return
		}
		if !ext {
			ext, hops, back = true, punchTTL(s), punchTTL(s)
		}
		if hops == 0 {
			writeFrame(c, frame(tFedOK))
			return
		}
		go s.forwardPunchAsk(srcPeer, key, hit.nextPeer, hit.nextKey, hops-1, back)
		writeFrame(c, frame(tFedOK))
		return
	}
	s.mu.Lock()
	st := s.punches[key]
	if st == nil {
		st = &punchState{key: key, peer: -1}
		s.punches[key] = st
	}
	st.remoteAsked = true
	st.hops = hit.hops
	if st.peer < 0 {
		st.peer = srcPeer
	}
	if st.localAsked && st.localAddr != nil && (st.dkey != 0 || !ext) {
		addr, dkey := cloneUDP(st.localAddr), st.dkey
		if dkey == 0 {
			dkey = punchDKey(key)
			st.dkey = dkey
		}
		st.sentAddr = addr.String()
		s.mu.Unlock()
		s.writePunchAddr(c, key, addr, dkey, ext, back, back)
		return
	}
	s.mu.Unlock()
	writeFrame(c, frame(tFedOK))
}

func (s *Server) writePunchAddr(c *net.TCPConn, key bridgeKey, addr *net.UDPAddr, dkey uint64, ext bool, hops, back uint8) {
	payload := binary.LittleEndian.AppendUint32(nil, key.pair)
	payload = binary.LittleEndian.AppendUint64(payload, key.secret)
	payload = append(payload, addr.IP.To4()...)
	payload = binary.BigEndian.AppendUint16(payload, uint16(addr.Port))
	payload = binary.LittleEndian.AppendUint64(payload, dkey)
	typ := byte(tFedPunchAddr)
	if ext {
		typ = tFedPunchAddrExt
		payload = append(payload, hops, back)
	}
	writeFrame(c, frame(typ, payload))
}

func (s *Server) servePunchAddr(c *net.TCPConn, peerTag string, key bridgeKey, addr *net.UDPAddr, dkey uint64, ext bool, hops, back uint8) {
	hit, ok := func() (punchHit, bool) {
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.punchResolve(key)
	}()
	if !ok {
		sendError(c, errNotFound)
		return
	}
	srcPeer := s.peerIndexByTag(peerTag)
	if !hit.game {
		if srcPeer < 0 {
			writeFrame(c, frame(tFedOK))
			return
		}
		if !ext {
			ext, hops, back = true, punchTTL(s), punchTTL(s)
		}
		if hops > 0 {
			go s.forwardPunchAddr(hit.nextPeer, hit.nextKey, addr, dkey, hops-1, back)
		}
		writeFrame(c, frame(tFedOK))
		return
	}
	s.mu.Lock()
	st := s.punches[key]
	if st == nil {
		st = &punchState{key: key, peer: -1}
		s.punches[key] = st
	}
	st.remoteAsked = true
	st.remoteAddr = cloneUDP(addr)
	st.hops = hit.hops
	if st.peer < 0 {
		st.peer = srcPeer
	}
	if dkey == 0 {
		dkey = punchDKey(key)
	}
	st.dkey = dkey
	localAddr := cloneUDP(st.localAddr)
	answer := st.localAsked && localAddr != nil
	needAddr := st.localAsked && localAddr != nil && st.sentAddr != localAddr.String()
	s.mu.Unlock()
	if answer {
		s.sendDirectAnswer(hit.localPair, hit.localSecret, localAddr, addr, dkey)
	}
	if needAddr {
		go s.sendPunchAddr(srcPeer, key, localAddr, dkey, ext, back, back)
	}
	writeFrame(c, frame(tFedOK))
}

func (s *Server) punchAddrReceived(peer int, key bridgeKey, p []byte, ext bool) {
	addr, dkey, ok := parsePunchAddr(p)
	if !ok {
		return
	}
	s.mu.Lock()
	hit, ok := s.punchResolve(key)
	if !ok || !hit.game {
		s.mu.Unlock()
		return
	}
	st := s.punches[key]
	if st == nil {
		st = &punchState{key: key, peer: -1}
		s.punches[key] = st
	}
	st.remoteAsked = true
	st.remoteAddr = cloneUDP(addr)
	st.hops = hit.hops
	if st.peer < 0 {
		st.peer = peer
	}
	if dkey != 0 {
		st.dkey = dkey
	}
	if st.dkey == 0 && !ext {
		st.dkey = punchDKey(key)
	}
	localAddr := cloneUDP(st.localAddr)
	answer := st.localAsked && localAddr != nil
	needAddr := st.localAsked && localAddr != nil && st.sentAddr != localAddr.String() && (!ext || st.dkey != 0)
	hops := st.hops
	s.mu.Unlock()
	if answer {
		s.sendDirectAnswer(hit.localPair, hit.localSecret, localAddr, addr, dkey)
	}
	if needAddr {
		go s.sendPunchAddr(peer, key, localAddr, st.dkey, ext, hops, hops)
	}
}

func (s *Server) forwardPunchAsk(fromPeer int, fromKey bridgeKey, toPeer int, toKey bridgeKey, hops, back uint8) {
	if toPeer < 0 {
		return
	}
	c, err := s.fedPunchConnect(toPeer)
	if err != nil {
		return
	}
	defer c.Close()
	payload := binary.LittleEndian.AppendUint32(nil, toKey.pair)
	payload = binary.LittleEndian.AppendUint64(payload, toKey.secret)
	payload = append(payload, hops, back)
	if writeFrame(c, frame(tFedPunchAskExt, payload)) != nil {
		return
	}
	t, p, err := readFrame(c, fedMaxFrame)
	if err != nil || (t != tFedPunchAddr && t != tFedPunchAddrExt) {
		return
	}
	addr, dkey, ok := parsePunchAddr(p)
	if !ok {
		return
	}
	s.sendPunchAddr(fromPeer, fromKey, addr, dkey, true, back, back)
}

func (s *Server) forwardPunchAddr(toPeer int, toKey bridgeKey, addr *net.UDPAddr, dkey uint64, hops, back uint8) {
	if toPeer < 0 {
		return
	}
	c, err := s.fedPunchConnect(toPeer)
	if err != nil {
		return
	}
	defer c.Close()
	payload := binary.LittleEndian.AppendUint32(nil, toKey.pair)
	payload = binary.LittleEndian.AppendUint64(payload, toKey.secret)
	payload = append(payload, addr.IP.To4()...)
	payload = binary.BigEndian.AppendUint16(payload, uint16(addr.Port))
	payload = binary.LittleEndian.AppendUint64(payload, dkey)
	payload = append(payload, hops, back)
	writeFrame(c, frame(tFedPunchAddrExt, payload))
}

// sendDirectAnswer tells a local game the other end's public address and the shared direct key.
func (s *Server) sendDirectAnswer(localPair uint32, localSecret uint64, localAddr, remoteAddr *net.UDPAddr, dkey uint64) {
	if localAddr == nil || remoteAddr == nil || remoteAddr.IP.To4() == nil || s.udp == nil {
		return
	}
	a := append([]byte{}, []byte(peerAnswer)...)
	a = binary.LittleEndian.AppendUint32(a, localPair)
	a = binary.LittleEndian.AppendUint64(a, localSecret)
	a = append(a, remoteAddr.IP.To4()...)
	a = binary.BigEndian.AppendUint16(a, uint16(remoteAddr.Port))
	a = append(a, 0, 0)
	a = binary.LittleEndian.AppendUint64(a, dkey)
	s.udp.WriteToUDP(a, localAddr)
}

// ---- peer introductions (gossip) ------------------------------------------

func encodePeerList(peers []Peer) []byte {
	out := binary.LittleEndian.AppendUint32(nil, uint32(min(len(peers), 256)))
	for i := 0; i < len(peers) && i < 256; i++ {
		p := peers[i]
		id, addr, name := []byte(p.Key), []byte(p.Addr), []byte(p.Name)
		if len(id) > 255 {
			id = id[:255]
		}
		if len(addr) > 255 {
			addr = addr[:255]
		}
		if len(name) > 255 {
			name = name[:255]
		}
		out = append(out, byte(len(id)))
		out = append(out, id...)
		out = append(out, byte(len(addr)))
		out = append(out, addr...)
		out = append(out, byte(len(name)))
		out = append(out, name...)
	}
	return out
}

func parsePeerList(p []byte) ([]Peer, bool) {
	if len(p) < 4 {
		return nil, false
	}
	n := int(binary.LittleEndian.Uint32(p))
	at := 4
	var out []Peer
	for i := 0; i < n && i < 256; i++ {
		read := func() ([]byte, bool) {
			if at >= len(p) {
				return nil, false
			}
			l := int(p[at])
			at++
			if at+l > len(p) {
				return nil, false
			}
			b := p[at : at+l]
			at += l
			return b, true
		}
		id, ok := read()
		if !ok {
			break
		}
		addr, ok := read()
		if !ok {
			break
		}
		name, ok := read()
		if !ok {
			break
		}
		out = append(out, Peer{Addr: string(addr), Name: string(name), Key: string(id)})
	}
	return out, true
}

// peerList: the direct peers we already know, as told to an authenticated peer.
func (s *Server) peerList(except string) []Peer {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Peer
	for _, p := range s.fed.peers {
		if except != "" && (p.cfg.Key == except || p.name == except) {
			continue // the server asking already knows itself
		}
		addr := p.addr
		if addr == "" {
			addr = p.cfg.Addr
		}
		if addr == "" {
			continue
		}
		out = append(out, Peer{Addr: addr, Token: "", Name: p.name, Key: p.cfg.Key})
	}
	return out
}

func (s *Server) requestPeerList(idx int) ([]Peer, error) {
	p, err := s.peerSnapshot(idx)
	if err != nil {
		return nil, err
	}
	c, err := dialPeer(p, fedTimeout)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	if err := s.handshake(c, p, fedTimeout); err != nil {
		return nil, err
	}
	if err := writeFrame(c, frame(tFedPeers)); err != nil {
		return nil, err
	}
	t, payload, err := readFrame(c, fedMaxFrame)
	if err != nil {
		return nil, err
	}
	if t == tError && len(payload) >= 4 {
		return nil, remoteCode(binary.LittleEndian.Uint32(payload))
	}
	if t != tFedPeers {
		return nil, errors.New("not a peer list answer")
	}
	peers, _ := parsePeerList(payload)
	return peers, nil
}

// gossipOnce queries every configured peer for the peers it knows. Introductions become candidates
// for the admin page; with -federation-auto they also become peers (and allowed identities).
func (s *Server) gossipOnce() {
	s.mu.Lock()
	n := len(s.fed.peers)
	selfID := s.identity.ID
	s.mu.Unlock()
	type answer struct {
		idx   int
		peers []Peer
	}
	ch := make(chan answer, n)
	for i := 0; i < n; i++ {
		go func(i int) {
			peers, err := s.requestPeerList(i)
			if err != nil {
				ch <- answer{i, nil}
				return
			}
			ch <- answer{i, peers}
		}(i)
	}
	var introduced []Peer
	for i := 0; i < n; i++ {
		for _, p := range (<-ch).peers {
			introduced = append(introduced, p)
		}
	}
	s.mu.Lock()
	added := false
	for _, p := range introduced {
		if p.Addr == "" || p.Key == selfID || p.Addr == s.Addr().String() {
			continue
		}
		if p.Key != "" {
			s.fed.candidates[p.Key] = &candidate{id: p.Key, name: p.Name, addr: p.Addr,
				seen: time.Now(), configured: s.hasPeerLocked(p.Key, p.Addr)}
		}
		if !s.cfg.FederationAuto {
			continue
		}
		if len(s.fed.peers) >= s.cfg.FederationAutoMax {
			break
		}
		if s.hasPeerLocked(p.Key, p.Addr) {
			continue
		}
		if p.Key != "" {
			if strings.HasPrefix(p.Key, fedIDPrefix) {
				found := false
				for _, a := range s.cfg.FederationAllow {
					if a == p.Key {
						found = true
					}
				}
				if !found {
					s.cfg.FederationAllow = append(s.cfg.FederationAllow, p.Key)
				}
			} else {
				p.Key = ""
			}
		}
		if p.Key == "" {
			if s.cfg.FederationToken == "" {
				continue
			}
			p.Token = s.cfg.FederationToken
		}
		if p.Name == "" {
			p.Name = p.Addr
		}
		s.cfg.Federate = append(s.cfg.Federate, p)
		if s.fed.candidates[p.Key] != nil {
			s.fed.candidates[p.Key].configured = true
		}
		s.fed.peers = append(s.fed.peers, &peerState{cfg: p, name: p.Name, addr: p.Addr})
		added = true
		s.note("federation: auto-added peer " + p.Name + " at " + p.Addr)
	}
	cfg := s.cfg
	s.mu.Unlock()
	if added && cfg.FederationState != "" {
		if err := saveFederationState(cfg); err != nil {
			log.Printf("federation: saving auto peers: %v", err)
		}
	}
}

func (s *Server) hasPeerLocked(key, addr string) bool {
	for _, p := range s.fed.peers {
		if (key != "" && p.cfg.Key == key) || (addr != "" && (p.cfg.Addr == addr || p.addr == addr)) {
			return true
		}
	}
	return false
}

func (s *Server) peerGossip() {
	for {
		s.gossipOnce()
		time.Sleep(30 * time.Second)
	}
}

// advertisedEndpoint: the hub address this server tells peers in HELLO.
func (s *Server) advertisedEndpoint() string {
	if s.cfg.Advertise != "" {
		return s.cfg.Advertise
	}
	if s.ln != nil {
		return s.Addr().String()
	}
	return ""
}

// parseHelloEndpoint reads the optional u8 len + endpoint after a HELLO's nonce.
func parseHelloEndpoint(p []byte, at int) string {
	if at >= len(p) {
		return ""
	}
	n := int(p[at])
	at++
	if at+n > len(p) {
		return ""
	}
	return string(p[at : at+n])
}

func normalizeEndpoint(endpoint, fromIP string) string {
	host, port, err := net.SplitHostPort(endpoint)
	if err != nil {
		return endpoint
	}
	if host == "" || host == "0.0.0.0" || host == "::" || host == "127.0.0.1" {
		// A local/wildcard advertisement from a remote server: use the address we saw it on.
		host = fromIP
	}
	return net.JoinHostPort(host, port)
}

// autoAddInbound adds a server that authenticated with us and advertised its endpoint. This is
// what lets a single seed build a mesh: the seed allows identities and learns members on connect.
func (s *Server) autoAddInbound(p Peer) {
	if !s.cfg.FederationAuto || p.Addr == "" {
		return
	}
	s.mu.Lock()
	if len(s.fed.peers) >= s.cfg.FederationAutoMax || s.identity.ID == p.Key ||
		s.hasPeerLocked(p.Key, p.Addr) {
		s.mu.Unlock()
		return
	}
	if p.Key != "" && !strings.HasPrefix(p.Key, fedIDPrefix) {
		p.Key = ""
	}
	if p.Key == "" && s.cfg.FederationToken == "" {
		s.mu.Unlock()
		return
	}
	if p.Name == "" {
		p.Name = p.Addr
	}
	if p.Key != "" {
		found := false
		for _, a := range s.cfg.FederationAllow {
			if a == p.Key {
				found = true
			}
		}
		if !found {
			s.cfg.FederationAllow = append(s.cfg.FederationAllow, p.Key)
		}
	} else {
		p.Token = s.cfg.FederationToken
	}
	s.cfg.Federate = append(s.cfg.Federate, p)
	s.fed.peers = append(s.fed.peers, &peerState{cfg: p, name: p.Name, addr: p.Addr})
	s.note("federation: auto-added inbound peer " + p.Name + " at " + p.Addr)
	cfg := s.cfg
	s.mu.Unlock()
	if cfg.FederationState != "" {
		if err := saveFederationState(cfg); err != nil {
			log.Printf("federation: saving auto peer: %v", err)
		}
	}
}
