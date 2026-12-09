// SPDX-License-Identifier: GPL-3.0-only
// Based on the MIT-licensed original hub server, Copyright (c) 2026 Rokk; MIT notice kept in LICENSE-MIT as attribution.

// MHGF v3: TLS 1.3 control plane, HELLO3, origin-signed hub advertisements and signed peer
// introductions. See docs/FEDERATION-V3.md.
//
// The game port stays plaintext. v3 joins still run HELLO3 on it; everything else (LIST, FIND,
// presence, UDP punch negotiation, peer gossip) uses the TLS control listener on -control-addr.
// Identity remains the Ed25519 key from HELLO3/CHALLENGE3/AUTH3: TLS only hides the control data.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"log"
	"math/big"
	"net"
	"strings"
	"time"
)

const (
	fedVersion3        = 3
	fedAuth3Salt       = "MHGU federation auth v3"
	fedHubAdSalt       = "MHGU federation hub ad v3"
	fedPeerAdSalt      = "MHGU federation peer ad v3"
	fedAdWindow        = 5 * time.Minute
	defaultControlPort = 39514
	// Frames shared with v2 values: on a v3 connection type 32/33/34 are HELLO3/CHALLENGE3/AUTH3
	// (v1 used the same numbers and is now refused by version).
	tFedHello3     = 32
	tFedChallenge3 = 33
	tFedAuth3      = 34
	tFedHubs3      = 60
	tFedHubsExt3   = 61
	tFedPeers3     = 62
	tFedPeers3Sig  = 63
)

// ---- TLS control plane -----------------------------------------------------

// newControlTLS builds the self-signed control certificate from the server's Ed25519 identity.
// The certificate is not a trust anchor: clients skip verification, and HELLO3 proves the peer.
func (s *Server) newControlTLS() error {
	cert, err := selfSignedCert(s.identity)
	if err != nil {
		return err
	}
	s.tlsServer = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}
	s.tlsClient = &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13}
	return nil
}

func selfSignedCert(id *Identity) (tls.Certificate, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: id.ID},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	priv := ed25519.PrivateKey(id.priv)
	pub := ed25519.PublicKey(id.Public[:])
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}, nil
}

// controlAddr is the address peers should use for this server's TLS control port ("" = disabled).
func (s *Server) controlAddr() string {
	if s.controlLn == nil {
		return ""
	}
	return s.controlLn.Addr().String()
}

// advertisedControlEndpoint derives the public control address from -advertise: same host, the
// control listener's port. Without -advertise the listener address is used (tests, local use).
func (s *Server) advertisedControlEndpoint() string {
	if s.controlLn == nil {
		return ""
	}
	port := s.controlLn.Addr().(*net.TCPAddr).Port
	if s.cfg.Advertise == "" {
		host := s.controlLn.Addr().(*net.TCPAddr).IP.String()
		if host == "" || host == "::" || host == "0.0.0.0" {
			host = "127.0.0.1"
		}
		return net.JoinHostPort(host, fmt.Sprint(port))
	}
	host, _, err := net.SplitHostPort(s.cfg.Advertise)
	if err != nil || host == "" {
		return net.JoinHostPort("127.0.0.1", fmt.Sprint(port))
	}
	return net.JoinHostPort(host, fmt.Sprint(port))
}

func (s *Server) serveControl() {
	for {
		c, err := s.controlLn.AcceptTCP()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(50 * time.Millisecond)
			continue
		}
		go s.handleControl(c)
	}
}

// handleControl accepts only MHGF v3: TLS first, then a HELLO3 frame. A v2 hello on this port is
// refused with ERR_VERSION; the game port is the v2 fallback.
func (s *Server) handleControl(c *net.TCPConn) {
	ip := c.RemoteAddr().(*net.TCPAddr).IP.String()
	if !s.admit(ip) {
		c.Close()
		return
	}
	defer s.release(ip)
	defer c.Close()
	c.SetNoDelay(true)
	c.SetKeepAlive(true)
	c.SetKeepAlivePeriod(30 * time.Second)
	tc := tls.Server(c, s.tlsServer)
	tc.SetDeadline(time.Now().Add(s.cfg.HandshakeTime))
	if err := tc.Handshake(); err != nil {
		return
	}
	tc.SetDeadline(time.Now().Add(s.cfg.HandshakeTime))
	t, p, err := readFrame(tc, fedMaxFrame)
	if err != nil {
		return
	}
	if t != tFedHello3 || len(p) < 6 || string(p[:4]) != fedMagic {
		sendError(tc, errVersion)
		return
	}
	if binaryLE16(p[4:]) != fedVersion3 {
		sendError(tc, errVersion)
		return
	}
	s.servePeerIdentity(tc, ip, p, fedVersion3, true)
}

// dialControl opens the peer's TLS control port.
func (s *Server) dialControl(p *peerState, timeout time.Duration) (net.Conn, error) {
	addr, err := resolvePeer(peerControlAddr(p), defaultControlPort)
	if err != nil {
		return nil, err
	}
	d := net.Dialer{Timeout: timeout}
	raw, err := d.Dial("tcp", addr)
	if err != nil {
		return nil, err
	}
	if tc, ok := raw.(*net.TCPConn); ok {
		tc.SetNoDelay(true) // a small TLS record must not wait for a delayed ACK
		tc.SetKeepAlive(true)
		tc.SetKeepAlivePeriod(30 * time.Second)
	}
	c := tls.Client(raw, s.tlsClient)
	c.SetDeadline(time.Now().Add(timeout))
	if err := c.Handshake(); err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}

// peerControlAddr: explicit control endpoint, else the game host with the default control port.
func peerControlAddr(p *peerState) string {
	if p.control != "" {
		return p.control
	}
	addr := p.addr
	if addr == "" {
		addr = p.cfg.Addr
	}
	if host, _, err := net.SplitHostPort(addr); err == nil {
		return net.JoinHostPort(host, fmt.Sprint(defaultControlPort))
	}
	return ""
}

// ---- v3 handshake ----------------------------------------------------------

type helloInfo struct {
	id       string
	pub      [32]byte
	name     string
	nonce    []byte
	endpoint string
	control  string
}

func parseHello(p []byte, version int) (helloInfo, error) {
	var h helloInfo
	if len(p) < 4+2+1+32+1+fedNonce || string(p[:4]) != fedMagic {
		return h, errors.New("not a federation hello")
	}
	if int(binaryLE16(p[4:])) != version {
		return h, errors.New("federation version mismatch")
	}
	at := 6
	il := int(p[at])
	at++
	if len(p) < at+il+32+1+fedNonce {
		return h, errors.New("short federation hello")
	}
	h.id = string(p[at : at+il])
	at += il
	copy(h.pub[:], p[at:at+32])
	at += 32
	nl := int(p[at])
	at++
	if len(p) < at+nl+fedNonce {
		return h, errors.New("short federation hello")
	}
	h.name = string(p[at : at+nl])
	at += nl
	h.nonce = p[at : at+fedNonce]
	at += fedNonce
	if at < len(p) {
		n := int(p[at])
		at++
		if at+n > len(p) {
			return h, errors.New("short federation endpoint")
		}
		h.endpoint = string(p[at : at+n])
		at += n
	}
	if version >= fedVersion3 && at < len(p) {
		n := int(p[at])
		at++
		if at+n > len(p) {
			return h, errors.New("short federation control endpoint")
		}
		h.control = string(p[at : at+n])
	}
	return h, nil
}

func auth3Parts(bPub, aPub, aNonce, bNonce []byte, bID, aID string) [][]byte {
	return [][]byte{[]byte(fedAuth3Salt), bPub, aPub, aNonce, bNonce, []byte(bID), []byte(aID)}
}

func helloPayload(id *Identity, name string, client []byte, endpoint, control string) []byte {
	nb := []byte(name)
	if len(nb) > 64 {
		nb = nb[:64]
	}
	b := []byte(fedMagic)
	b = append(b, 0, 0)
	b[4], b[5] = byte(fedVersion3), 0
	b = append(b, byte(len(id.ID)))
	b = append(b, id.ID...)
	b = append(b, id.Public[:]...)
	b = append(b, byte(len(nb)))
	b = append(b, nb...)
	b = append(b, client...)
	b = append(b, byte(len(endpoint)))
	b = append(b, endpoint...)
	b = append(b, byte(len(control)))
	b = append(b, control...)
	return b
}

func binaryLE16(b []byte) uint16 { return uint16(b[0]) | uint16(b[1])<<8 }

// handshakeV3 proves the peer's identity over an established TLS or plaintext connection.
func (s *Server) handshakeV3(c net.Conn, p *peerState, timeout time.Duration) error {
	me := s.identity
	client := nonce()
	hello := helloPayload(me, s.cfg.FederationName, client, s.advertisedEndpoint(), s.advertisedControlEndpoint())
	if err := writeFrame(c, frame(tFedHello3, hello)); err != nil {
		return err
	}
	t, payload, err := readFrame(c, fedMaxFrame)
	if err != nil {
		return err
	}
	if t == tError && len(payload) >= 4 {
		return remoteCode(binaryLE32(payload))
	}
	if t != tFedChallenge3 || len(payload) < 1+32+fedNonce+64 {
		return errors.New("not a v3 identity challenge")
	}
	il := int(payload[0])
	if len(payload) < 1+il+32+fedNonce+64 {
		return errors.New("short v3 identity challenge")
	}
	bID := string(payload[1 : 1+il])
	var bPub [32]byte
	copy(bPub[:], payload[1+il:1+il+32])
	bNonce := payload[1+il+32 : 1+il+32+fedNonce]
	sigB := payload[1+il+32+fedNonce : 1+il+32+fedNonce+64]
	if identityID(bPub) != bID {
		return errors.New("the peer's v3 identity does not match its key")
	}
	if p.cfg.Key != "" && p.cfg.Key != bID {
		return errors.New("the peer's identity is not the one expected")
	}
	parts := auth3Parts(bPub[:], me.Public[:], client, bNonce, bID, me.ID)
	if !verifyParts(bPub, sigB, parts...) {
		return errors.New("the peer's v3 identity signature is invalid")
	}
	if err := writeFrame(c, frame(tFedAuth3, me.sign(parts...))); err != nil {
		return err
	}
	t, payload, err = readFrame(c, fedMaxFrame)
	if err != nil {
		return err
	}
	if t == tError && len(payload) >= 4 {
		return remoteCode(binaryLE32(payload))
	}
	if t != tFedOK {
		return errors.New("federation v3 identity refused")
	}
	s.rememberPeer(bID, bPub, fedVersion3)
	return nil
}

// handshakeV2 is the existing plaintext Ed25519 handshake, kept for -federation-min-version 2.
func (s *Server) handshakeV2(c net.Conn, p *peerState, timeout time.Duration) error {
	me := s.identity
	client := nonce()
	name := []byte(s.cfg.FederationName)
	if len(name) > 64 {
		name = name[:64]
	}
	hello := []byte(fedMagic)
	hello = append(hello, fedVersion2, 0)
	hello[4], hello[5] = byte(fedVersion2), 0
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
		return remoteCode(binaryLE32(payload))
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
	if identityID(bPub) != bID || (p.cfg.Key != "" && p.cfg.Key != bID) {
		return errors.New("the peer's identity is not the one expected")
	}
	parts := auth2Parts(bPub[:], me.Public[:], client, bNonce, bID, me.ID)
	if !verifyParts(bPub, sigB, parts...) {
		return errors.New("the peer's identity signature is invalid")
	}
	if err := writeFrame(c, frame(tFedAuth2, me.sign(parts...))); err != nil {
		return err
	}
	t, payload, err = readFrame(c, fedMaxFrame)
	if err != nil {
		return err
	}
	if t == tError && len(payload) >= 4 {
		return remoteCode(binaryLE32(payload))
	}
	if t != tFedOK {
		return errors.New("federation identity refused")
	}
	s.rememberPeer(bID, bPub, fedVersion2)
	return nil
}

// openFed opens a connection to a peer and authenticates it, preferring v3. It tries the TLS
// control port, then HELLO3 on the game port; only with -federation-min-version 2 does it fall
// back to a plaintext HELLO2. Returns the negotiated version.
func (s *Server) openFed(p *peerState, timeout time.Duration, control bool) (net.Conn, int, error) {
	var lastErr error
	v3 := s.cfg.ControlAddr != "" && s.cfg.FederationMinVersion <= fedVersion3
	if v3 && control && (p.conn == nil || time.Now().UnixNano() >= p.conn.noControl.Load()) {
		dial := timeout
		if dial > controlDial {
			dial = controlDial // a closed control port must not cost the full query timeout
		}
		if c, err := s.dialControl(p, dial); err == nil {
			c.SetDeadline(time.Now().Add(timeout))
			if err := s.handshakeV3(c, p, timeout); err == nil {
				c.SetDeadline(time.Time{})
				s.setPeerVersion(p, fedVersion3)
				return c, fedVersion3, nil
			} else {
				lastErr = err
				c.Close()
			}
		} else {
			lastErr = err
			if p.conn != nil {
				p.conn.noControl.Store(time.Now().Add(controlRetry).UnixNano())
			}
		}
	}
	// The game port accepts HELLO3 even when no control port is reachable.
	if v3 {
		if c, err := dialPeer(p, timeout); err == nil {
			if err := s.handshakeV3(c, p, timeout); err == nil {
				c.SetDeadline(time.Time{})
				s.setPeerVersion(p, fedVersion3)
				return c, fedVersion3, nil
			} else {
				lastErr = err
				c.Close()
			}
		} else {
			lastErr = err
		}
	}
	if s.cfg.FederationMinVersion <= fedVersion2 && p.cfg.Key != "" {
		if c, err := dialPeer(p, timeout); err == nil {
			if err := s.handshakeV2(c, p, timeout); err == nil {
				c.SetDeadline(time.Time{})
				s.setPeerVersion(p, fedVersion2)
				return c, fedVersion2, nil
			} else {
				lastErr = err
				c.Close()
			}
		} else {
			lastErr = err
		}
	}
	if lastErr == nil {
		lastErr = errors.New("no federation version accepted")
	}
	return nil, 0, lastErr
}

// ---- signed hub advertisements ---------------------------------------------

func hubAdParts(origin string, pub [32]byte, room [16]byte, id uint64, proto uint16, code [codeLen]byte, info [netInfoSize]byte, issued uint64) [][]byte {
	idb := make([]byte, 8)
	for i := 0; i < 8; i++ {
		idb[i] = byte(id >> (8 * i))
	}
	pb := []byte{byte(proto), byte(proto >> 8)}
	ib := make([]byte, 8)
	for i := 0; i < 8; i++ {
		ib[i] = byte(issued >> (8 * i))
	}
	return [][]byte{[]byte(fedHubAdSalt), []byte(origin), pub[:], room[:], idb, pb, code[:], info[:], ib}
}

// signHubAds signs a server's own hubs. Hops are 0 for local ads and never part of the signature.
func (s *Server) signHubAds(hubs []remoteHub) []remoteHub {
	issued := uint64(time.Now().Unix())
	for i := range hubs {
		h := &hubs[i]
		h.origin = s.identity.ID
		h.originPub = s.identity.Public
		h.issuedAt = issued
		h.signed = true
		h.sig = [64]byte{}
		copy(h.sig[:], s.identity.sign(hubAdParts(h.origin, h.originPub, h.room, h.id, h.proto, h.code, h.info, issued)...))
	}
	return hubs
}

func verifyHubAd(h remoteHub) bool {
	if !h.signed || identityID(h.originPub) != h.origin {
		return false
	}
	now := time.Now().Unix()
	if h.issuedAt > uint64(now)+uint64(fedAdWindow.Seconds()) || uint64(now) > h.issuedAt && uint64(now)-h.issuedAt > uint64(fedAdWindow.Seconds()) {
		return false
	}
	if !infoOK(h.info[:]) {
		return false
	}
	if h.code != [codeLen]byte{} && !codeOK(h.code[:]) {
		return false
	}
	return verifyParts(h.originPub, h.sig[:], hubAdParts(h.origin, h.originPub, h.room, h.id, h.proto, h.code, h.info, h.issuedAt)...)
}

func encodeHubs3(hubs []remoteHub) []byte {
	// Only origin-signed ads can travel on a v3 connection. Unsigned (v2-origin) hubs stay visible
	// to this server's own players but are not forwarded to v3 peers.
	signed := hubs[:0:0]
	for _, h := range hubs {
		if h.signed {
			signed = append(signed, h)
		}
	}
	n := min(len(signed), fedHubsMax)
	out := make([]byte, 4)
	out[0], out[1], out[2], out[3] = byte(n), byte(n>>8), byte(n>>16), byte(n>>24)
	for i := 0; i < n; i++ {
		h := &signed[i]
		ob := []byte(h.origin)
		if len(ob) > 255 {
			ob = ob[:255]
		}
		out = append(out, byte(len(ob)))
		out = append(out, ob...)
		out = append(out, h.originPub[:]...)
		out = append(out, h.hops)
		out = append(out, h.room[:]...)
		out = binaryAppendU64(out, h.id)
		out = append(out, byte(h.proto), byte(h.proto>>8))
		out = append(out, h.code[:]...)
		out = append(out, h.info[:]...)
		out = binaryAppendU64(out, h.issuedAt)
		out = append(out, h.sig[:]...)
	}
	return out
}

func hubAnswer(version int, hubs []remoteHub) (byte, []byte) {
	if version >= fedVersion3 {
		return tFedHubs3, encodeHubs3(hubs)
	}
	return tFedHubs, encodeHubs(hubs)
}

func hubExtAnswer(version int, hubs []remoteHub) (byte, []byte) {
	if version >= fedVersion3 {
		return tFedHubsExt3, encodeHubs3(hubs)
	}
	return tFedHubsExt, encodeHubsExt(hubs)
}

func decodeHubAnswer(version int, t byte, payload []byte) ([]remoteHub, error) {
	if version >= fedVersion3 {
		if t != tFedHubs3 {
			return nil, errors.New("not a signed hubs answer")
		}
		return parseHubs3(payload), nil
	}
	if t != tFedHubs {
		return nil, errors.New("not a federation hubs answer")
	}
	return parseHubs(payload), nil
}

func decodeHubExtAnswer(version int, t byte, payload []byte) ([]remoteHub, error) {
	if version >= fedVersion3 {
		if t != tFedHubsExt3 {
			return nil, errors.New("not a signed extended hubs answer")
		}
		return parseHubs3(payload), nil
	}
	if t != tFedHubsExt {
		return nil, errors.New("not an extended hubs answer")
	}
	return parseHubsExt(payload), nil
}

func decodeHubAd(p []byte) (remoteHub, int, bool) {
	var h remoteHub
	if len(p) < 1 {
		return h, 0, false
	}
	at := 0
	ol := int(p[at])
	at++
	const tail = 32 + 1 + 16 + 8 + 2 + codeLen + netInfoSize + 8 + 64
	if at+ol+tail > len(p) {
		return h, 0, false
	}
	h.origin = string(p[at : at+ol])
	at += ol
	copy(h.originPub[:], p[at:at+32])
	at += 32
	h.hops = p[at]
	at++
	copy(h.room[:], p[at:at+16])
	at += 16
	h.id = binaryLE64(p[at:])
	at += 8
	h.proto = binaryLE16(p[at:])
	at += 2
	copy(h.code[:], p[at:at+codeLen])
	at += codeLen
	copy(h.info[:], p[at:at+netInfoSize])
	at += netInfoSize
	h.issuedAt = binaryLE64(p[at:])
	at += 8
	copy(h.sig[:], p[at:at+64])
	at += 64
	h.signed = true
	return h, at, true
}

// parseHubs3 decodes and verifies a HUBS3/HUBS_EXT3 payload. An invalid or tampered ad ends the
// list: the rest cannot be trusted because we no longer know where the next entry begins.
func parseHubs3(p []byte) []remoteHub {
	if len(p) < 4 {
		return nil
	}
	n := int(binaryLE32(p))
	if n > fedHubsMax {
		n = fedHubsMax
	}
	at := 4
	var out []remoteHub
	for i := 0; i < n; i++ {
		h, used, ok := decodeHubAd(p[at:])
		if !ok || !verifyHubAd(h) {
			break
		}
		at += used
		out = append(out, h)
	}
	return out
}

// ---- signed peer introductions (PEERS3 / PEERS3_SIG) -----------------------

type peerAd struct {
	id       string
	pub      [32]byte
	addr     string
	control  string
	name     string
	issuedAt uint64
}

func encodePeerAds(ads []peerAd) []byte {
	n := min(len(ads), 256)
	out := make([]byte, 4)
	out[0], out[1], out[2], out[3] = byte(n), byte(n>>8), byte(n>>16), byte(n>>24)
	for i := 0; i < n; i++ {
		a := &ads[i]
		fields := [][]byte{[]byte(a.id), a.pub[:], []byte(a.addr), []byte(a.control), []byte(a.name)}
		for _, f := range fields {
			if len(f) > 255 {
				f = f[:255]
			}
			out = append(out, byte(len(f)))
			out = append(out, f...)
		}
		out = binaryAppendU64(out, a.issuedAt)
	}
	return out
}

func parsePeerAds(p []byte) ([]peerAd, bool) {
	if len(p) < 4 {
		return nil, false
	}
	n := int(binaryLE32(p))
	if n > 1024 {
		return nil, false
	}
	at := 4
	var out []peerAd
	for i := 0; i < n; i++ {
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
			return nil, false
		}
		pk, ok := read()
		if !ok || len(pk) != 32 {
			return nil, false
		}
		addr, ok := read()
		if !ok {
			return nil, false
		}
		control, ok := read()
		if !ok {
			return nil, false
		}
		name, ok := read()
		if !ok || at+8 > len(p) {
			return nil, false
		}
		var a peerAd
		a.id, a.addr, a.control, a.name = string(id), string(addr), string(control), string(name)
		copy(a.pub[:], pk)
		a.issuedAt = binaryLE64(p[at:])
		at += 8
		out = append(out, a)
	}
	return out, true
}

func peerAdParts(id string, pub [32]byte, issued uint64, payload []byte) [][]byte {
	ib := make([]byte, 8)
	for i := 0; i < 8; i++ {
		ib[i] = byte(issued >> (8 * i))
	}
	return [][]byte{[]byte(fedPeerAdSalt), []byte(id), pub[:], ib, payload}
}

// signedPeerList encodes our known peers and signs the whole PEERS3 payload (PEERS3_SIG).
func (s *Server) signedPeerList(except string) []byte {
	now := uint64(time.Now().Unix())
	var ads []peerAd
	s.mu.Lock()
	for _, p := range s.fed.peers {
		if p.cfg.Key == "" || !p.havePub {
			continue
		}
		if except != "" && (p.cfg.Key == except || p.name == except) {
			continue
		}
		addr := p.addr
		if addr == "" {
			addr = p.cfg.Addr
		}
		if addr == "" {
			continue
		}
		control := p.control
		if control == "" {
			control = p.cfg.Control
		}
		ads = append(ads, peerAd{id: p.cfg.Key, pub: p.public, addr: addr, control: control, name: p.name, issuedAt: now})
	}
	s.mu.Unlock()
	payload := encodePeerAds(ads)
	id := s.identity.ID
	pub := s.identity.Public
	sig := s.identity.sign(peerAdParts(id, pub, now, payload)...)
	out := []byte{byte(len(id))}
	out = append(out, id...)
	out = append(out, pub[:]...)
	out = binaryAppendU64(out, now)
	out = append(out, payload...)
	out = append(out, sig...)
	return out
}

// parsePeersSigned verifies PEERS3_SIG and returns the signer id and introductions.
func parsePeersSigned(p []byte) (string, []peerAd, error) {
	if len(p) < 1+32+8+64 {
		return "", nil, errors.New("short signed peer list")
	}
	il := int(p[0])
	if len(p) < 1+il+32+8+64 {
		return "", nil, errors.New("short signed peer list")
	}
	id := string(p[1 : 1+il])
	var pub [32]byte
	copy(pub[:], p[1+il:1+il+32])
	issued := binaryLE64(p[1+il+32:])
	rest := p[1+il+32+8:]
	payload := rest[:len(rest)-64]
	sig := rest[len(rest)-64:]
	if identityID(pub) != id {
		return "", nil, errors.New("peer list signer does not match its key")
	}
	now := uint64(time.Now().Unix())
	window := uint64(fedAdWindow.Seconds())
	if issued > now+window || (now > issued && now-issued > window) {
		return "", nil, errors.New("stale peer list")
	}
	if !verifyParts(pub, sig, peerAdParts(id, pub, issued, payload)...) {
		return "", nil, errors.New("peer list signature is invalid")
	}
	ads, ok := parsePeerAds(payload)
	if !ok {
		return "", nil, errors.New("malformed peer list")
	}
	for _, a := range ads {
		if identityID(a.pub) != a.id {
			return "", nil, errors.New("peer introduction id does not match its key")
		}
	}
	return id, ads, nil
}

// ---- small byte helpers ----------------------------------------------------

func binaryLE32(b []byte) uint32 {
	return uint32(b[0]) | uint32(b[1])<<8 | uint32(b[2])<<16 | uint32(b[3])<<24
}
func binaryLE64(b []byte) uint64 {
	var v uint64
	for i := 0; i < 8; i++ {
		v |= uint64(b[i]) << (8 * i)
	}
	return v
}
func binaryAppendU64(b []byte, v uint64) []byte {
	for i := 0; i < 8; i++ {
		b = append(b, byte(v>>(8*i)))
	}
	return b
}

// ---- peer identity bookkeeping --------------------------------------------

func (s *Server) rememberPeer(id string, pub [32]byte, version int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, p := range s.fed.peers {
		if p.cfg.Key == id {
			p.public, p.havePub = pub, true
			if version > p.version {
				p.version = version
			}
			p.degraded = p.version == fedVersion2
			return
		}
	}
}

func (s *Server) setPeerVersion(p *peerState, version int) {
	s.setPeerVersionID(p.cfg.Key, version)
	p.version = version
	p.degraded = version == fedVersion2
}

// setPeerVersionID records the negotiated version on a (usually configured) peer and logs a change.
func (s *Server) setPeerVersionID(id string, version int) {
	if id == "" {
		return
	}
	changed := false
	name := id
	s.mu.Lock()
	for _, q := range s.fed.peers {
		if q.cfg.Key == id {
			changed = q.version != version
			q.version = version
			q.degraded = version == fedVersion2
			name = q.name
		}
	}
	s.mu.Unlock()
	if changed {
		if version == fedVersion2 {
			s.note("federation: " + name + " uses MHGF v2 (degraded: plaintext control)")
		} else {
			s.note("federation: " + name + " uses MHGF v3")
		}
	}
}

// learnPeerIdentity records what HELLO3 told us about a configured peer. Auto-added peers go
// through autoAddInbound so the approval state can be saved.
func (s *Server) learnPeerIdentity(id string, pub [32]byte, name, endpoint, control, fromIP string) {
	if endpoint != "" {
		endpoint = normalizeEndpoint(endpoint, fromIP)
	}
	if control != "" {
		control = normalizeEndpoint(control, fromIP)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, p := range s.fed.peers {
		if p.cfg.Key != id {
			continue
		}
		p.public, p.havePub = pub, true
		if p.addr == "" {
			p.addr = endpoint
		}
		if p.control == "" {
			p.control = control
		}
		if p.name == "" || strings.HasPrefix(p.name, "http") {
			p.name = name
		}
		return
	}
}

// peerVersionSummary is used by /api/hubs and the admin page.
func (s *Server) versionSummary() (int, int) {
	minv := s.cfg.FederationMinVersion
	maxv := fedVersion2
	if s.controlLn != nil && minv <= fedVersion3 {
		maxv = fedVersion3
	}
	return maxv, minv
}

func (s *Server) controlLogLine() string {
	if s.controlLn == nil {
		return "disabled (v2 only)"
	}
	return s.controlAddr() + " (TLS 1.3)"
}

// logVersion logs the negotiated transport for a peer once per connection attempt.
func (s *Server) logVersion(p *peerState, version int, control bool) {
	if s.cfg.Verbose {
		where := "game port"
		if control {
			where = "control"
		}
		log.Printf("federation: %s via MHGF v%d (%s)", p.name, version, where)
	}
}

// fedVersionMax is the newest MHGF version this server will negotiate.
func (s *Server) fedVersionMax() int {
	if s.controlLn != nil && s.cfg.FederationMinVersion <= fedVersion3 {
		return fedVersion3
	}
	return fedVersion2
}
