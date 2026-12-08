// SPDX-License-Identifier: GPL-3.0-only
// Based on the MIT-licensed original hub server, Copyright (c) 2026 Rokk; MIT notice kept in LICENSE-MIT as attribution.

// peer-probe is a standard-library-only example of the MHGF v3 control protocol.
// See docs/FEDERATION.md for the wire format and a local example.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

const (
	magic              = "MHGF"
	fedMax             = 1 << 20
	codeLen            = 8
	netInfo            = 0x480
	codeChars          = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
	tHello3            = 32
	tChallenge3        = 33
	tAuth3             = 34
	tOK                = 35
	tList              = 36
	tFind              = 37
	tHubs3             = 60
	tError             = 20
	defaultControlPort = "39514"
)

func main() {
	peer := flag.String("peer", "", "TLS control address host:port, or well-known base URL")
	peerID := flag.String("peer-id", "", "expected ed25519:<id>; optional independent pin for a well-known URL")
	roomHex := flag.String("room", "", "matchmaking room, 32 hex digits (default: public room)")
	find := flag.String("code", "", "FIND this session code instead of LIST")
	listFlag := flag.Bool("list", false, "LIST the room (the default; -code switches to FIND)")
	name := flag.String("name", "probe", "name shown to the peer")
	timeout := flag.Duration("timeout", 5*time.Second, "network timeout")
	flag.Parse()
	if *peer == "" {
		fmt.Fprintln(os.Stderr, "-peer is required")
		os.Exit(2)
	}

	addr := *peer
	if strings.HasPrefix(addr, "http://") || strings.HasPrefix(addr, "https://") {
		id, endpoint, err := fetchWellKnown(addr, *timeout)
		if err != nil {
			fatal("well-known: %v", err)
		}
		fmt.Printf("well-known: %s at %s\n", id, endpoint)
		if *peerID != "" && *peerID != id {
			fatal("well-known identity %s does not match -peer-id", id)
		}
		addr, *peerID = endpoint, id
	}
	if *peerID == "" {
		fatal("-peer-id is required for a direct control address")
	}
	var room [16]byte
	if *roomHex != "" {
		b, err := hex.DecodeString(strings.TrimPrefix(*roomHex, "0x"))
		if err != nil || len(b) != 16 {
			fatal("-room must be 32 hex digits")
		}
		copy(room[:], b)
	}

	if len(*name) > 255 {
		fatal("-name must fit in 255 UTF-8 bytes")
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		fatal("random: %v", err)
	}
	myID := identityID(pub)
	fmt.Printf("probe identity: %s (ephemeral)\n", myID)

	// MHGF control certificates are self-signed. The protocol authenticates
	// the peer against peerID in CHALLENGE3 before sending LIST or FIND.
	c, err := tls.DialWithDialer(&net.Dialer{Timeout: *timeout}, "tcp", addr, &tls.Config{
		MinVersion:         tls.VersionTLS13,
		InsecureSkipVerify: true,
	})
	if err != nil {
		fatal("dial control %s: %v", addr, err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(*timeout))
	if err := handshakeV3(c, *peerID, myID, priv, pub, *name); err != nil {
		fatal("v3 handshake: %v", err)
	}
	fmt.Println("authenticated: MHGF v3 (Ed25519)")
	c.SetDeadline(time.Now().Add(*timeout))

	if *find != "" && !*listFlag {
		code, ok := normalizeCode(*find)
		if !ok {
			fatal("-code %q: 8 characters of 0-9A-Z", *find)
		}
		if err := writeFrame(c, frame(tFind, code[:])); err != nil {
			fatal("write FIND: %v", err)
		}
	} else {
		req := append(room[:], 0, 0)
		binary.LittleEndian.PutUint16(req[16:], 4)
		if err := writeFrame(c, frame(tList, req)); err != nil {
			fatal("write LIST: %v", err)
		}
	}
	typ, payload, err := readFrame(c)
	if err != nil {
		fatal("read answer: %v", err)
	}
	if typ == tError && len(payload) >= 4 {
		fatal("peer error %d", binary.LittleEndian.Uint32(payload))
	}
	if typ != tHubs3 {
		fatal("unexpected answer type %d", typ)
	}
	hubs, err := parseHubs(payload, time.Now())
	if err != nil {
		fatal("HUBS3: %v", err)
	}
	fmt.Printf("%d hub(s):\n", len(hubs))
	for _, h := range hubs {
		code := ""
		if h.code != [codeLen]byte{} {
			code = " code=" + string(h.code[:])
		}
		origin := ""
		if h.origin != "" {
			origin = " origin=" + h.origin + fmt.Sprintf(" hops=%d", h.hops)
		}
		fmt.Printf("  id=%016x link=%d players=%d session=%x%s%s\n",
			h.id, h.proto, h.info[0x67], h.info[0x10:0x20], code, origin)
	}
}

type hub struct {
	id     uint64
	proto  uint16
	code   [codeLen]byte
	info   [netInfo]byte
	origin string
	hops   uint8
}

func parseHubs(p []byte, now time.Time) ([]hub, error) {
	if len(p) < 4 {
		return nil, fmt.Errorf("short hub count")
	}
	n := binary.LittleEndian.Uint32(p)
	if n > 64 {
		return nil, fmt.Errorf("invalid hub count %d", n)
	}
	p = p[4:]
	var out []hub
	for i := uint32(0); i < n; i++ {
		if len(p) == 0 {
			return nil, fmt.Errorf("missing advertisement %d", i+1)
		}
		originLen := int(p[0])
		const signedFields = 16 + 8 + 2 + codeLen + netInfo + 8
		end := 1 + originLen + ed25519.PublicKeySize + 1 + signedFields
		if len(p) < end+ed25519.SignatureSize {
			return nil, fmt.Errorf("short advertisement %d", i+1)
		}
		origin := p[1 : 1+originLen]
		pub := p[1+originLen : 1+originLen+ed25519.PublicKeySize]
		fields := p[end-signedFields : end]
		issued := int64(binary.LittleEndian.Uint64(fields[len(fields)-8:]))
		if issued < now.Add(-5*time.Minute).Unix() || issued > now.Add(5*time.Minute).Unix() {
			return nil, fmt.Errorf("stale or future advertisement %d", i+1)
		}
		if identityID(pub) != string(origin) || !ed25519.Verify(pub,
			match([]byte("MHGU federation hub ad v3"), origin, pub, fields),
			p[end:end+ed25519.SignatureSize]) {
			return nil, fmt.Errorf("invalid advertisement signature %d", i+1)
		}
		h := hub{origin: string(origin), hops: p[end-signedFields-1]}
		h.id = binary.LittleEndian.Uint64(fields[16:])
		h.proto = binary.LittleEndian.Uint16(fields[24:])
		copy(h.code[:], fields[26:26+codeLen])
		copy(h.info[:], fields[26+codeLen:26+codeLen+netInfo])
		out = append(out, h)
		p = p[end+ed25519.SignatureSize:]
	}
	if len(p) != 0 {
		return nil, fmt.Errorf("unexpected trailing advertisement bytes")
	}
	return out, nil
}

func handshakeV3(c net.Conn, peerID, myID string, priv ed25519.PrivateKey, pub ed25519.PublicKey, name string) error {
	client := make([]byte, 16)
	if _, err := rand.Read(client); err != nil {
		return err
	}
	hello := []byte(magic)
	hello = binary.LittleEndian.AppendUint16(hello, 3)
	hello = append(hello, byte(len(myID)))
	hello = append(hello, myID...)
	hello = append(hello, pub...)
	hello = append(hello, byte(len(name)))
	hello = append(hello, name...)
	hello = append(hello, client...)
	if err := writeFrame(c, frame(tHello3, hello)); err != nil {
		return err
	}
	t, p, err := readFrame(c)
	if err != nil {
		return err
	}
	if t == tError && len(p) >= 4 {
		return fmt.Errorf("peer error %d", binary.LittleEndian.Uint32(p))
	}
	if t != tChallenge3 || len(p) < 1+32+16+64 {
		return fmt.Errorf("not a CHALLENGE3")
	}
	il := int(p[0])
	if len(p) != 1+il+32+16+64 {
		return fmt.Errorf("invalid CHALLENGE3 length")
	}
	bID := string(p[1 : 1+il])
	bPub := p[1+il : 1+il+32]
	bNonce := p[1+il+32 : 1+il+32+16]
	sigB := p[1+il+32+16:]
	if identityID(bPub) != bID || (peerID != "" && bID != peerID) {
		return fmt.Errorf("peer identity mismatch (got %s)", bID)
	}
	parts := match([]byte("MHGU federation auth v3"), bPub, pub, client, bNonce, []byte(bID), []byte(myID))
	if !ed25519.Verify(ed25519.PublicKey(bPub), parts, sigB) {
		return fmt.Errorf("peer signature invalid")
	}
	if err := writeFrame(c, frame(tAuth3, ed25519.Sign(priv, parts))); err != nil {
		return err
	}
	t, p, err = readFrame(c)
	if err != nil {
		return err
	}
	if t == tError && len(p) >= 4 {
		return fmt.Errorf("peer error %d", binary.LittleEndian.Uint32(p))
	}
	if t != tOK {
		return fmt.Errorf("not OK")
	}
	return nil
}

func identityID(pub []byte) string {
	d := sha256.Sum256(pub)
	b := []byte("ed25519:")
	for i := 0; i < 16; i++ {
		b = append(b, codeChars[d[i]%32])
	}
	return string(b)
}

func normalizeCode(s string) ([codeLen]byte, bool) {
	var out [codeLen]byte
	n := 0
	for _, r := range strings.ToUpper(s) {
		if r == ' ' || r == '-' {
			continue
		}
		if r == 'O' {
			r = '0'
		}
		if r == 'I' || r == 'L' {
			r = '1'
		}
		if n == codeLen || !strings.ContainsRune(codeChars, r) {
			return out, false
		}
		out[n] = byte(r)
		n++
	}
	return out, n == codeLen
}

func fetchWellKnown(url string, timeout time.Duration) (string, string, error) {
	client := &http.Client{Timeout: timeout}
	resp, err := client.Get(strings.TrimRight(url, "/") + "/.well-known/mhgu-federation")
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", "", fmt.Errorf("HTTP %s", resp.Status)
	}
	var doc struct {
		ServerID        string `json:"server_id"`
		Endpoint        string `json:"endpoint"`
		ControlEndpoint string `json:"control_endpoint"`
		Keys            []struct {
			PublicKey string `json:"public_key"`
		} `json:"keys"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&doc); err != nil {
		return "", "", err
	}
	if doc.ServerID == "" || (doc.Endpoint == "" && doc.ControlEndpoint == "") || len(doc.Keys) == 0 {
		return "", "", fmt.Errorf("server_id, endpoint or key missing")
	}
	pub, err := hex.DecodeString(doc.Keys[0].PublicKey)
	if err != nil || len(pub) != 32 {
		return "", "", fmt.Errorf("public_key is not 32 bytes of hex")
	}
	if identityID(pub) != doc.ServerID {
		return "", "", fmt.Errorf("public_key does not match server_id")
	}
	control := doc.ControlEndpoint
	if control == "" {
		host, _, err := net.SplitHostPort(doc.Endpoint)
		if err != nil {
			return "", "", fmt.Errorf("invalid game endpoint: %w", err)
		}
		control = net.JoinHostPort(host, defaultControlPort)
	}
	return doc.ServerID, control, nil
}

func frame(t byte, payload ...[]byte) []byte {
	n := 1
	for _, p := range payload {
		n += len(p)
	}
	b := make([]byte, 4, 4+n)
	binary.LittleEndian.PutUint32(b, uint32(n))
	b = append(b, t)
	for _, p := range payload {
		b = append(b, p...)
	}
	return b
}

func writeFrame(c net.Conn, b []byte) error {
	_, err := c.Write(b)
	return err
}

func readFrame(c net.Conn) (byte, []byte, error) {
	var h [4]byte
	if _, err := io.ReadFull(c, h[:]); err != nil {
		return 0, nil, err
	}
	n := binary.LittleEndian.Uint32(h[:])
	if n < 1 || n > fedMax {
		return 0, nil, fmt.Errorf("bad frame size %d", n)
	}
	p := make([]byte, n)
	if _, err := io.ReadFull(c, p); err != nil {
		return 0, nil, err
	}
	return p[0], p[1:], nil
}

func match(parts ...[]byte) []byte {
	var b []byte
	for _, p := range parts {
		b = append(b, p...)
	}
	return b
}

func fatal(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	os.Exit(1)
}
