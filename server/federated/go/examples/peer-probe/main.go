// peer-probe is a small, dependency-free example of the MHGF federation protocol.
//
// It performs the v2 Ed25519 handshake (or v1 shared-token handshake), sends LIST or FIND,
// and prints the hubs a peer answers with. It is deliberately separate from the server code:
// a third-party implementation only needs the wire formats in docs/FEDERATION.md.
//
//	go run ./examples/peer-probe -peer http://127.0.0.1:39511 -list
//	go run ./examples/peer-probe -peer 127.0.0.1:39510 -peer-id ed25519:... -list
//	go run ./examples/peer-probe -peer 127.0.0.1:39510 -token secret -code ABCD-EFGH
package main

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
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
	magic      = "MHGF"
	fedMax     = 1 << 20
	codeLen    = 8
	netInfo    = 0x480
	codeChars  = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
	tHello     = 32
	tChallenge = 33
	tAuth      = 34
	tOK        = 35
	tList      = 36
	tFind      = 37
	tHubs      = 39
	tHello2    = 40
	tChal2     = 41
	tAuth2     = 42
	tHubsExt   = 46
	tError     = 20
)

func main() {
	peer := flag.String("peer", "", "peer hub server: host:port, or http://host:port for well-known")
	token := flag.String("token", "", "v1 shared token (omit for Ed25519 v2)")
	peerID := flag.String("peer-id", "", "expected ed25519:<id> (v2; learned from well-known when using -peer http://...)")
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
	if strings.HasPrefix(addr, "http://") {
		id, endpoint, err := fetchWellKnown(addr, *timeout)
		if err != nil {
			fatal("well-known: %v", err)
		}
		fmt.Printf("well-known: %s at %s\n", id, endpoint)
		addr, *peerID = endpoint, id
	}
	var room [16]byte
	if *roomHex != "" {
		b, err := hex.DecodeString(strings.TrimPrefix(*roomHex, "0x"))
		if err != nil || len(b) != 16 {
			fatal("-room must be 32 hex digits")
		}
		copy(room[:], b)
	}

	// The probe has an ephemeral identity. With v2 the peer must allow it (or '*'):
	// add the printed id to the peer's -federation-allow to try it.
	seed := make([]byte, 32)
	if _, err := rand.Read(seed); err != nil {
		fatal("random: %v", err)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	myID := identityID(pub)
	fmt.Printf("probe identity: %s (add it to the peer's -federation-allow)\n", myID)

	c, err := net.DialTimeout("tcp", addr, *timeout)
	if err != nil {
		fatal("dial %s: %v", addr, err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(*timeout))
	if *peerID != "" {
		if err := handshakeV2(c, *peerID, myID, priv, pub, *name); err != nil {
			fatal("v2 handshake: %v", err)
		}
		fmt.Println("authenticated: MHGF v2 (Ed25519)")
	} else {
		if *token == "" {
			fatal("neither -token nor a peer id: use -token for v1, or -peer http://... / -peer-id for v2")
		}
		if err := handshakeV1(c, *token, *name); err != nil {
			fatal("v1 handshake: %v", err)
		}
		fmt.Println("authenticated: MHGF v1 (shared token)")
	}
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
	if typ != tHubs && typ != tHubsExt {
		fatal("unexpected answer type %d", typ)
	}
	hubs := parseHubs(payload, typ == tHubsExt)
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

func parseHubs(p []byte, ext bool) []hub {
	if len(p) < 4 {
		return nil
	}
	n := int(binary.LittleEndian.Uint32(p))
	at := 4
	var out []hub
	for i := 0; i < n; i++ {
		var h hub
		if ext {
			if at >= len(p) {
				break
			}
			ol := int(p[at])
			at++
			if at+ol+1+8+2+codeLen+netInfo > len(p) {
				break
			}
			h.origin = string(p[at : at+ol])
			at += ol
			h.hops = p[at]
			at++
		}
		need := 8 + 2 + codeLen + netInfo
		if at+need > len(p) {
			break
		}
		h.id = binary.LittleEndian.Uint64(p[at:])
		h.proto = binary.LittleEndian.Uint16(p[at+8:])
		copy(h.code[:], p[at+10:at+10+codeLen])
		copy(h.info[:], p[at+10+codeLen:at+need])
		at += need
		out = append(out, h)
	}
	return out
}

func handshakeV1(c net.Conn, token, name string) error {
	if len(name) > 64 {
		name = name[:64]
	}
	client := make([]byte, 16)
	rand.Read(client)
	hello := []byte(magic)
	hello = binary.LittleEndian.AppendUint16(hello, 1)
	hello = append(hello, byte(len(name)))
	hello = append(hello, name...)
	hello = append(hello, client...)
	if err := writeFrame(c, frame(tHello, hello)); err != nil {
		return err
	}
	t, p, err := readFrame(c)
	if err != nil {
		return err
	}
	if t == tError {
		return fmt.Errorf("peer error %d", binary.LittleEndian.Uint32(p))
	}
	if t != tChallenge || len(p) < 16 {
		return fmt.Errorf("not a CHALLENGE")
	}
	server := p[:16]
	mac := hmac.New(sha256.New, []byte(token))
	mac.Write([]byte("MHGU federation auth v1"))
	mac.Write(client)
	mac.Write(server)
	if err := writeFrame(c, frame(tAuth, mac.Sum(nil))); err != nil {
		return err
	}
	t, p, err = readFrame(c)
	if err != nil {
		return err
	}
	if t == tError {
		return fmt.Errorf("peer error %d", binary.LittleEndian.Uint32(p))
	}
	if t != tOK {
		return fmt.Errorf("not OK")
	}
	return nil
}

func handshakeV2(c net.Conn, peerID, myID string, priv ed25519.PrivateKey, pub ed25519.PublicKey, name string) error {
	if len(name) > 64 {
		name = name[:64]
	}
	client := make([]byte, 16)
	rand.Read(client)
	hello := []byte(magic)
	hello = binary.LittleEndian.AppendUint16(hello, 2)
	hello = append(hello, byte(len(myID)))
	hello = append(hello, myID...)
	hello = append(hello, pub...)
	hello = append(hello, byte(len(name)))
	hello = append(hello, name...)
	hello = append(hello, client...)
	if err := writeFrame(c, frame(tHello2, hello)); err != nil {
		return err
	}
	t, p, err := readFrame(c)
	if err != nil {
		return err
	}
	if t == tError && len(p) >= 4 {
		return fmt.Errorf("peer error %d", binary.LittleEndian.Uint32(p))
	}
	if t != tChal2 || len(p) < 1+32+16+64 {
		return fmt.Errorf("not a CHALLENGE2")
	}
	il := int(p[0])
	if len(p) < 1+il+32+16+64 {
		return fmt.Errorf("short CHALLENGE2")
	}
	bID := string(p[1 : 1+il])
	bPub := p[1+il : 1+il+32]
	bNonce := p[1+il+32 : 1+il+32+16]
	sigB := p[1+il+32+16:]
	if identityID(bPub) != bID || (peerID != "" && bID != peerID) {
		return fmt.Errorf("peer identity mismatch (got %s)", bID)
	}
	parts := match([]byte("MHGU federation auth v2"), bPub, pub, client, bNonce, []byte(bID), []byte(myID))
	if !ed25519.Verify(ed25519.PublicKey(bPub), parts, sigB) {
		return fmt.Errorf("peer signature invalid")
	}
	if err := writeFrame(c, frame(tAuth2, ed25519.Sign(priv, parts))); err != nil {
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
	var doc struct {
		ServerID string `json:"server_id"`
		Endpoint string `json:"endpoint"`
		Keys     []struct {
			PublicKey string `json:"public_key"`
		} `json:"keys"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&doc); err != nil {
		return "", "", err
	}
	if doc.ServerID == "" || doc.Endpoint == "" || len(doc.Keys) == 0 {
		return "", "", fmt.Errorf("server_id, endpoint or key missing")
	}
	pub, err := hex.DecodeString(doc.Keys[0].PublicKey)
	if err != nil || len(pub) != 32 {
		return "", "", fmt.Errorf("public_key is not 32 bytes of hex")
	}
	if identityID(pub) != doc.ServerID {
		return "", "", fmt.Errorf("public_key does not match server_id")
	}
	return doc.ServerID, doc.Endpoint, nil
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
