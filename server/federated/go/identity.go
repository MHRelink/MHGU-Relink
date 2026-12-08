// SPDX-License-Identifier: GPL-3.0-only
// Based on the MIT-licensed original hub server, Copyright (c) 2026 Rokk; MIT notice kept in LICENSE-MIT as attribution.

// The server's Ed25519 identity: the key behind "ed25519:<fingerprint>".
//
// The seed is a 32-byte file (-identity, default mhgu-hub.identity), made on first start. The id is
// "ed25519:" followed by 16 characters of the key fingerprint, so two operators can compare it by eye;
// the public key is published in /.well-known/mhgu-federation and used by the federation handshake.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"os"
)

type Identity struct {
	priv   ed25519.PrivateKey
	Public [32]byte
	ID     string // ed25519:<16 chars>
}

// loadIdentity reads the seed from path, or makes one there the first time. An empty path means a
// fresh ephemeral identity (tests, or a quick run where pinning does not matter).
func loadIdentity(path string) (*Identity, error) {
	var seed [32]byte
	switch {
	case path == "":
		if _, err := rand.Read(seed[:]); err != nil {
			return nil, err
		}
	default:
		b, err := os.ReadFile(path)
		switch {
		case err == nil && len(b) == 32:
			copy(seed[:], b)
		case err == nil:
			return nil, fmt.Errorf("%s: an identity file must be exactly 32 bytes", path)
		case os.IsNotExist(err):
			if _, err := rand.Read(seed[:]); err != nil {
				return nil, err
			}
			if err := os.WriteFile(path, seed[:], 0600); err != nil {
				return nil, err
			}
		default:
			return nil, err
		}
	}
	priv := ed25519.NewKeyFromSeed(seed[:])
	var pub [32]byte
	copy(pub[:], priv.Public().(ed25519.PublicKey))
	return &Identity{priv: priv, Public: pub, ID: identityID(pub)}, nil
}

// identityID: "ed25519:" and 16 characters of the SHA-256 fingerprint in the session-code alphabet.
func identityID(pub [32]byte) string {
	d := sha256.Sum256(pub[:])
	b := make([]byte, 0, len("ed25519:")+16)
	b = append(b, "ed25519:"...)
	for i := 0; i < 16; i++ {
		b = append(b, codeAlphabet[d[i]%32])
	}
	return string(b)
}

func (id *Identity) sign(parts ...[]byte) []byte {
	var msg []byte
	for _, p := range parts {
		msg = append(msg, p...)
	}
	return ed25519.Sign(id.priv, msg)
}

func verifyParts(pub [32]byte, sig []byte, parts ...[]byte) bool {
	if len(sig) != ed25519.SignatureSize {
		return false
	}
	var msg []byte
	for _, p := range parts {
		msg = append(msg, p...)
	}
	return ed25519.Verify(ed25519.PublicKey(pub[:]), msg, sig)
}

func hexBytes(b []byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, len(b)*2)
	for i, x := range b {
		out[i*2] = digits[x>>4]
		out[i*2+1] = digits[x&0xf]
	}
	return string(out)
}

func unhex(s string) ([]byte, bool) {
	if len(s)%2 != 0 {
		return nil, false
	}
	out := make([]byte, len(s)/2)
	for i := 0; i < len(out); i++ {
		hi, ok1 := hexVal(s[i*2])
		lo, ok2 := hexVal(s[i*2+1])
		if !ok1 || !ok2 {
			return nil, false
		}
		out[i] = hi<<4 | lo
	}
	return out, true
}

func hexVal(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}
