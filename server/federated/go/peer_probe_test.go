// SPDX-License-Identifier: GPL-3.0-only
// Based on the MIT-licensed original hub server, Copyright (c) 2026 Rokk; MIT notice kept in LICENSE-MIT as attribution.

package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPeerProbeV3(t *testing.T) {
	// The probe generates a throwaway identity. Allow it only on this loopback test server.
	server := startFedTest(t, func(c *Config) { c.FederationAllow = []string{"*"} })
	const code = "ABCDEFGH"
	hostConn, hubID := hostFedHubCode(t, server, 0, 21, []byte(code))
	defer hostConn.Close()
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/mhgu-federation" {
			http.NotFound(w, r)
			return
		}
		fmt.Fprint(w, server.s.wellKnown())
	}))
	defer web.Close()

	probe := filepath.Join(t.TempDir(), "peer-probe")
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(ctx, "go", "build", "-buildvcs=false", "-o", probe, "./examples/peer-probe").CombinedOutput(); err != nil {
		t.Fatalf("build probe: %v\n%s", err, out)
	}

	for _, tc := range []struct {
		name string
		args []string
	}{
		{"list via discovery", []string{"-peer", web.URL, "-list"}},
		{"find via control address", []string{"-peer", server.control, "-peer-id", server.s.identity.ID, "-code", code}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := exec.CommandContext(ctx, probe, tc.args...).CombinedOutput()
			for _, want := range []string{"authenticated: MHGF v3", "1 hub(s)", fmt.Sprintf("id=%016x", hubID), "code=" + code, "origin=" + server.s.identity.ID} {
				if err != nil || !strings.Contains(string(out), want) {
					t.Fatalf("probe: %v; wanted %q in output\n%s", err, want, out)
				}
			}
		})
	}
}
