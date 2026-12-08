// SPDX-License-Identifier: GPL-3.0-only
// Based on the MIT-licensed original hub server, Copyright (c) 2026 Rokk; MIT notice kept in LICENSE-MIT as attribution.

// Web UI: /.well-known/mhgu-federation, a small hub status API, and a minimal admin page.
package main

import (
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func (s *Server) note(line string) {
	s.logMu.Lock()
	s.logLines = append(s.logLines, time.Now().Format("15:04:05")+" "+line)
	if len(s.logLines) > 300 {
		s.logLines = s.logLines[len(s.logLines)-300:]
	}
	s.logMu.Unlock()
}

func (s *Server) noteLines(n int) []string {
	s.logMu.Lock()
	defer s.logMu.Unlock()
	if n > len(s.logLines) {
		n = len(s.logLines)
	}
	out := make([]string, n)
	copy(out, s.logLines[len(s.logLines)-n:])
	return out
}

func (s *Server) serveWeb() {
	ln, err := net.Listen("tcp", s.cfg.Web)
	if err != nil {
		log.Printf("web: %v", err)
		return
	}
	s.webLn = ln
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/mhgu-federation", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		fmt.Fprint(w, s.wellKnown())
	})
	mux.HandleFunc("/api/hubs", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		fmt.Fprint(w, s.apiJSON())
	})
	mux.HandleFunc("/admin", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("token") != s.webToken() {
			http.Error(w, "admin token required", http.StatusUnauthorized)
			return
		}
		if r.Method == http.MethodPost && r.URL.Path == "/admin/approve" {
			id := r.FormValue("id")
			if err := s.approveCandidate(id); err != nil {
				fmt.Fprintf(w, "approve: %v\n", err)
				return
			}
			fmt.Fprintf(w, "approved %s (the peer must approve this server too)\n", id)
			return
		}
		fmt.Fprint(w, s.adminPage())
	})
	mux.HandleFunc("/admin/log", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("token") != s.webToken() {
			http.Error(w, "admin token required", http.StatusUnauthorized)
			return
		}
		for _, line := range s.noteLines(300) {
			fmt.Fprintln(w, line)
		}
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if s.cfg.WebDir != "" {
			name := r.URL.Path
			if name == "/" {
				name = "/index.html"
			}
			if !strings.Contains(name, "..") {
				b, err := os.ReadFile(filepath.Join(s.cfg.WebDir, filepath.Clean("/"+name)))
				if err == nil {
					http.ServeContent(w, r, name, time.Time{}, strings.NewReader(string(b)))
					return
				}
			}
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, "<!doctype html><meta charset=utf-8><title>mhgu-hub</title>"+
			"<h1>MHGU hub server</h1><p>%d hub(s), %d connection(s).</p>"+
			"<p><a href=\"/api/hubs\">JSON</a> · <a href=\"/admin\">admin</a> · "+
			"<a href=\"/.well-known/mhgu-federation\">well-known</a></p>", s.hubCount(), s.connCount())
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
		log.Printf("web: %v", err)
	}
}

func (s *Server) webToken() string {
	if s.cfg.WebToken != "" {
		return s.cfg.WebToken
	}
	return "change-me"
}

func (s *Server) hubCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.hubs)
}

func (s *Server) connCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.conns
}

type hubJSON struct {
	ID           string `json:"id"`
	Players      int    `json:"players"`
	Link         uint16 `json:"link"`
	Age          uint64 `json:"age"`
	Room         string `json:"room"`
	Count        int    `json:"count"`
	Max          int    `json:"max"`
	Passcode     *int   `json:"passcode"`
	HunterSearch bool   `json:"hunter_search"`
}

type apiDoc struct {
	Uptime            uint64          `json:"uptime"`
	Conns             int             `json:"conns"`
	Players           int             `json:"players"`
	Hubs              []hubJSON       `json:"hubs"`
	Peers             []peerView      `json:"peers"`
	Candidates        []candidateView `json:"candidates"`
	FederatedJoins    uint64          `json:"federated_joins"`
	FederatedBytes    uint64          `json:"federated_bytes"`
	FederatedPresence int             `json:"federated_presence"`
	FederationVersion int             `json:"federation_version"`
	FederationMin     int             `json:"federation_min_version"`
	ControlEndpoint   string          `json:"control_endpoint"`
}

func (s *Server) apiJSON() string {
	now := time.Now()
	s.mu.Lock()
	var hubs []hubJSON
	players := 0
	for _, h := range s.hubs {
		n := 1
		for _, p := range s.pairs {
			if p.hubID == h.id {
				n++
			}
		}
		players += n
		room := "public"
		if h.room != [16]byte{} {
			if h.room == phoneRoom {
				room = "phone"
			} else {
				room = "key"
			}
		}
		hj := hubJSON{ID: fmt.Sprintf("%016x", h.id), Players: n, Link: h.proto,
			Age: uint64(now.Sub(h.created).Seconds()), Room: room,
			Count: int(h.info[niNodeCount]), Max: int(h.info[niNodeMax]),
			HunterSearch: huntSearch(h.info[:])}
		if passcoded(h.info[:]) {
			p := int(h.info[niAdv+advPasscode]) | int(h.info[niAdv+advPasscode+1])<<8
			hj.Passcode = &p
		}
		hubs = append(hubs, hj)
	}
	conns := s.conns
	joins := s.fed.joins
	bytes := s.fed.bytes.Load()
	presence := len(s.fed.remotePresence)
	s.mu.Unlock()
	version, minVersion := s.versionSummary()
	doc := apiDoc{Uptime: uint64(now.Sub(s.startedAt).Seconds()), Conns: conns, Players: players,
		Hubs: hubs, Peers: s.peerViews(), Candidates: s.candidateViews(),
		FederatedJoins: joins, FederatedBytes: bytes, FederatedPresence: presence,
		FederationVersion: version, FederationMin: minVersion, ControlEndpoint: s.advertisedControlEndpoint()}
	b, _ := json.Marshal(doc)
	return string(b)
}

func (s *Server) adminPage() string {
	var b strings.Builder
	b.WriteString("<!doctype html><meta charset=utf-8><title>mhgu-hub admin</title><h1>mhgu-hub</h1>")
	b.WriteString("<p>identity <code>" + s.identity.ID + "</code></p>")
	b.WriteString(fmt.Sprintf("<p>MHGF v%d (min version %d), control %s</p>",
		s.fedVersionMax(), s.cfg.FederationMinVersion, html(s.controlLogLine())))
	b.WriteString("<h2>Federation peers</h2><table border=1 cellpadding=4><tr><th>name</th><th>address</th><th>control</th><th>version</th><th>online</th><th>rtt</th><th>hubs</th><th>error</th></tr>")
	for _, p := range s.peerViews() {
		v := fmt.Sprintf("v%d", p.Version)
		if p.Version == 0 {
			v = "-"
		}
		if p.Degraded {
			v += " (degraded)"
		}
		b.WriteString(fmt.Sprintf("<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%v</td><td>%d ms</td><td>%d</td><td>%s</td></tr>",
			html(p.Name), html(p.Addr), html(p.Control), v, p.Online, p.RTTMS, p.Hubs, html(p.Error)))
	}
	b.WriteString("</table><h2>Discovered peers (LAN)</h2><table border=1 cellpadding=4><tr><th>id</th><th>name</th><th>address</th><th>age</th><th>approved</th><th></th></tr>")
	for _, c := range s.candidateViews() {
		b.WriteString(fmt.Sprintf("<tr><td><code>%s</code></td><td>%s</td><td>%s</td><td>%ds</td><td>%v</td><td>",
			html(c.ID), html(c.Name), html(c.Addr), c.Age, c.Configured))
		if !c.Configured {
			b.WriteString(fmt.Sprintf("<form method=post action=\"/admin/approve?token=%s\"><input type=hidden name=id value=\"%s\"><button>Approve</button></form>",
				html(s.webToken()), html(c.ID)))
		}
		b.WriteString("</td></tr>")
	}
	b.WriteString("</table><p><a href=\"/api/hubs\">/api/hubs</a> · <a href=\"/admin/log?token=" + html(s.webToken()) + "\">log</a></p>")
	return b.String()
}

func html(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", "\"", "&quot;")
	return r.Replace(s)
}
