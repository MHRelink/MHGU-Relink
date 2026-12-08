// SPDX-License-Identifier: GPL-3.0-only
// Based on the MIT-licensed original hub server, Copyright (c) 2026 Rokk; MIT notice kept in LICENSE-MIT as attribution.

package main

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
)

type multiFlag []string

func (m *multiFlag) String() string { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error {
	*m = append(*m, v)
	return nil
}

func main() {
	cfg := DefaultConfig()
	flag.StringVar(&cfg.Addr, "addr", cfg.Addr, "address and port to listen on (TCP and UDP)")
	flag.IntVar(&cfg.MaxConns, "max-conns", cfg.MaxConns, "connections at once")
	flag.IntVar(&cfg.MaxConnsPerIP, "max-conns-per-ip", cfg.MaxConnsPerIP, "connections at once from one IP address")
	flag.IntVar(&cfg.MaxHubs, "max-hubs", cfg.MaxHubs, "hubs at once")
	flag.IntVar(&cfg.MaxHubsPerIP, "max-hubs-per-ip", cfg.MaxHubsPerIP, "hubs at once from one IP address")
	flag.IntVar(&cfg.ListMax, "list-max", cfg.ListMax, "hubs in one search answer")
	flag.IntVar(&cfg.ListSearchMax, "list-search-max", cfg.ListSearchMax, "Hunter Search networks in one search answer")
	flag.Float64Var(&cfg.Bandwidth, "bandwidth", cfg.Bandwidth, "bytes a second per player link and direction")
	flag.IntVar(&cfg.MaxPresence, "max-presence", cfg.MaxPresence, "players online the friends list keeps")
	flag.DurationVar(&cfg.PresenceTTL, "presence-ttl", cfg.PresenceTTL, "how long a PRESENCE poll keeps a player online")
	minProto := flag.Uint("min-proto", uint(cfg.MinProto), "oldest link protocol served (0: any)")
	maxProto := flag.Uint("max-proto", uint(cfg.MaxProto), "newest link protocol served (0: any)")
	pool := flag.String("link-pool", Settings{LinkPoolLow: cfg.LinkPoolLow, LinkPoolHigh: cfg.LinkPoolHigh}.poolText(), "link protocols that play together, low-high, or off")
	flag.BoolVar(&cfg.SeparatePhones, "separate-phones", cfg.SeparatePhones, "Android public hubs in a room of their own")
	settings := flag.String("settings", "", "file with min-proto, max-proto, link-pool and separate-phones (read at start and on SIGHUP)")
	flag.BoolVar(&cfg.Verbose, "v", false, "log hubs and joins (never IP addresses)")

	flag.StringVar(&cfg.Web, "web", cfg.Web, "web UI address (empty: off)")
	flag.StringVar(&cfg.WebToken, "web-token", cfg.WebToken, "token /admin needs (default: random)")
	flag.StringVar(&cfg.WebDir, "web-dir", cfg.WebDir, "directory of your own web UI")
	flag.StringVar(&cfg.Key, "key", cfg.Key, "only serve the matchmaking room of this key")
	flag.StringVar(&cfg.IdentityFile, "identity", cfg.IdentityFile, "Ed25519 seed file (empty: ephemeral)")
	flag.StringVar(&cfg.FederationState, "federation-state", cfg.FederationState, "admin-approved peers (empty: not persisted)")
	flag.StringVar(&cfg.Advertise, "advertise", cfg.Advertise, "address published in /.well-known/mhgu-federation")
	flag.StringVar(&cfg.ControlAddr, "control-addr", cfg.ControlAddr, "TLS 1.3 federation control address (empty: v3 off, v2 only)")
	minVersion := flag.Int("federation-min-version", cfg.FederationMinVersion, "oldest MHGF version accepted: 3 (v3 only) or 2 (also v2)")
	flag.StringVar(&cfg.FederationName, "federation-name", cfg.FederationName, "our name in peers' logs")
	flag.BoolVar(&cfg.FederationPresence, "federation-presence", cfg.FederationPresence, "share online friends with peers")
	flag.BoolVar(&cfg.FederationAuto, "federation-auto", cfg.FederationAuto, "automatically federate with peers introduced by configured peers")
	flag.IntVar(&cfg.FederationAutoMax, "federation-auto-max", cfg.FederationAutoMax, "most peers -federation-auto may add")
	flag.BoolVar(&cfg.DiscoverLAN, "discover-lan", cfg.DiscoverLAN, "announce/collect LAN federation candidates (never auto-join)")
	var federate, allow multiFlag
	flag.Var(&federate, "federate", "peer: ADDR[,ed25519:ID[,NAME[,CONTROL]]] (repeatable)")
	flag.Var(&allow, "federation-allow", "identity accepted for federation, or * (repeatable)")
	transitive := flag.String("federation-transitive", "0", "advertise hubs up to N extra hops away")
	flag.Parse()

	if *minVersion != 2 && *minVersion != 3 {
		log.Fatalf("-federation-min-version %d: 3 (v3 only) or 2 (also v2)", *minVersion)
	}
	cfg.FederationMinVersion = *minVersion
	if cfg.ControlAddr == "" && cfg.FederationMinVersion == 3 {
		log.Fatalf("-control-addr is empty: v3 needs a TLS control port (or use -federation-min-version 2)")
	}
	if *minProto > 0xFFFF || *maxProto > 0xFFFF {
		log.Fatalf("link protocol numbers are at most 65535")
	}
	cfg.MinProto, cfg.MaxProto = uint16(*minProto), uint16(*maxProto)
	var ok bool
	if cfg.LinkPoolLow, cfg.LinkPoolHigh, ok = parsePool(*pool); !ok {
		log.Fatalf("-link-pool %q: low-high (for example 3-4), or off", *pool)
	}
	flags := Settings{MinProto: cfg.MinProto, MaxProto: cfg.MaxProto, LinkPoolLow: cfg.LinkPoolLow,
		LinkPoolHigh: cfg.LinkPoolHigh, SeparatePhones: cfg.SeparatePhones}
	if *settings != "" {
		st, err := readSettings(*settings, flags)
		if err != nil {
			log.Fatal(err)
		}
		cfg.MinProto, cfg.MaxProto, cfg.SeparatePhones = st.MinProto, st.MaxProto, st.SeparatePhones
		cfg.LinkPoolLow, cfg.LinkPoolHigh = st.LinkPoolLow, st.LinkPoolHigh
	}
	if err := checkProtos(Settings{MinProto: cfg.MinProto, MaxProto: cfg.MaxProto}); err != nil {
		log.Fatal(err)
	}
	switch strings.ToLower(*transitive) {
	case "off", "0", "":
		cfg.FederationTransitive = 0
	default:
		n, err := strconv.ParseUint(*transitive, 10, 8)
		if err != nil {
			log.Fatalf("-federation-transitive %q: a number of hops", *transitive)
		}
		cfg.FederationTransitive = uint8(n)
	}
	for _, v := range federate {
		p, err := parseFederate(v)
		if err != nil {
			log.Fatal(err)
		}
		cfg.Federate = append(cfg.Federate, p)
	}
	for _, v := range allow {
		for _, id := range strings.Split(v, ",") {
			if id = strings.TrimSpace(id); id != "" {
				cfg.FederationAllow = append(cfg.FederationAllow, id)
			}
		}
	}
	if cfg.FederationState != "" && cfg.FederationState != "none" {
		loadFederationState(&cfg)
	}
	if cfg.Web != "" && cfg.WebToken == "" {
		var b [12]byte
		if _, err := rand.Read(b[:]); err == nil {
			cfg.WebToken = hex.EncodeToString(b[:])
		}
	}

	s := NewServer(cfg)
	if err := s.Listen(); err != nil {
		log.Fatal(err)
	}
	log.Printf("MHGU hub server on %s (TCP and UDP)", s.Addr())
	if cfg.MinProto > 0 {
		log.Printf("refusing games older than link protocol %d", cfg.MinProto)
	}
	if cfg.MaxProto > 0 {
		log.Printf("refusing link protocols newer than %d", cfg.MaxProto)
	}
	log.Printf("link protocols that play together: %s", Settings{LinkPoolLow: cfg.LinkPoolLow, LinkPoolHigh: cfg.LinkPoolHigh}.poolText())
	log.Printf("federation identity %s%s", s.identity.ID, map[bool]string{true: " (ephemeral: -identity FILE to keep it)", false: ""}[cfg.IdentityFile == ""])
	log.Printf("MHGF v%d (minimum %d); control plane %s", s.fedVersionMax(), cfg.FederationMinVersion, s.controlLogLine())
	if len(cfg.FederationAllow) > 0 {
		log.Printf("accepting federated identities: %s", strings.Join(cfg.FederationAllow, ", "))
	}
	if cfg.FederationState != "" {
		log.Printf("admin approvals are saved in %s", cfg.FederationState)
	}
	if cfg.Web != "" {
		log.Printf("web UI on %s (well-known: %s/.well-known/mhgu-federation, admin token %s)", cfg.Web, webURL(cfg.Web), cfg.WebToken)
	}
	if !cfg.FederationPresence {
		log.Printf("federation presence off: friends' online states stay local")
	}
	if cfg.FederationTransitive > 0 {
		log.Printf("transitive hub advertisements up to %d hop(s)", cfg.FederationTransitive)
	}
	if cfg.FederationAuto {
		log.Printf("automatic federation on: peers introduced by peers up to %d server(s)", cfg.FederationAutoMax)
	}
	if len(cfg.Federate) > 0 {
		log.Printf("federating with %d server(s)", len(cfg.Federate))
	}
	if *settings != "" {
		go reloadOnHangup(s, *settings, flags)
	}
	log.Fatal(s.Serve())
}

func parseFederate(v string) (Peer, error) {
	parts := strings.SplitN(v, ",", 4)
	p := Peer{Addr: strings.TrimSpace(parts[0])}
	if p.Addr == "" {
		return p, fmt.Errorf("-federate %q: addr[,ed25519:ID[,name[,control]]]", v)
	}
	if len(parts) > 1 {
		second := strings.TrimSpace(parts[1])
		if strings.HasPrefix(second, fedIDPrefix) {
			p.Key = second
		} else {
			return p, fmt.Errorf("-federate %q: the second field must be ed25519:<id> (v1 tokens are gone)", v)
		}
	}
	if len(parts) > 2 {
		p.Name = strings.TrimSpace(parts[2])
	}
	if len(parts) > 3 {
		p.Control = strings.TrimSpace(parts[3])
	}
	if p.Name == "" {
		p.Name = p.Addr
	}
	if p.Key == "" && !strings.HasPrefix(p.Addr, "http") {
		// A bare address works when the peer publishes a well-known document and allows us.
		log.Printf("federation: peer %s has no id; only its well-known URL can identify it", p.Addr)
	}
	return p, nil
}

func webURL(addr string) string {
	if strings.HasPrefix(addr, ":") {
		return "http://127.0.0.1" + addr
	}
	return "http://" + addr
}

func reloadOnHangup(s *Server, path string, flags Settings) {
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	for range hup {
		st, err := readSettings(path, flags)
		switch {
		case err != nil:
			log.Printf("settings unchanged: %v", err)
		case st == s.Settings():
			log.Printf("settings unchanged: %s has the same ones", path)
		default:
			s.Apply(st)
		}
	}
}

func checkProtos(st Settings) error {
	if st.MaxProto != 0 && st.MaxProto < st.MinProto {
		return fmt.Errorf("max-proto %d is below min-proto %d: every game would be refused", st.MaxProto, st.MinProto)
	}
	return nil
}

func parsePool(v string) (low, high uint16, ok bool) {
	v = strings.ToLower(strings.TrimSpace(v))
	if v == "off" || v == "0" || v == "none" {
		return 0, 0, true
	}
	a, b, found := strings.Cut(v, "-")
	lo, err1 := strconv.ParseUint(strings.TrimSpace(a), 10, 16)
	hi, err2 := strconv.ParseUint(strings.TrimSpace(b), 10, 16)
	if !found || err1 != nil || err2 != nil || lo == 0 || hi < lo {
		return 0, 0, false
	}
	return uint16(lo), uint16(hi), true
}

func readSettings(path string, flags Settings) (Settings, error) {
	f, err := os.Open(path)
	if err != nil {
		return flags, err
	}
	defer f.Close()
	st := flags
	sc := bufio.NewScanner(f)
	for n := 1; sc.Scan(); n++ {
		line, _, _ := strings.Cut(sc.Text(), "#")
		k, v, ok := strings.Cut(line, "=")
		k, v = strings.ToLower(strings.TrimSpace(k)), strings.ToLower(strings.TrimSpace(v))
		if !ok && k == "" {
			continue
		}
		bad := fmt.Errorf("%s line %d: %q (min-proto, max-proto, link-pool, separate-phones)", path, n, strings.TrimSpace(line))
		switch k {
		case "min-proto", "max-proto":
			p, err := strconv.ParseUint(v, 10, 16)
			if !ok || err != nil {
				return flags, bad
			}
			if k == "min-proto" {
				st.MinProto = uint16(p)
			} else {
				st.MaxProto = uint16(p)
			}
		case "link-pool":
			lo, hi, good := parsePool(v)
			if !ok || !good {
				return flags, bad
			}
			st.LinkPoolLow, st.LinkPoolHigh = lo, hi
		case "separate-phones":
			switch v {
			case "on", "true", "yes", "1":
				st.SeparatePhones = true
			case "off", "false", "no", "0":
				st.SeparatePhones = false
			default:
				return flags, bad
			}
		default:
			return flags, bad
		}
	}
	if err := sc.Err(); err != nil {
		return flags, err
	}
	if err := checkProtos(st); err != nil {
		return flags, fmt.Errorf("%s: %v", path, err)
	}
	return st, nil
}
