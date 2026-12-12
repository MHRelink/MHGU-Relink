// SPDX-License-Identifier: GPL-3.0-only
// Based on the MIT-licensed original hub server, Copyright (c) 2026 Rokk; MIT notice kept in LICENSE-MIT as attribution.

//! Async hub server: the game-facing protocol from `server/original/server.go`.
//! Federation v3 is layered on top in later modules.

use std::collections::{HashMap, HashSet, VecDeque};
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use serde_json::json;
use tokio::sync::{mpsc, oneshot, Mutex, RwLock};

use crate::identity::Identity;
use crate::protocol as p;
use crate::protocol::HubAd;

#[derive(Clone)]
pub struct Config {
    pub addr: String,
    pub control: String,
    pub identity_file: String,
    pub max_hubs: usize,
    pub max_hubs_per_ip: usize,
    pub list_max: usize,
    pub handshake: Duration,
    pub ping_every: Duration,
    pub federation_name: String,
    pub advertise: String,
    pub peers: Vec<crate::federation::Peer>,
    pub allow: Vec<String>,
    pub auto: bool,
    /// Extra hops for hub advertisements, transitive joins and punch forwarding.
    pub transitive: u8,
    pub federation_presence: bool,
    pub max_presence: usize,
    pub presence_ttl_secs: u64,
    /// Public/admin web UI address (empty: off).
    pub web: String,
    /// Token `/admin` needs (empty: a random one at startup).
    pub web_token: String,
    /// Directory of your own web UI (empty: built-in pages).
    pub web_dir: String,
    /// Announce/collect LAN federation candidates (never auto-join).
    pub discover_lan: bool,
    /// Admin-approved peers: allow/peer lines (empty or "none": not persisted).
    pub federation_state: String,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            addr: ":39510".into(),
            control: ":39514".into(),
            identity_file: "mhgu-hub.identity".into(),
            max_hubs: 2000,
            max_hubs_per_ip: 4,
            list_max: 18,
            handshake: Duration::from_secs(10),
            ping_every: Duration::from_secs(15),
            federation_name: String::new(),
            advertise: String::new(),
            peers: Vec::new(),
            allow: Vec::new(),
            auto: false,
            transitive: 0,
            federation_presence: true,
            max_presence: 2000,
            presence_ttl_secs: p::PRESENCE_TTL_SECS,
            web: ":39511".into(),
            web_token: String::new(),
            web_dir: String::new(),
            discover_lan: false,
            federation_state: "mhgu-hub.federation".into(),
        }
    }
}

struct Hub {
    id: u64,
    room: [u8; 16],
    link_proto: u16,
    code: [u8; p::CODE_LEN],
    info: [u8; p::NETINFO_SIZE],
    out: mpsc::Sender<Vec<u8>>,
    joins: usize,
    created: Instant,
}

#[derive(Clone, Default)]
pub(crate) struct PeerHealth {
    pub(crate) online: bool,
    pub(crate) rtt_ms: u64,
    pub(crate) hubs: usize,
    pub(crate) error: String,
}

#[derive(Clone)]
pub(crate) struct Candidate {
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) addr: String,
    pub(crate) control: String,
    pub(crate) public: [u8; 32],
    pub(crate) seen: Instant,
    pub(crate) configured: bool,
}

/// One hub as the status API and admin page show it.
pub struct HubView {
    pub id: u64,
    pub players: usize,
    pub link: u16,
    pub age: u64,
    pub room: &'static str,
    pub count: u8,
    pub max: u8,
    pub passcode: Option<u16>,
    pub hunter_search: bool,
}

/// One configured federation peer as the status API and admin page show it.
pub struct PeerView {
    pub name: String,
    pub addr: String,
    pub control: String,
    pub online: bool,
    pub rtt_ms: u64,
    pub hubs: usize,
    pub error: String,
    pub version: String,
}

/// One discovered (never auto-joined) federation candidate.
pub struct CandidateView {
    pub id: String,
    pub name: String,
    pub addr: String,
    pub age: u64,
    pub configured: bool,
    pub public: [u8; 32],
}

struct Pending {
    host: oneshot::Sender<TcpStream>,
}

struct PairState {
    secrets: [u64; 2],
    dkey: u64,
    addrs: [Option<SocketAddr>; 2],
    direct: [bool; 2],
    hub: u64,
    fed_player: bool,
    peer: i32,
    started: Instant,
}

struct Pair {
    state: Mutex<PairState>,
}

struct Bridge {
    local: u32,
    local_secret: u64,
    remote: u32,
    remote_secret: u64,
    peer_udp: SocketAddr,
    peer: i32,
    local_peer: i32,
    player_is_peer: bool,
    hops: u8,
    player: Mutex<Option<SocketAddr>>,
}

struct PunchState {
    peer: i32,
    local_pair: u32,
    local_secret: u64,
    local_addr: Option<SocketAddr>,
    remote_addr: Option<SocketAddr>,
    local_asked: bool,
    remote_asked: bool,
    sent_addr: Option<SocketAddr>,
    hops: u8,
    dkey: u64,
}

struct Punch {
    state: Mutex<PunchState>,
}

#[derive(Clone, Default)]
struct LocalPresence {
    friends: HashSet<[u8; p::FRIEND_LEN]>,
    removed: HashSet<[u8; p::FRIEND_LEN]>,
    state: u8,
    code: [u8; p::CODE_LEN],
    name: String,
    seen: Option<Instant>,
}

#[derive(Clone)]
struct RemotePresence {
    gen: u64,
    origin: String,
    source: String,
    hops: u8,
    state: u8,
    code: [u8; p::CODE_LEN],
    friends: HashSet<[u8; p::FRIEND_LEN]>,
    removed: HashSet<[u8; p::FRIEND_LEN]>,
    name: String,
    seen: Instant,
}

#[derive(Default)]
struct PresenceStore {
    online: HashMap<[u8; p::FRIEND_LEN], LocalPresence>,
    listed_by: HashMap<[u8; p::FRIEND_LEN], HashMap<[u8; p::FRIEND_LEN], Instant>>,
    remote: HashMap<[u8; p::FRIEND_LEN], RemotePresence>,
}

struct PresenceSub {
    ext: bool,
    depth: u8,
    requester: String,
    source_tag: String,
    tx: mpsc::UnboundedSender<p::PresenceUpdate>,
}

pub struct Server {
    cfg: Config,
    identity: Identity,
    hubs: RwLock<HashMap<u64, Hub>>,
    codes: Mutex<HashMap<[u8; p::CODE_LEN], u64>>,
    pending: Mutex<HashMap<u64, Pending>>,
    pairs: Mutex<HashMap<u32, Arc<Pair>>>,
    bridges: Mutex<HashMap<u32, Arc<Bridge>>>,
    bridge_by_remote: Mutex<HashMap<(u32, u64), u32>>,
    punches: Mutex<HashMap<(u32, u64), Arc<Punch>>>,
    presence: Mutex<PresenceStore>,
    presence_subs: Mutex<HashMap<u64, PresenceSub>>,
    presence_gen: AtomicU64,
    next_sub: AtomicU64,
    presence_running: Mutex<HashSet<String>>,
    udp: Arc<UdpSocket>,
    fed: RwLock<crate::federation::Fed>,
    addr: SocketAddr,
    control_addr: SocketAddr,
    rng: AtomicU64,
    started: Instant,
    conns: AtomicU64,
    log: StdMutex<VecDeque<String>>,
    peer_health: Mutex<HashMap<String, PeerHealth>>,
    candidates: StdMutex<HashMap<String, Candidate>>,
    federated_joins: AtomicU64,
    federated_bytes: Arc<AtomicU64>,
    web_addr: Option<SocketAddr>,
}

impl Server {
    pub async fn bind(cfg: Config) -> std::io::Result<Arc<Self>> {
        let mut cfg = cfg;
        let identity = Identity::load(&cfg.identity_file)?;
        crate::federation::load_state(&cfg.federation_state, &mut cfg.allow, &mut cfg.peers);
        if !cfg.web.is_empty() && cfg.web_token.is_empty() {
            cfg.web_token = random_token();
        }
        let addr = if cfg.addr.starts_with(':') { format!("0.0.0.0{}", cfg.addr) } else { cfg.addr.clone() };
        let listener = TcpListener::bind(&addr).await?;
        let port = listener.local_addr()?.port();
        let udp = UdpSocket::bind(("0.0.0.0", port)).await?;
        let udp = Arc::new(udp);
        let local = listener.local_addr()?;
        let control_bind = if cfg.control.starts_with(':') { format!("0.0.0.0{}", cfg.control) } else { cfg.control.clone() };
        let control = TcpListener::bind(&control_bind).await?;
        let control_addr = control.local_addr()?;
        let game_ep = if cfg.advertise.is_empty() { local.to_string() } else { cfg.advertise.clone() };
        let control_ep = if cfg.advertise.is_empty() {
            control_addr.to_string()
        } else {
            let host = cfg.advertise.rsplit_once(':').map(|x| x.0).unwrap_or(&cfg.advertise);
            format!("{host}:{}", control_addr.port())
        };
        let fed = crate::federation::Fed::new(
            cfg.peers.clone(), cfg.allow.clone(), cfg.auto,
            cfg.federation_name.clone(), cfg.advertise.clone(), game_ep, control_ep, &identity,
        )?;
        // The web UI is optional and never takes the hub down when its port is busy.
        let web_listener = if cfg.web.is_empty() {
            None
        } else {
            let bind = if cfg.web.starts_with(':') { format!("0.0.0.0{}", cfg.web) } else { cfg.web.clone() };
            match TcpListener::bind(&bind).await {
                Ok(l) => Some(l),
                Err(e) => {
                    eprintln!("web: {bind}: {e}");
                    None
                }
            }
        };
        let web_addr = web_listener.as_ref().and_then(|l| l.local_addr().ok());
        let server = Arc::new(Self {
            cfg,
            identity,
            hubs: RwLock::new(HashMap::new()),
            codes: Mutex::new(HashMap::new()),
            pending: Mutex::new(HashMap::new()),
            pairs: Mutex::new(HashMap::new()),
            bridges: Mutex::new(HashMap::new()),
            bridge_by_remote: Mutex::new(HashMap::new()),
            punches: Mutex::new(HashMap::new()),
            presence: Mutex::new(PresenceStore::default()),
            presence_subs: Mutex::new(HashMap::new()),
            presence_gen: AtomicU64::new(0),
            next_sub: AtomicU64::new(0),
            presence_running: Mutex::new(HashSet::new()),
            udp: Arc::clone(&udp),
            fed: RwLock::new(fed),
            addr: local,
            control_addr,
            rng: AtomicU64::new(1),
            started: Instant::now(),
            conns: AtomicU64::new(0),
            log: StdMutex::new(VecDeque::new()),
            peer_health: Mutex::new(HashMap::new()),
            candidates: StdMutex::new(HashMap::new()),
            federated_joins: AtomicU64::new(0),
            federated_bytes: Arc::new(AtomicU64::new(0)),
            web_addr,
        });
        let s = Arc::clone(&server);
        tokio::spawn(async move { s.accept_loop(listener).await });
        let s = Arc::clone(&server);
        tokio::spawn(async move { s.udp_loop().await });
        let s = Arc::clone(&server);
        tokio::spawn(async move { s.control_loop(control).await });
        let s = Arc::clone(&server);
        tokio::spawn(async move { s.gossip_loop().await });
        let s = Arc::clone(&server);
        tokio::spawn(async move { s.presence_loop().await });
        if let Some(web) = web_listener {
            let s = Arc::clone(&server);
            tokio::spawn(async move { crate::web::serve(s, web).await });
        }
        if server.cfg.discover_lan {
            let s = Arc::clone(&server);
            tokio::spawn(async move { s.discovery_loop().await });
        }
        Ok(server)
    }

    pub fn addr(&self) -> SocketAddr { self.addr }

    pub fn control_addr(&self) -> SocketAddr { self.control_addr }

    /// Add a federation peer while running (the seed-server / test path).
    pub async fn add_peer(&self, peer: crate::federation::Peer) {
        self.fed.write().await.peers.push(peer);
    }

    pub fn identity(&self) -> &Identity {
        &self.identity
    }

    // ---- status / web surface ------------------------------------------------

    pub fn web_addr(&self) -> Option<SocketAddr> { self.web_addr }

    pub fn web_token(&self) -> &str { &self.cfg.web_token }

    pub fn web_dir(&self) -> &str { &self.cfg.web_dir }

    pub fn web_config(&self) -> &str { &self.cfg.web }

    pub fn discovering_lan(&self) -> bool { self.cfg.discover_lan }

    pub fn uptime_secs(&self) -> u64 { self.started.elapsed().as_secs() }

    pub fn conn_count(&self) -> u64 { self.conns.load(Ordering::Relaxed) }

    pub fn federated_joins(&self) -> u64 { self.federated_joins.load(Ordering::Relaxed) }

    pub fn federated_bytes(&self) -> u64 { self.federated_bytes.load(Ordering::Relaxed) }

    pub async fn federated_presence(&self) -> usize { self.presence.lock().await.remote.len() }

    /// The address published in `/.well-known/mhgu-federation` (advertise, else the bound address).
    pub fn endpoint_text(&self) -> String {
        if self.cfg.advertise.is_empty() {
            self.addr.to_string()
        } else {
            self.cfg.advertise.clone()
        }
    }

    /// The TLS control endpoint peers should dial.
    pub fn control_endpoint_text(&self) -> String {
        let host = if !self.cfg.advertise.is_empty() {
            let h = self.cfg.advertise.rsplit_once(':').map(|x| x.0).unwrap_or(&self.cfg.advertise);
            h.trim_matches(['[', ']']).to_string()
        } else if !self.control_addr.ip().is_unspecified() {
            self.control_addr.ip().to_string()
        } else if !self.addr.ip().is_unspecified() {
            self.addr.ip().to_string()
        } else {
            "127.0.0.1".to_string()
        };
        format!("{host}:{}", self.control_addr.port())
    }

    pub fn well_known_json(&self) -> String {
        json!({
            "server_id": self.identity.id,
            "endpoint": self.endpoint_text(),
            "control_endpoint": self.control_endpoint_text(),
            "versions": [3, 2],
            "keys": [{"key_id": self.identity.id, "public_key": crate::identity::hex_bytes(&self.identity.public)}],
            "capabilities": ["list", "find", "join", "identity", "tls-control", "signed-ads", "peers3"],
        })
        .to_string()
    }

    pub async fn hub_views(&self) -> Vec<HubView> {
        let rows: Vec<(u64, [u8; 16], u16, [u8; p::NETINFO_SIZE], Instant)> = {
            let hubs = self.hubs.read().await;
            hubs.values().map(|h| (h.id, h.room, h.link_proto, h.info, h.created)).collect()
        };
        let mut pairs_per_hub: HashMap<u64, usize> = HashMap::new();
        {
            let pairs = self.pairs.lock().await;
            for pair in pairs.values() {
                let st = pair.state.lock().await;
                *pairs_per_hub.entry(st.hub).or_insert(0) += 1;
            }
        }
        let now = Instant::now();
        rows.into_iter()
            .map(|(id, room, link, info, created)| HubView {
                id,
                players: 1 + pairs_per_hub.get(&id).copied().unwrap_or(0),
                link,
                age: now.duration_since(created).as_secs(),
                room: p::room_name(&room),
                count: info[p::NI_NODE_COUNT],
                max: info[p::NI_NODE_MAX],
                passcode: p::passcode(&info),
                hunter_search: p::hunter_search(&info),
            })
            .collect()
    }

    pub async fn peer_views(&self) -> Vec<PeerView> {
        let peers = self.fed.read().await.peers.clone();
        let health = self.peer_health.lock().await.clone();
        peers
            .into_iter()
            .map(|p| {
                let key = if p.id.is_empty() { p.addr.clone() } else { p.id.clone() };
                let h = health.get(&key).cloned().unwrap_or_default();
                PeerView {
                    name: if p.name.is_empty() { p.addr.clone() } else { p.name.clone() },
                    addr: p.addr.clone(),
                    control: crate::federation::Fed::control_addr(&p),
                    online: h.online && h.error.is_empty(),
                    rtt_ms: h.rtt_ms,
                    hubs: h.hubs,
                    error: h.error,
                    version: "v3".to_string(),
                }
            })
            .collect()
    }

    pub async fn candidate_views(&self) -> Vec<CandidateView> {
        self.prune_candidates();
        let now = Instant::now();
        let mut out: Vec<CandidateView> = self.candidates.lock().unwrap().values().map(|c| CandidateView {
            id: c.id.clone(),
            name: if c.name.is_empty() { c.id.clone() } else { c.name.clone() },
            addr: c.addr.clone(),
            age: now.duration_since(c.seen).as_secs(),
            configured: c.configured,
            public: c.public,
        }).collect();
        out.sort_by(|a, b| a.id.cmp(&b.id));
        out
    }

    pub fn note(&self, line: String) {
        let mut log = self.log.lock().unwrap();
        log.push_back(format!("{} {line}", log_stamp()));
        while log.len() > 300 {
            log.pop_front();
        }
    }

    pub fn note_lines(&self, n: usize) -> Vec<String> {
        let log = self.log.lock().unwrap();
        let n = n.min(log.len());
        log.iter().skip(log.len() - n).cloned().collect()
    }

    // ---- federation allowlist / candidates / state ---------------------------

    async fn allow_snapshot(&self) -> Vec<String> {
        let mut out = self.cfg.allow.clone();
        for id in self.fed.read().await.allow.iter() {
            if !out.contains(id) {
                out.push(id.clone());
            }
        }
        out
    }

    async fn peer_key(&self, idx: usize) -> String {
        let fed = self.fed.read().await;
        fed.peers.get(idx)
            .map(|p| if p.id.is_empty() { p.addr.clone() } else { p.id.clone() })
            .unwrap_or_default()
    }

    fn mark_candidate_configured(&self, id: &str) {
        if let Some(c) = self.candidates.lock().unwrap().get_mut(id) {
            c.configured = true;
        }
    }

    fn prune_candidates(&self) {
        let now = Instant::now();
        self.candidates.lock().unwrap()
            .retain(|_, c| now.duration_since(c.seen) < crate::federation::CANDIDATE_TTL);
    }

    /// Remember a discovered/introduced peer. Never joins on its own.
    pub async fn add_candidate(&self, id: &str, name: &str, game_addr: &str, control: &str, public: [u8; 32]) {
        if id.is_empty() || game_addr.is_empty() {
            return;
        }
        let configured = {
            let fed = self.fed.read().await;
            fed.peers.iter().any(|p| p.id == id || p.addr == game_addr)
        };
        let control = if control.is_empty() {
            crate::federation::control_for(game_addr)
        } else {
            control.to_string()
        };
        let new = {
            let mut candidates = self.candidates.lock().unwrap();
            let new = !candidates.contains_key(id);
            candidates.insert(id.to_string(), Candidate {
                id: id.to_string(),
                name: name.to_string(),
                addr: game_addr.to_string(),
                control,
                public,
                seen: Instant::now(),
                configured,
            });
            new
        };
        if new {
            self.note(format!("federation: discovered candidate {id} at {game_addr}"));
        }
    }

    /// Add an approved candidate to the allowlist and peers. The peer still connects normally.
    pub async fn approve_candidate(&self, id: &str) -> Result<String, String> {
        let candidate = self.candidates.lock().unwrap().get(id).cloned()
            .ok_or_else(|| "that candidate is no longer known".to_string())?;
        {
            let mut fed = self.fed.write().await;
            if !fed.allow.iter().any(|a| a == id) {
                fed.allow.push(id.to_string());
            }
            if !fed.peers.iter().any(|p| p.id == id || p.addr == candidate.addr) {
                fed.peers.push(crate::federation::Peer {
                    addr: candidate.addr.clone(),
                    id: id.to_string(),
                    name: if candidate.name.is_empty() { candidate.addr.clone() } else { candidate.name.clone() },
                    control: candidate.control.clone(),
                });
            }
        }
        self.mark_candidate_configured(id);
        self.note(format!("admin: approved federation candidate {id}"));
        self.save_state().await;
        Ok(format!("approved {id} (the peer must approve this server too)"))
    }

    async fn save_state(&self) {
        let path = &self.cfg.federation_state;
        if path.is_empty() || path == "none" {
            return;
        }
        let allow = self.allow_snapshot().await;
        let peers = self.fed.read().await.peers.clone();
        if let Err(e) = crate::federation::save_state(path, &allow, &peers) {
            self.note(format!("federation: saving state: {e}"));
        }
    }

    // ---- LAN discovery -------------------------------------------------------

    async fn discovery_loop(self: Arc<Self>) {
        let bind = format!("0.0.0.0:{}", crate::federation::DISCOVERY_PORT);
        let udp = match UdpSocket::bind(&bind).await {
            Ok(u) => u,
            Err(e) => {
                self.note(format!("federation: LAN discovery off: UDP {bind} is in use ({e})"));
                return;
            }
        };
        let _ = udp.set_broadcast(true);
        let mut buf = vec![0u8; 2048];
        loop {
            let endpoint = if self.cfg.advertise.is_empty() {
                self.addr.to_string()
            } else {
                self.cfg.advertise.clone()
            };
            let name = if self.cfg.federation_name.is_empty() {
                self.identity.id.clone()
            } else {
                self.cfg.federation_name.clone()
            };
            let beacon = crate::federation::beacon(&self.identity, &endpoint, &name);
            let _ = udp.send_to(&beacon, SocketAddr::from(([255, 255, 255, 255], crate::federation::DISCOVERY_PORT))).await;
            let _ = udp.send_to(&beacon, SocketAddr::from(([127, 0, 0, 1], crate::federation::DISCOVERY_PORT))).await;
            let until = Instant::now() + crate::federation::DISCOVERY_EVERY;
            loop {
                self.prune_candidates();
                let left = until.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    break;
                }
                match tokio::time::timeout(left, udp.recv_from(&mut buf)).await {
                    Ok(Ok((n, from))) => {
                        let Some(b) = crate::federation::parse_beacon(&buf[..n]) else { continue };
                        if b.id == self.identity.id {
                            continue;
                        }
                        let Some(addr) = crate::federation::candidate_endpoint(&b.endpoint, from.ip()) else { continue };
                        self.add_candidate(&b.id, &b.name, &addr, "", b.public).await;
                    }
                    Ok(Err(_)) => break,
                    Err(_) => break,
                }
            }
        }
    }

    async fn accept_loop(self: &Arc<Self>, listener: TcpListener) {
        loop {
            match listener.accept().await {
                Ok((stream, _)) => {
                    self.conns.fetch_add(1, Ordering::Relaxed);
                    let s = Arc::clone(self);
                    tokio::spawn(async move {
                        let after = Arc::clone(&s);
                        let _ = s.handle(stream).await;
                        after.conns.fetch_sub(1, Ordering::Relaxed);
                    });
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
            }
        }
    }

    fn rand64(&self) -> u64 {
        use rand::RngCore;
        let mut x = self.rng.fetch_add(0x9E3779B97F4A7C15, Ordering::Relaxed);
        x ^= x >> 30;
        x = x.wrapping_mul(0xBF58476D1CE4E5B9);
        x ^= x >> 27;
        x = x.wrapping_mul(0x94D049BB133111EB);
        x ^= x >> 31;
        let mut b = [0u8; 8];
        rand::rngs::OsRng.fill_bytes(&mut b);
        x ^ u64::from_le_bytes(b)
    }

    async fn handle(self: Arc<Self>, mut stream: TcpStream) -> std::io::Result<()> {
        stream.set_nodelay(true).ok();
        let (typ, payload) = tokio::time::timeout(self.cfg.handshake, read_frame_async(&mut stream, p::MAX_FRAME))
            .await
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "handshake"))??;
        if typ == p::T_FED_HELLO3 {
            return self.federation_game(stream, payload).await;
        }
        let header = match p::parse_header(&payload) {
            Ok(h) => h,
            Err("version") => { send_error(&mut stream, p::ERR_VERSION).await?; return Ok(()); }
            Err(_) => return Ok(()),
        };
        let body = &payload[header.size..];
        // Session codes, HUBS4, FIND and PRESENCE are MHGU's (lobby protocol 1, link protocol 4 and later).
        // MHXX sends lobby protocol 2 and link protocol 0x5802, but its list is still the old HUBS form.
        let v4 = header.server_proto == p::SERVER_PROTO && header.link_proto >= 4 && header.link_proto < p::PROTO_MH4U_US;
        match typ {
            p::T_LIST => self.list(&mut stream, header.link_proto, header.room, v4).await,
            p::T_HOST => self.host(stream, header.link_proto, header.room, body).await,
            p::T_ATTACH => {
                if body.len() < 8 { return Ok(()); }
                self.attach(stream, u64::from_le_bytes(body[..8].try_into().unwrap())).await
            }
            p::T_JOIN => {
                if body.len() < 8 { return Ok(()); }
                let mut code = None;
                if v4 && body.len() >= 8 + p::CODE_LEN && body[8..8 + p::CODE_LEN].iter().any(|b| *b != 0) {
                    code = Some(&body[8..8 + p::CODE_LEN]);
                }
                self.join(stream, header.link_proto, header.room, u64::from_le_bytes(body[..8].try_into().unwrap()), code, false, -1).await
            }
            p::T_FIND => {
                if !v4 || body.len() < p::CODE_LEN { return Ok(()); }
                let mut code = [0u8; p::CODE_LEN];
                code.copy_from_slice(&body[..p::CODE_LEN]);
                self.find(&mut stream, header.link_proto, code).await
            }
            p::T_PRESENCE => {
                if !v4 { return Ok(()); }
                self.presence(stream, body).await
            }
            _ => Ok(()),
        }
    }

    async fn auto_add_inbound(&self, id: &str, pk: [u8; 32], game: &str, control: &str) {
        if !self.cfg.auto || id.is_empty() || game.is_empty() { return; }
        let mut fed = self.fed.write().await;
        fed.set_peer_pub(id, pk);
        if fed.peers.len() >= 64 || fed.peers.iter().any(|p| p.id == id || p.addr == game) { return; }
        if !fed.allow.iter().any(|a| a == id) { fed.allow.push(id.to_string()); }
        fed.peers.push(crate::federation::Peer {
            addr: game.to_string(), id: id.to_string(),
            name: id.to_string(), control: control.to_string(),
        });
        drop(fed);
        self.save_state().await;
    }

    async fn gossip_loop(self: Arc<Self>) {
        loop {
            let n = self.fed.read().await.peers.len();
            let mut introduced = Vec::new();
            for idx in 0..n {
                let res = { let fed = self.fed.read().await; crate::federation::query_peers(&fed, &self.identity, idx).await };
                if let Ok(peers) = res { introduced.extend(peers); }
            }
            if !introduced.is_empty() {
                // Introductions are candidates for the admin page, whether or not -federation-auto is on.
                for p in &introduced {
                    self.add_candidate(&p.id, &p.name, &p.game_addr, &p.control_addr, [0u8; 32]).await;
                }
                let auto = self.fed.read().await.auto;
                if auto {
                    let mut added = false;
                    {
                        let mut fed = self.fed.write().await;
                        for p in &introduced {
                            if p.id.is_empty() || fed.peers.iter().any(|x| x.id == p.id || x.addr == p.game_addr) {
                                continue;
                            }
                            if fed.peers.len() >= 64 { break; }
                            if !fed.allow.iter().any(|a| a == &p.id) {
                                fed.allow.push(p.id.clone());
                            }
                            let name = if p.name.is_empty() { p.game_addr.clone() } else { p.name.clone() };
                            self.note(format!("federation: auto-added peer {name} at {}", p.game_addr));
                            fed.peers.push(crate::federation::Peer {
                                addr: p.game_addr.clone(), id: p.id.clone(), name, control: p.control_addr.clone(),
                            });
                            self.mark_candidate_configured(&p.id);
                            added = true;
                        }
                    }
                    if added {
                        self.save_state().await;
                    }
                }
            }
            tokio::time::sleep(Duration::from_secs(30)).await;
        }
    }

    async fn control_loop(self: Arc<Self>, listener: TcpListener) {
        loop {
            let Ok((tcp, _)) = listener.accept().await else { continue };
            let s = Arc::clone(&self);
            tokio::spawn(async move {
                let acceptor = { s.fed.read().await.tls_acceptor.clone() };
                let Ok(mut tls) = acceptor.accept(tcp).await else { return };
                let allow = s.allow_snapshot().await;
                let Ok((peer_id, peer_pk, game_ep, control_ep)) = crate::federation::server_handshake(&mut tls, &s.identity, &allow, &s.cfg.federation_name, &s.cfg.advertise).await else { return };
                s.auto_add_inbound(&peer_id, peer_pk, &game_ep, &control_ep).await;
                let peer_idx = s.peer_index_by_id(&peer_id).await;
                let (t, payload) = match read_frame_async_generic(&mut tls).await { Ok(v) => v, Err(_) => return };
                match t {
                    p::T_FED_LIST if payload.len() >= 16 => {
                        let mut room = [0u8; 16];
                        room.copy_from_slice(&payload[..16]);
                        let ads = s.local_ads(room).await;
                        let _ = write_frame_generic(&mut tls, &p::frame(p::T_FED_HUBS3, &[&p::encode_hubs3(&ads)])).await;
                    }
                    p::T_FED_FIND if payload.len() >= p::CODE_LEN => {
                        let mut code = [0u8; p::CODE_LEN];
                        code.copy_from_slice(&payload[..p::CODE_LEN]);
                        let ads = s.local_code_ads(code).await;
                        let _ = write_frame_generic(&mut tls, &p::frame(p::T_FED_HUBS3, &[&p::encode_hubs3(&ads)])).await;
                    }
                    p::T_FED_LIST_EXT if payload.len() >= 20 => {
                        let mut room = [0u8; 16];
                        room.copy_from_slice(&payload[..16]);
                        let depth = payload[18];
                        let (path, at) = parse_path(&payload, 19);
                        let qid: [u8; 8] = if at + 8 <= payload.len() {
                            payload[at..at + 8].try_into().unwrap()
                        } else {
                            rand::random()
                        };
                        let ads = s.list_ext_hubs(room, depth, path, qid).await;
                        let _ = write_frame_generic(&mut tls, &p::frame(p::T_FED_HUBS_EXT3, &[&p::encode_hubs3(&ads)])).await;
                    }
                    p::T_FED_FIND_EXT if payload.len() >= 10 => {
                        let mut code = [0u8; p::CODE_LEN];
                        code.copy_from_slice(&payload[..p::CODE_LEN]);
                        let depth = payload[8];
                        let (path, at) = parse_path(&payload, 9);
                        let qid: [u8; 8] = if at + 8 <= payload.len() {
                            payload[at..at + 8].try_into().unwrap()
                        } else {
                            rand::random()
                        };
                        let ads = s.find_ext_hubs(code, depth, path, qid).await;
                        let _ = write_frame_generic(&mut tls, &p::frame(p::T_FED_HUBS_EXT3, &[&p::encode_hubs3(&ads)])).await;
                    }
                    p::T_FED_PEERS3 => {
                        let peers = {
                            let fed = s.fed.read().await;
                            fed.peers.iter().filter_map(|p| {
                                let public = fed.peer_pub(&p.id)?;
                                if public == [0u8; 32] { return None; }
                                Some(p::PeerAd {
                                    id: p.id.clone(), public, game_addr: p.addr.clone(),
                                    control_addr: crate::federation::Fed::control_addr(p),
                                    name: p.name.clone(), issued_at: p::now_unix(),
                                })
                            }).collect::<Vec<_>>()
                        };
                        let payload = p::encode_peer_list(&peers);
                        let signed = p::sign_peer_list(&s.identity, &payload);
                        let _ = write_frame_generic(&mut tls, &p::frame(p::T_FED_PEERS3_SIG, &[&signed])).await;
                    }
                    p::T_FED_PUNCH_ASK | p::T_FED_PUNCH_ASK_EXT => {
                        if payload.len() < 12 {
                            let _ = send_error_generic(&mut tls, p::ERR_BAD_REQ).await;
                            return;
                        }
                        let key = (u32::from_le_bytes(payload[..4].try_into().unwrap()), u64::from_le_bytes(payload[4..12].try_into().unwrap()));
                        let ext = t == p::T_FED_PUNCH_ASK_EXT && payload.len() >= 14;
                        let (hops, back) = if ext { (payload[12], payload[13]) } else { (0, 0) };
                        s.serve_punch_ask(&mut tls, peer_idx, key, ext, hops, back).await;
                    }
                    p::T_FED_PUNCH_ADDR | p::T_FED_PUNCH_ADDR_EXT => {
                        if payload.len() < 26 {
                            let _ = send_error_generic(&mut tls, p::ERR_BAD_REQ).await;
                            return;
                        }
                        let key = (u32::from_le_bytes(payload[..4].try_into().unwrap()), u64::from_le_bytes(payload[4..12].try_into().unwrap()));
                        let Some((addr, dkey)) = crate::federation::parse_punch_addr(&payload) else { return };
                        let ext = t == p::T_FED_PUNCH_ADDR_EXT && payload.len() >= 28;
                        let (hops, back) = if ext { (payload[26], payload[27]) } else { (0, 0) };
                        s.serve_punch_addr(&mut tls, peer_idx, key, addr, dkey, ext, hops, back).await;
                    }
                    p::T_FED_PRESENCE_EXT => {
                        if payload.len() < 2 || !s.cfg.federation_presence {
                            let _ = send_error_generic(&mut tls, p::ERR_BAD_REQ).await;
                            return;
                        }
                        let depth = payload[0];
                        let rl = payload[1] as usize;
                        if payload.len() < 2 + rl { return; }
                        let requester = String::from_utf8_lossy(&payload[2..2 + rl]).into_owned();
                        let gen = s.presence_gen.fetch_add(1, Ordering::Relaxed) + 1;
                        if write_frame_generic(&mut tls, &p::frame(p::T_FED_OK, &[])).await.is_err() { return; }
                        s.presence_session(tls, gen, true, depth, requester, peer_id.clone(), peer_idx).await;
                    }
                    _ => {}
                }
            });
        }
    }

    async fn peer_index_by_id(&self, id: &str) -> i32 {
        let fed = self.fed.read().await;
        fed.peers.iter().position(|p| p.id == id).map(|i| i as i32).unwrap_or(-1)
    }

    async fn local_ads(&self, room: [u8; 16]) -> Vec<HubAd> {
        self.hubs.read().await.values().filter(|h| h.room == room).take(p::FED_HUBS_MAX)
            .map(|h| HubAd::sign(&self.identity, room, h.id, h.link_proto, h.code, h.info, 0)).collect()
    }

    async fn local_code_ads(&self, code: [u8; p::CODE_LEN]) -> Vec<HubAd> {
        let id = self.codes.lock().await.get(&code).copied();
        let hubs = self.hubs.read().await;
        id.and_then(|id| hubs.get(&id).map(|h| vec![HubAd::sign(&self.identity, h.room, h.id, h.link_proto, h.code, h.info, 0)])).unwrap_or_default()
    }

    fn list_ext_hubs(&self, room: [u8; 16], depth: u8, path: Vec<String>, qid: [u8; 8]) -> Pin<Box<dyn Future<Output = Vec<HubAd>> + Send + '_>> {
        Box::pin(async move {
            let mut out = self.local_ads(room).await;
            let max = self.cfg.transitive;
            if depth == 0 || max == 0 || path.iter().any(|x| x == &self.identity.id) { return out; }
            let depth = depth.min(max);
            if self.fed.read().await.query_seen(qid) { return out; }
            let mut seen: HashSet<(String, u64)> = out.iter().map(|a| (a.origin.clone(), a.hub_id)).collect();
            let mut next_path = path.clone();
            next_path.push(self.identity.id.clone());
            let n = self.fed.read().await.peers.len();
            for idx in 0..n {
                let peer_id = { self.fed.read().await.peers.get(idx).map(|p| p.id.clone()) };
                if let Some(id) = &peer_id {
                    if path.iter().any(|x| x == id) { continue; }
                }
                let res = {
                    let fed = self.fed.read().await;
                    crate::federation::query_hubs_ext(&fed, &self.identity, idx, room, depth - 1, &next_path, qid).await
                };
                let Ok(ads) = res else { continue };
                for mut ad in ads {
                    ad.hops = ad.hops.saturating_add(1);
                    if ad.hops > max { continue; }
                    if !ad.verify() { continue; }
                    if !seen.insert((ad.origin.clone(), ad.hub_id)) { continue; }
                    self.ingest_ad(idx, room, ad.clone()).await;
                    out.push(ad);
                    if out.len() >= p::FED_HUBS_MAX { return out; }
                }
            }
            out
        })
    }

    fn find_ext_hubs(&self, code: [u8; p::CODE_LEN], depth: u8, path: Vec<String>, qid: [u8; 8]) -> Pin<Box<dyn Future<Output = Vec<HubAd>> + Send + '_>> {
        Box::pin(async move {
            let mut out = self.local_code_ads(code).await;
            let max = self.cfg.transitive;
            if depth == 0 || max == 0 || path.iter().any(|x| x == &self.identity.id) { return out; }
            let depth = depth.min(max);
            if self.fed.read().await.query_seen(qid) { return out; }
            let mut seen: HashSet<(String, u64)> = out.iter().map(|a| (a.origin.clone(), a.hub_id)).collect();
            let mut next_path = path.clone();
            next_path.push(self.identity.id.clone());
            let n = self.fed.read().await.peers.len();
            for idx in 0..n {
                let peer_id = { self.fed.read().await.peers.get(idx).map(|p| p.id.clone()) };
                if let Some(id) = &peer_id {
                    if path.iter().any(|x| x == id) { continue; }
                }
                let res = {
                    let fed = self.fed.read().await;
                    crate::federation::query_code_ext(&fed, &self.identity, idx, code, depth - 1, &next_path, qid).await
                };
                let Ok(ads) = res else { continue };
                for mut ad in ads {
                    ad.hops = ad.hops.saturating_add(1);
                    if ad.hops > max { continue; }
                    if !ad.verify() { continue; }
                    if !seen.insert((ad.origin.clone(), ad.hub_id)) { continue; }
                    self.ingest_ad(idx, [0u8; 16], ad.clone()).await;
                    out.push(ad);
                    if out.len() >= p::FED_HUBS_MAX { return out; }
                }
            }
            out
        })
    }

    async fn ingest_ad(&self, peer: usize, room: [u8; 16], ad: HubAd) {
        let avoid: Vec<u64> = self.hubs.read().await.keys().copied().collect();
        let mut fed = self.fed.write().await;
        let alias = fed.alias_for(&ad.origin, ad.hub_id, &avoid);
        if let Some(old) = fed.remote.get_mut(&alias) {
            if old.ad.hops < ad.hops { old.seen = Instant::now(); return; }
        }
        fed.remote.insert(alias, crate::federation::RemoteAd { alias, peer, ad, room, seen: Instant::now() });
    }

    async fn refresh(&self, room: [u8; 16]) {
        const CACHE_TTL: std::time::Duration = std::time::Duration::from_secs(5);
        {
            let fed = self.fed.read().await;
            if let Some(t) = fed.cache.lock().unwrap().get(&room) {
                if t.elapsed() < CACHE_TTL {
                    return;
                }
            }
            if !fed.refreshing.lock().unwrap().insert(room) {
                return; // another search is already asking the peers
            }
        }
        let n = self.fed.read().await.peers.len();
        let mut all = Vec::new();
        let depth = self.cfg.transitive;
        let qid: [u8; 8] = rand::random();
        for idx in 0..n {
            let key = self.peer_key(idx).await;
            let started = Instant::now();
            let res = {
                let fed = self.fed.read().await;
                if depth > 0 {
                    crate::federation::query_hubs_ext(&fed, &self.identity, idx, room, depth, &[self.identity.id.clone()], qid).await
                } else {
                    crate::federation::query_hubs(&fed, &self.identity, idx, room).await
                }
            };
            let rtt = started.elapsed().as_millis().min(u64::MAX as u128) as u64;
            {
                let mut health = self.peer_health.lock().await;
                let h = health.entry(key.clone()).or_default();
                match &res {
                    Ok(ads) => {
                        h.online = true;
                        h.rtt_ms = rtt;
                        h.hubs = ads.len();
                        h.error.clear();
                    }
                    Err(e) => {
                        h.online = false;
                        h.error = e.to_string();
                    }
                }
            }
            match res {
                Ok(ads) => all.push((idx, ads)),
                Err(e) => {
                    eprintln!("[fed] list {} failed: {e}", idx);
                    self.note(format!("peer {key} query failed: {e}"));
                }
            }
        }
        let avoid: Vec<u64> = self.hubs.read().await.keys().copied().collect();
        let mut f = self.fed.write().await;
        for (idx, ads) in all {
            for ad in ads {
                if !ad.verify() { continue; }
                let mut ad = ad;
                if depth > 0 && ad.hops > depth { continue; }
                if ad.origin == self.identity.id { continue; }
                let aid = f.alias_for(&ad.origin, ad.hub_id, &avoid);
                if let Some(old) = f.remote.get_mut(&aid) {
                    if old.ad.hops < ad.hops {
                        old.seen = Instant::now();
                        continue;
                    }
                }
                f.remote.insert(aid, crate::federation::RemoteAd {
                    alias: aid, peer: idx, ad, room, seen: Instant::now(),
                });
            }
        }
        drop(f);
        let fed = self.fed.read().await;
        fed.cache.lock().unwrap().insert(room, Instant::now());
        fed.refreshing.lock().unwrap().remove(&room);
    }

    fn group(&self, proto: u16) -> u16 { proto } // link pool is added with settings

    async fn list(&self, stream: &mut TcpStream, link_proto: u16, room: [u8; 16], session: bool) -> std::io::Result<()> {
        self.refresh(room).await;
        let group = self.group(link_proto);
        let hubs = self.hubs.read().await;
        let mut entries = Vec::new();
        for h in hubs.values() {
            if h.room == room && self.group(h.link_proto) == group {
                entries.push((h.id, h.info, h.link_proto, h.code));
            }
        }
        drop(hubs);
        let mut remote = self.fed.write().await.in_room(&room);
        remote.truncate(self.cfg.list_max);
        for r in remote {
            entries.push((r.alias, r.ad.info, r.ad.link_proto, r.ad.code));
        }
        entries.sort_by_key(|e| e.0);
        entries.truncate(self.cfg.list_max);
        write_hubs(stream, session, &entries).await
    }

    async fn find(&self, stream: &mut TcpStream, _link_proto: u16, code: [u8; p::CODE_LEN]) -> std::io::Result<()> {
        let id = self.codes.lock().await.get(&code).copied();
        let hubs = self.hubs.read().await;
        let mut entries = Vec::new();
        if let Some(id) = id {
            if let Some(h) = hubs.get(&id) {
                entries.push((h.id, h.info, h.link_proto, h.code));
            }
        }
        drop(hubs);
        if entries.is_empty() {
            let n = self.fed.read().await.peers.len();
            let depth = self.cfg.transitive;
            let qid: [u8; 8] = rand::random();
            for idx in 0..n {
                let res = {
                    let fed = self.fed.read().await;
                    if depth > 0 {
                        crate::federation::query_code_ext(&fed, &self.identity, idx, code, depth, &[self.identity.id.clone()], qid).await
                    } else {
                        crate::federation::query_code(&fed, &self.identity, idx, code).await
                    }
                };
                if let Ok(ads) = res {
                    for mut ad in ads {
                        if !ad.verify() { continue; }
                        if depth > 0 && ad.hops > depth { continue; }
                        let avoid: Vec<u64> = self.hubs.read().await.keys().copied().collect();
                        let alias = { let mut fed = self.fed.write().await; fed.alias_for(&ad.origin, ad.hub_id, &avoid) };
                        let mut fed = self.fed.write().await;
                        fed.remote.insert(alias, crate::federation::RemoteAd { alias, peer: idx, ad: ad.clone(), room: [0u8; 16], seen: Instant::now() });
                        entries.push((alias, ad.info, ad.link_proto, ad.code));
                        break;
                    }
                }
                if !entries.is_empty() { break; }
            }
        }
        write_hubs(stream, true, &entries).await
    }

    async fn host(self: Arc<Self>, stream: TcpStream, link_proto: u16, room: [u8; 16], body: &[u8]) -> std::io::Result<()> {
        if body.len() < p::NETINFO_SIZE || !p::info_ok(&body[..p::NETINFO_SIZE]) {
            let mut s = stream;
            send_error(&mut s, p::ERR_BAD_REQ).await?;
            return Ok(());
        }
        let mut info = [0u8; p::NETINFO_SIZE];
        info.copy_from_slice(&body[..p::NETINFO_SIZE]);
        let mut code = [0u8; p::CODE_LEN];
        if body.len() >= p::NETINFO_SIZE + p::CODE_LEN {
            let raw = &body[p::NETINFO_SIZE..p::NETINFO_SIZE + p::CODE_LEN];
            if raw.iter().any(|b| *b != 0) {
                if !p::code_ok(raw) {
                    let mut s = stream;
                    send_error(&mut s, p::ERR_BAD_REQ).await?;
                    return Ok(());
                }
                code.copy_from_slice(raw);
            }
        }
        let has_code = code.iter().any(|b| *b != 0);
        let (mut reader, mut writer) = stream.into_split();
        let mut hubs = self.hubs.write().await;
        let mut codes = self.codes.lock().await;
        if has_code {
            if let Some(old) = codes.get(&code).copied() {
                if let Some(h) = hubs.get(&old) {
                    if h.info[p::NI_SESSION_ID..p::NI_BSSID + 6] != info[p::NI_SESSION_ID..p::NI_BSSID + 6] {
                        drop(hubs); drop(codes);
                        send_error_owned(&mut writer, p::ERR_CODE_TAKEN).await?;
                        return Ok(());
                    }
                }
            }
        }
        if hubs.len() >= self.cfg.max_hubs {
            drop(hubs); drop(codes);
            send_error_owned(&mut writer, p::ERR_BUSY).await?;
            return Ok(());
        }
        let mut id = 0u64;
        while id == 0 || hubs.contains_key(&id) { id = self.rand64(); }
        let (tx, mut rx) = mpsc::channel::<Vec<u8>>(16);
        hubs.insert(id, Hub { id, room, link_proto, code, info, out: tx, joins: 0, created: Instant::now() });
        if has_code { codes.insert(code, id); }
        drop(hubs); drop(codes);
        self.note(format!("hub {id:016x} up (room {}, link {link_proto})", p::room_name(&room)));

        write_frame_owned(&mut writer, &p::frame(p::T_HOSTED, &[&id.to_le_bytes()])).await?;
        let ping = self.cfg.ping_every;
        tokio::spawn(async move {
            loop {
                let data = tokio::select! {
                    Some(d) = rx.recv() => d,
                    _ = tokio::time::sleep(ping) => p::frame(p::T_PING, &[]),
                };
                if write_frame_owned(&mut writer, &data).await.is_err() { break; }
            }
        });
        loop {
            let frame = tokio::time::timeout(ping * 3, read_frame_async_owned(&mut reader)).await;
            let Ok(Ok((t, payload))) = frame else { break };
            match t {
                p::T_UPDATE if p::info_ok(&payload) => {
                    if let Some(h) = self.hubs.write().await.get_mut(&id) {
                        h.info.copy_from_slice(&payload);
                    }
                }
                p::T_PING => {}
                _ => break,
            }
        }
        if let Some(h) = self.hubs.write().await.remove(&id) {
            if has_code { self.codes.lock().await.remove(&h.code); }
            self.note(format!("hub {id:016x} down (room {})", p::room_name(&h.room)));
        }
        Ok(())
    }

    async fn federation_game(self: Arc<Self>, mut stream: TcpStream, hello: Vec<u8>) -> std::io::Result<()> {
        let allow = self.allow_snapshot().await;
        let Ok((peer_id, peer_pk, game_ep, control_ep)) = crate::federation::server_auth(&mut stream, &self.identity, &allow, &hello, &self.cfg.federation_name, &self.cfg.advertise).await else {
            return Ok(());
        };
        self.auto_add_inbound(&peer_id, peer_pk, &game_ep, &control_ep).await;
        let peer_idx = self.peer_index_by_id(&peer_id).await;
        let Ok((t, payload)) = read_frame_async_generic(&mut stream).await else { return Ok(()) };
        if t == p::T_FED_JOIN {
            if payload.len() < 27 { return Ok(()); }
            let mut room = [0u8; 16];
            room.copy_from_slice(&payload[..16]);
            let link_proto = u16::from_le_bytes([payload[16], payload[17]]);
            let hub = u64::from_le_bytes(payload[18..26].try_into().unwrap());
            let has = payload[26] != 0;
            let code = if has && payload.len() >= 27 + p::CODE_LEN { Some(payload[27..27 + p::CODE_LEN].to_vec()) } else { None };
            return self.join(stream, link_proto, room, hub, code.as_deref(), true, peer_idx).await;
        }
        if t == p::T_FED_JOIN_EXT {
            if payload.len() < 20 + 8 + 1 + p::CODE_LEN { return Ok(()); }
            let mut room = [0u8; 16];
            room.copy_from_slice(&payload[..16]);
            let link_proto = u16::from_le_bytes([payload[16], payload[17]]);
            let hops = payload[18];
            let olen = payload[19] as usize;
            let mut at = 20usize;
            if at + olen + 8 + 1 + p::CODE_LEN > payload.len() { return Ok(()); }
            let origin = String::from_utf8_lossy(&payload[at..at + olen]).into_owned();
            at += olen;
            let hub = u64::from_le_bytes(payload[at..at + 8].try_into().unwrap());
            at += 8;
            let has = payload[at] != 0; at += 1;
            let code = if has && at + p::CODE_LEN <= payload.len() { Some(payload[at..at + p::CODE_LEN].to_vec()) } else { None };
            if origin == self.identity.id {
                return self.join(stream, link_proto, room, hub, code.as_deref(), true, peer_idx).await;
            }
            if hops == 0 || hops > self.cfg.transitive {
                let mut s = stream; send_error(&mut s, p::ERR_NOT_FOUND).await?; return Ok(());
            }
            let mut remote = self.fed.read().await.remote.values().find(|r| r.ad.origin == origin && r.ad.hub_id == hub).cloned();
            if remote.is_none() && self.cfg.transitive > 0 {
                let qid: [u8; 8] = rand::random();
                self.list_ext_hubs(room, self.cfg.transitive, vec![self.identity.id.clone()], qid).await;
                remote = self.fed.read().await.remote.values().find(|r| r.ad.origin == origin && r.ad.hub_id == hub).cloned();
                if remote.is_none() && code.is_some() {
                    let mut c8 = [0u8; p::CODE_LEN];
                    c8.copy_from_slice(code.as_ref().unwrap());
                    self.find_ext_hubs(c8, self.cfg.transitive, vec![self.identity.id.clone()], qid).await;
                    remote = self.fed.read().await.remote.values().find(|r| r.ad.origin == origin && r.ad.hub_id == hub).cloned();
                }
            }
            let Some(remote) = remote else { let mut s = stream; send_error(&mut s, p::ERR_NOT_FOUND).await?; return Ok(()); };
            return self.federation_join(stream, remote, room, link_proto, code.as_deref(), true, peer_idx, Some(hops - 1)).await;
        }
        Ok(())
    }

    async fn federation_join(
        self: Arc<Self>,
        mut player: TcpStream,
        remote: crate::federation::RemoteAd,
        room: [u8; 16],
        link_proto: u16,
        code: Option<&[u8]>,
        fed_player: bool,
        src_peer: i32,
        budget: Option<u8>,
    ) -> std::io::Result<()> {
        let peer = { self.fed.read().await.peers.get(remote.peer).cloned() };
        let Some(peer) = peer else { send_error(&mut player, p::ERR_NOT_FOUND).await?; return Ok(()); };
        let invited = code.map(|c| p::code_ok(c) && remote.ad.code.iter().any(|b| *b != 0) && c == &remote.ad.code[..]).unwrap_or(false);
        if !invited && remote.ad.room != room {
            send_error(&mut player, p::ERR_NOT_FOUND).await?;
            return Ok(());
        }
        let mut stream = match TcpStream::connect(&peer.addr).await {
            Ok(s) => s,
            Err(_) => { send_error(&mut player, p::ERR_NO_ANSWER).await?; return Ok(()); }
        };
        let (game_ep, control_ep) = { let f = self.fed.read().await; (f.game_endpoint.clone(), f.control_endpoint.clone()) };
        if crate::federation::client_handshake(&mut stream, &self.identity, &peer.id, &self.cfg.federation_name, &game_ep, &control_ep).await.is_err() {
            send_error(&mut player, p::ERR_NO_ANSWER).await?;
            return Ok(());
        }
        let mut code8 = [0u8; p::CODE_LEN];
        let has = if let Some(c) = code { if p::code_ok(c) { code8.copy_from_slice(&c[..p::CODE_LEN]); 1u8 } else { 0 } } else { 0 };
        let hops = budget.unwrap_or(remote.ad.hops) as u8;
        let mut req = Vec::new();
        req.extend_from_slice(&room);
        req.extend_from_slice(&link_proto.to_le_bytes());
        if remote.ad.hops > 0 || budget.is_some() {
            req.push(hops);
            let ob = remote.ad.origin.as_bytes();
            req.push(ob.len().min(255) as u8);
            req.extend_from_slice(&ob[..ob.len().min(255)]);
            req.extend_from_slice(&remote.ad.hub_id.to_le_bytes());
            req.push(has);
            req.extend_from_slice(&code8);
            write_frame_generic(&mut stream, &p::frame(p::T_FED_JOIN_EXT, &[&req])).await?;
        } else {
            req.extend_from_slice(&remote.ad.hub_id.to_le_bytes());
            req.push(has);
            req.extend_from_slice(&code8);
            write_frame_generic(&mut stream, &p::frame(p::T_FED_JOIN, &[&req])).await?;
        }
        let (t, payload) = read_frame_async_generic(&mut stream).await?;
        if t == p::T_ERROR {
            let code = payload.get(..4).map(|b| u32::from_le_bytes(b.try_into().unwrap())).unwrap_or(p::ERR_NOT_FOUND);
            send_error(&mut player, code).await?;
            return Ok(());
        }
        if t != p::T_SPLICED || payload.len() < 12 {
            send_error(&mut player, p::ERR_NO_ANSWER).await?;
            return Ok(());
        }
        let remote_pair = u32::from_le_bytes(payload[..4].try_into().unwrap());
        let remote_secret = u64::from_le_bytes(payload[4..12].try_into().unwrap());
        let local_pair = loop {
            if remote_pair != 0 && !self.pairs.lock().await.contains_key(&remote_pair) && !self.bridges.lock().await.contains_key(&remote_pair) {
                break remote_pair;
            }
            let x = self.rand64() as u32;
            if x != 0 && !self.pairs.lock().await.contains_key(&x) && !self.bridges.lock().await.contains_key(&x) { break x; }
        };
        let local_secret = self.rand64() | 1;
        let peer_udp = match tokio::net::lookup_host(&peer.addr).await.ok().and_then(|mut it| it.next()) {
            Some(a) => a,
            None => { send_error(&mut player, p::ERR_NOT_FOUND).await?; return Ok(()); }
        };
        let local_peer = if fed_player { src_peer } else { -1 };
        let bridge = Arc::new(Bridge { local: local_pair, local_secret, remote: remote_pair, remote_secret, peer_udp, peer: remote.peer as i32, local_peer, player_is_peer: fed_player, hops: remote.ad.hops, player: Mutex::new(None) });
        self.bridges.lock().await.insert(local_pair, Arc::clone(&bridge));
        self.bridge_by_remote.lock().await.insert((remote_pair, remote_secret), local_pair);
        write_frame_async(&mut player, &p::frame(p::T_SPLICED, &[&local_pair.to_le_bytes(), &local_secret.to_le_bytes()])).await?;
        let mut reg = Vec::new();
        reg.extend_from_slice(p::UDP_MAGIC);
        reg.extend_from_slice(&remote_pair.to_le_bytes());
        reg.extend_from_slice(&remote_secret.to_le_bytes());
        let _ = self.udp.send_to(&reg, peer_udp).await;
        self.federated_joins.fetch_add(1, Ordering::Relaxed);
        self.note(format!("federated join hub {:016x} via peer {}", remote.ad.hub_id, remote.peer));
        let counter = Arc::clone(&self.federated_bytes);
        let mut counted_player = Counted::new(player, Arc::clone(&counter));
        let mut counted_remote = Counted::new(stream, counter);
        let _ = tokio::io::copy_bidirectional(&mut counted_player, &mut counted_remote).await;
        self.bridges.lock().await.remove(&local_pair);
        self.bridge_by_remote.lock().await.remove(&(remote_pair, remote_secret));
        Ok(())
    }

    async fn join(self: Arc<Self>, mut player: TcpStream, link_proto: u16, room: [u8; 16], id: u64, code: Option<&[u8]>, fed_player: bool, src_peer: i32) -> std::io::Result<()> {
        let local = self.hubs.read().await.contains_key(&id);
        if !local {
            let remote = { self.fed.read().await.remote.get(&id).cloned() };
            if let Some(remote) = remote {
                return self.federation_join(player, remote, room, link_proto, code, fed_player, src_peer, None).await;
            }
            send_error(&mut player, p::ERR_NOT_FOUND).await?;
            return Ok(());
        }
        let (tx, rx) = oneshot::channel();
        let hub_out = {
            let mut hubs = self.hubs.write().await;
            let Some(hub) = hubs.get_mut(&id) else { send_error(&mut player, p::ERR_NOT_FOUND).await?; return Ok(()); };
            let invited = code.map(|c| p::code_ok(c) && c == &hub.code[..]).unwrap_or(false);
            if (!invited && hub.room != room) || hub.link_proto != link_proto {
                send_error(&mut player, p::ERR_NOT_FOUND).await?;
                return Ok(());
            }
            if hub.joins >= p::MAX_NODES as usize - 1 { send_error(&mut player, p::ERR_BUSY).await?; return Ok(()); }
            hub.joins += 1;
            hub.out.clone()
        };
        let mut ticket = 0u64;
        while ticket == 0 || self.pending.lock().await.contains_key(&ticket) { ticket = self.rand64(); }
        self.pending.lock().await.insert(ticket, Pending { host: tx });
        if hub_out.send(p::frame(p::T_INCOMING, &[&ticket.to_le_bytes()])).await.is_err() {
            self.pending.lock().await.remove(&ticket);
            send_error(&mut player, p::ERR_BUSY).await?;
            return Ok(());
        }
        let host = match tokio::time::timeout(self.cfg.handshake, rx).await {
            Ok(Ok(s)) => s,
            _ => { send_error(&mut player, p::ERR_NO_ANSWER).await?; return Ok(()); }
        };
        let pair_id = loop { let x = self.rand64() as u32; if x != 0 && !self.pairs.lock().await.contains_key(&x) { break x; } };
        let secrets = [self.rand64(), self.rand64()];
        self.pairs.lock().await.insert(pair_id, Arc::new(Pair { state: Mutex::new(PairState {
            secrets,
            dkey: self.rand64() | 1,
            addrs: [None, None],
            direct: [false, false],
            hub: id,
            fed_player,
            peer: src_peer,
            started: Instant::now(),
        }) }));
        let mut host = host;
        write_frame_async(&mut host, &p::frame(p::T_SPLICED, &[&pair_id.to_le_bytes(), &secrets[0].to_le_bytes()])).await?;
        write_frame_async(&mut player, &p::frame(p::T_SPLICED, &[&pair_id.to_le_bytes(), &secrets[1].to_le_bytes()])).await?;
        self.note(format!("join hub {id:016x} (room {})", p::room_name(&room)));
        let _ = tokio::io::copy_bidirectional(&mut host, &mut player).await;
        self.pairs.lock().await.remove(&pair_id);
        if let Some(h) = self.hubs.write().await.get_mut(&id) { h.joins = h.joins.saturating_sub(1); }
        Ok(())
    }

    async fn attach(&self, mut stream: TcpStream, ticket: u64) -> std::io::Result<()> {
        let pending = self.pending.lock().await.remove(&ticket);
        match pending {
            Some(p) => { let _ = p.host.send(stream); }
            None => send_error(&mut stream, p::ERR_NOT_FOUND).await?,
        }
        Ok(())
    }

    // ---- PRESENCE / friends -------------------------------------------------

    async fn presence(&self, mut stream: TcpStream, body: &[u8]) -> std::io::Result<()> {
        const FIXED: usize = 32 + 1 + p::CODE_LEN + 1;
        if body.len() < FIXED { return send_error(&mut stream, p::ERR_BAD_REQ).await; }
        let n = body[FIXED - 1] as usize;
        let end = FIXED + n * p::FRIEND_LEN;
        if body.len() < end { return send_error(&mut stream, p::ERR_BAD_REQ).await; }
        let id = p::friend_id(&body[..32]);
        let state = body[32];
        let mut code = [0u8; p::CODE_LEN];
        code.copy_from_slice(&body[33..33 + p::CODE_LEN]);
        if !p::code_ok(&code) { code = [0u8; p::CODE_LEN]; }
        let mut name = String::new();
        let mut removed: HashSet<[u8; p::FRIEND_LEN]> = HashSet::new();
        if body.len() > end {
            let nl = body[end] as usize;
            if body.len() >= end + 1 + nl {
                name = p::clean_name(&body[end + 1..end + 1 + nl]);
                let at = end + 1 + nl;
                if body.len() > at {
                    let m = (body[at] as usize).min((body.len() - at - 1) / p::FRIEND_LEN).min(p::FRIEND_MAX);
                    for i in 0..m {
                        let mut f = [0u8; p::FRIEND_LEN];
                        f.copy_from_slice(&body[at + 1 + i * p::FRIEND_LEN..at + 1 + (i + 1) * p::FRIEND_LEN]);
                        removed.insert(f);
                    }
                }
            }
        }
        let mut friends = HashSet::new();
        for i in 0..n.min(p::FRIEND_MAX) {
            let mut f = [0u8; p::FRIEND_LEN];
            f.copy_from_slice(&body[FIXED + i * p::FRIEND_LEN..FIXED + (i + 1) * p::FRIEND_LEN]);
            if f != id { friends.insert(f); }
        }
        let now = Instant::now();
        let ttl = Duration::from_secs(self.cfg.presence_ttl_secs);
        let mut count = 0usize;
        let mut out: Vec<u8> = Vec::new();
        let mut tail: Vec<u8> = Vec::new();
        {
            let mut store = self.presence.lock().await;
            if !store.online.contains_key(&id) && store.online.len() >= self.cfg.max_presence {
                Self::prune_presence_locked(&mut store, ttl, self.identity.id.as_str());
                if store.online.len() >= self.cfg.max_presence {
                    drop(store);
                    return send_error(&mut stream, p::ERR_BUSY).await;
                }
            }
            if let Some(old) = store.online.get(&id).cloned() {
                Self::unlist_locked(&mut store, &id, &old.friends, &friends);
            }
            for f in &friends {
                store.listed_by.entry(*f).or_default().entry(id).or_insert(now);
            }
            store.online.insert(id, LocalPresence {
                friends: friends.clone(), removed: removed.clone(), state, code, name: name.clone(), seen: Some(now),
            });
            let mut gone: Vec<[u8; p::FRIEND_LEN]> = Vec::new();
            let mut answered = HashSet::new();
            for f in &friends {
                let Some(o) = store.online.get(f) else { continue };
                if o.seen.map(|s| now.duration_since(s) > ttl).unwrap_or(true) { continue; }
                answered.insert(*f);
                if o.removed.contains(&id) { gone.push(*f); continue; }
                if !o.friends.contains(&id) || o.state == p::STATE_HIDDEN { continue; } // (appearing offline: as if it weren't online)
                out.extend_from_slice(f);
                out.push(o.state);
                out.extend_from_slice(&o.code);
                count += 1;
            }
            for f in &friends {
                if answered.contains(f) { continue; }
                let Some(r) = store.remote.get(f) else { continue };
                if r.hops > self.cfg.transitive || now.duration_since(r.seen) > ttl { continue; }
                if r.removed.contains(&id) { gone.push(*f); continue; }
                if !r.friends.contains(&id) || r.state == p::STATE_HIDDEN { continue; } // (the same, from a federation peer)
                out.extend_from_slice(f);
                out.push(r.state);
                out.extend_from_slice(&r.code);
                count += 1;
            }
            let mut reqs: Vec<([u8; p::FRIEND_LEN], String, Instant)> = Vec::new();
            let mut req_ids = HashSet::new();
            if let Some(list) = store.listed_by.get(&id) {
                for (rid, since) in list {
                    if friends.contains(rid) { continue; }
                    let Some(o) = store.online.get(rid) else { continue };
                    if o.seen.map(|s| now.duration_since(s) > ttl).unwrap_or(true) { continue; }
                    req_ids.insert(*rid);
                    reqs.push((*rid, o.name.clone(), *since));
                }
            }
            for (rid, r) in &store.remote {
                if rid == &id || friends.contains(rid) || req_ids.contains(rid) || store.online.contains_key(rid) { continue; }
                if r.hops > self.cfg.transitive || now.duration_since(r.seen) > ttl { continue; }
                if r.removed.contains(&id) || !r.friends.contains(&id) { continue; }
                reqs.push((*rid, r.name.clone(), r.seen));
            }
            drop(store);
            reqs.sort_by(|a, b| b.2.cmp(&a.2));
            reqs.truncate(16);
            tail.push(reqs.len() as u8);
            for (rid, rname, _) in &reqs {
                tail.extend_from_slice(rid);
                let nb = rname.as_bytes();
                let nb = &nb[..nb.len().min(255)];
                tail.push(nb.len() as u8);
                tail.extend_from_slice(nb);
            }
            if !gone.is_empty() {
                tail.push(gone.len() as u8);
                for f in &gone { tail.extend_from_slice(f); }
            }
            count = count.min(255);
        }
        self.broadcast_presence(p::PresenceUpdate {
            id, state, code, friends: friends.into_iter().collect(), removed: removed.into_iter().collect(),
            name, origin: self.identity.id.clone(), hops: 0, gone: false,
        }, false).await;
        write_frame_async(&mut stream, &p::frame(p::T_FRIENDS, &[&[count as u8], &out, &tail])).await
    }

    fn unlist_locked(store: &mut PresenceStore, who: &[u8; p::FRIEND_LEN], old: &HashSet<[u8; p::FRIEND_LEN]>, keep: &HashSet<[u8; p::FRIEND_LEN]>) {
        for f in old {
            if keep.contains(f) { continue; }
            if let Some(m) = store.listed_by.get_mut(f) {
                m.remove(who);
                if m.is_empty() { store.listed_by.remove(f); }
            }
        }
    }

    fn prune_presence_locked(store: &mut PresenceStore, ttl: Duration, self_id: &str) -> Vec<p::PresenceUpdate> {
        let now = Instant::now();
        let expired: Vec<[u8; p::FRIEND_LEN]> = store.online.iter()
            .filter(|(_, p)| p.seen.map(|s| now.duration_since(s) > ttl).unwrap_or(true))
            .map(|(id, _)| *id).collect();
        let mut gone = Vec::new();
        for id in expired {
            if let Some(p) = store.online.remove(&id) {
                let keep = HashSet::new();
                Self::unlist_locked(store, &id, &p.friends, &keep);
                gone.push(p::PresenceUpdate { id, origin: self_id.to_string(), hops: 0, gone: true, ..Default::default() });
            }
        }
        let expired: Vec<[u8; p::FRIEND_LEN]> = store.remote.iter()
            .filter(|(_, r)| now.duration_since(r.seen) > ttl).map(|(id, _)| *id).collect();
        for id in expired {
            if let Some(r) = store.remote.remove(&id) {
                gone.push(p::PresenceUpdate { id, origin: r.origin, hops: r.hops, gone: true, ..Default::default() });
            }
        }
        gone
    }

    async fn broadcast_presence(&self, update: p::PresenceUpdate, tombstones_only: bool) {
        let subs = self.presence_subs.lock().await;
        for sub in subs.values() {
            if tombstones_only && !sub.ext { continue; }
            let _ = sub.tx.send(update.clone());
        }
    }

    async fn forward_remote(&self, update: &p::PresenceUpdate, source: &str) {
        if update.origin.is_empty() || update.origin == self.identity.id { return; }
        let max = self.cfg.transitive;
        if max == 0 { return; }
        let subs = self.presence_subs.lock().await;
        for sub in subs.values() {
            if !sub.ext || sub.requester == update.origin || sub.requester == source
                || sub.source_tag == source || sub.source_tag == update.origin { continue; }
            let hops = update.hops.saturating_add(1);
            if hops > sub.depth || hops > max { continue; }
            let mut out = update.clone();
            out.hops = hops;
            let _ = sub.tx.send(out);
        }
    }

    async fn presence_loop(self: Arc<Self>) {
        loop {
            if !self.cfg.federation_presence { return; }
            {
                let mut store = self.presence.lock().await;
                let ttl = Duration::from_secs(self.cfg.presence_ttl_secs);
                let gone = Self::prune_presence_locked(&mut store, ttl, self.identity.id.as_str());
                drop(store);
                for u in gone { self.forward_remote(&u, "").await; self.broadcast_presence(u, true).await; }
            }
            let peers = self.fed.read().await.peers.len();
            for idx in 0..peers {
                let id = { self.fed.read().await.peers.get(idx).map(|p| p.id.clone()) };
                let Some(id) = id else { continue };
                let mut running = self.presence_running.lock().await;
                if running.insert(id.clone()) {
                    let s = Arc::clone(&self);
                    tokio::spawn(async move { s.presence_link(idx).await; });
                }
            }
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    }

    async fn presence_link(self: Arc<Self>, idx: usize) {
        loop {
            let this = Arc::clone(&self);
            if !this.cfg.federation_presence { return; }
            let (peer_id, depth) = {
                let fed = this.fed.read().await;
                match fed.peers.get(idx) { Some(p) => (p.id.clone(), this.cfg.transitive), None => return }
            };
            if let Ok((mut tls, _)) = {
                let fed = this.fed.read().await;
                crate::federation::control_connect(&fed, &this.identity, idx).await
            } {
                let mut payload = Vec::new();
                payload.push(depth);
                let id = this.identity.id.as_bytes();
                payload.push(id.len().min(255) as u8);
                payload.extend_from_slice(&id[..id.len().min(255)]);
                if write_frame_generic(&mut tls, &p::frame(p::T_FED_PRESENCE_EXT, &[&payload])).await.is_ok() {
                    if let Ok((t, _)) = read_frame_async_generic(&mut tls).await {
                        if t == p::T_FED_OK {
                            let gen = this.presence_gen.fetch_add(1, Ordering::Relaxed) + 1;
                            let me = this.identity.id.clone();
                            this.presence_session(tls, gen, true, depth, me, peer_id, idx as i32).await;
                        }
                    }
                }
            }
            tokio::time::sleep(Duration::from_secs(10)).await;
        }
    }

    async fn presence_session<S>(self: Arc<Self>, stream: S, gen: u64, ext: bool, depth: u8, requester: String, peer_tag: String, _peer_idx: i32)
    where S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin + 'static {
        let (mut reader, mut writer) = tokio::io::split(stream);
        let (tx, mut rx) = mpsc::unbounded_channel::<p::PresenceUpdate>();
        let sub_id = self.next_sub.fetch_add(1, Ordering::Relaxed) + 1;
        let max = self.cfg.transitive;
        let mut snapshot: Vec<p::PresenceUpdate> = Vec::new();
        let mut local_ids = HashSet::new();
        {
            let store = self.presence.lock().await;
            for (id, p) in &store.online {
                local_ids.insert(*id);
                snapshot.push(p::PresenceUpdate {
                    id: *id, state: p.state, code: p.code,
                    friends: p.friends.iter().copied().collect(), removed: p.removed.iter().copied().collect(),
                    name: p.name.clone(), origin: self.identity.id.clone(), hops: 0, gone: false,
                });
            }
        }
        if ext && max > 0 {
            let store = self.presence.lock().await;
            let maxd = depth.min(max);
            for (id, r) in &store.remote {
                if local_ids.contains(id) || r.origin == requester || r.origin == self.identity.id
                    || r.source == requester || r.source == peer_tag { continue; }
                let hops = r.hops.saturating_add(1);
                if hops > maxd { continue; }
                snapshot.push(p::PresenceUpdate {
                    id: *id, state: r.state, code: r.code,
                    friends: r.friends.iter().copied().collect(), removed: r.removed.iter().copied().collect(),
                    name: r.name.clone(), origin: r.origin.clone(), hops, gone: false,
                });
            }
        }
        self.presence_subs.lock().await.insert(sub_id, PresenceSub {
            ext, depth, requester: requester.clone(), source_tag: peer_tag.clone(), tx,
        });
        let wt = tokio::spawn(async move {
            let mut at = 0usize;
            while at < snapshot.len() {
                let end = (at + 128).min(snapshot.len());
                if write_frame_generic(&mut writer, &p::frame(p::T_FED_PRESENCE_UPDATE_EXT, &[&p::encode_presence_updates(&snapshot[at..end], true)])).await.is_err() { return; }
                at = end;
            }
            if write_frame_generic(&mut writer, &p::frame(p::T_FED_PRESENCE_UPDATE_EXT, &[&p::encode_presence_updates(&[], true)])).await.is_err() { return; }
            loop {
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_secs(20)) => {
                        if write_frame_generic(&mut writer, &p::frame(p::T_FED_PRESENCE_UPDATE_EXT, &[&p::encode_presence_updates(&[], true)])).await.is_err() { return; }
                    }
                    item = rx.recv() => {
                        let Some(first) = item else { return };
                        let mut batch = vec![first];
                        while batch.len() < 128 { match rx.try_recv() { Ok(v) => batch.push(v), Err(_) => break } }
                        if write_frame_generic(&mut writer, &p::frame(p::T_FED_PRESENCE_UPDATE_EXT, &[&p::encode_presence_updates(&batch, true)])).await.is_err() { return; }
                    }
                }
            }
        });
        loop {
            let frame = tokio::time::timeout(Duration::from_secs(120), read_frame_async_generic(&mut reader)).await;
            let Ok(Ok((t, payload))) = frame else { break };
            let base = t == p::T_FED_PRESENCE_UPDATE;
            if !base && t != p::T_FED_PRESENCE_UPDATE_EXT { break; }
            let updates = p::parse_presence_updates(&payload, !base);
            for mut u in updates {
                if base || u.origin.is_empty() { u.origin = peer_tag.clone(); u.hops = 0; }
                if u.origin == self.identity.id || u.hops > max { continue; }
                let mut forward = Vec::new();
                {
                    let mut store = self.presence.lock().await;
                    if u.gone {
                        if let Some(old) = store.remote.get(&u.id) {
                            if old.origin == u.origin && old.hops >= u.hops {
                                let old = old.clone();
                                store.remote.remove(&u.id);
                                forward.push((p::PresenceUpdate { id: u.id, origin: old.origin, hops: old.hops, gone: true, ..Default::default() }, old.source));
                            }
                        }
                        drop(store);
                        for (f, src) in forward { self.forward_remote(&f, &src).await; self.broadcast_presence(f, true).await; }
                        continue;
                    }
                    if store.remote.len() >= self.cfg.max_presence && !store.remote.contains_key(&u.id) { continue; }
                    if let Some(old) = store.remote.get_mut(&u.id) {
                        if u.hops > old.hops { old.seen = Instant::now(); continue; }
                    }
                    store.remote.insert(u.id, RemotePresence {
                        gen, origin: u.origin.clone(), source: peer_tag.clone(), hops: u.hops,
                        state: u.state, code: u.code, friends: u.friends.iter().copied().collect(),
                        removed: u.removed.iter().copied().collect(), name: u.name.clone(), seen: Instant::now(),
                    });
                }
                self.forward_remote(&u, &peer_tag).await;
            }
        }
        wt.abort();
        self.presence_subs.lock().await.remove(&sub_id);
        let mut gone = Vec::new();
        {
            let mut store = self.presence.lock().await;
            let ids: Vec<[u8; p::FRIEND_LEN]> = store.remote.iter().filter(|(_, r)| r.gen == gen).map(|(id, _)| *id).collect();
            for id in ids {
                if let Some(r) = store.remote.remove(&id) {
                    gone.push((p::PresenceUpdate { id, origin: r.origin, hops: r.hops, gone: true, ..Default::default() }, r.source));
                }
            }
        }
        for (u, src) in gone { self.forward_remote(&u, &src).await; self.broadcast_presence(u, true).await; }
    }

    // ---- federated direct UDP (hole punching) -----------------------------

    fn punch_ttl(&self) -> u8 {
        if self.cfg.transitive > 0 { self.cfg.transitive + 1 } else { 1 }
    }

    async fn punch_state(&self, key: (u32, u64)) -> Arc<Punch> {
        let mut punches = self.punches.lock().await;
        punches.entry(key).or_insert_with(|| Arc::new(Punch { state: Mutex::new(PunchState {
            peer: -1, local_pair: 0, local_secret: 0, local_addr: None, remote_addr: None,
            local_asked: false, remote_asked: false, sent_addr: None, hops: 0, dkey: 0,
        }) })).clone()
    }

    /// Resolve a bridge key to either a local game (answer MHGP) or the next hop of a chain.
    async fn punch_resolve(&self, key: (u32, u64)) -> Option<(bool, u32, u64, Option<SocketAddr>, i32, (u32, u64), u8)> {
        if let Some(local) = self.bridge_by_remote.lock().await.get(&key).copied() {
            if let Some(b) = self.bridges.lock().await.get(&local).cloned() {
                if b.player_is_peer {
                    if b.local_peer >= 0 {
                        return Some((false, 0, 0, None, b.local_peer, (b.local, b.local_secret), b.hops));
                    }
                } else {
                    return Some((true, b.local, b.local_secret, *b.player.lock().await, b.peer, (0, 0), b.hops));
                }
            }
        }
        if let Some(b) = self.bridges.lock().await.get(&key.0).cloned() {
            if b.local_secret == key.1 {
                if b.player_is_peer {
                    if b.peer >= 0 {
                        return Some((false, 0, 0, None, b.peer, (b.remote, b.remote_secret), b.hops));
                    }
                } else {
                    return Some((true, b.local, b.local_secret, *b.player.lock().await, b.peer, (0, 0), b.hops));
                }
            }
        }
        if let Some(p) = self.pairs.lock().await.get(&key.0).cloned() {
            let st = p.state.lock().await;
            if st.fed_player && st.secrets[1] == key.1 {
                return Some((true, key.0, st.secrets[0], st.addrs[0], st.peer, (0, 0), 0));
            }
        }
        None
    }

    async fn start_local_punch(self: &Arc<Self>, key: (u32, u64), local_pair: u32, local_secret: u64, local_addr: SocketAddr, hops: u8, peer: i32) {
        if local_pair != key.0 || !matches!(local_addr.ip(), std::net::IpAddr::V4(_)) { return; }
        let punch = self.punch_state(key).await;
        let (remote, dkey, ext, need_addr, need_ask, peer_idx);
        {
            let mut st = punch.state.lock().await;
            st.local_asked = true;
            st.local_pair = local_pair;
            st.local_secret = local_secret;
            st.local_addr = Some(local_addr);
            st.hops = hops;
            if st.peer < 0 { st.peer = peer; }
            if peer >= 0 { st.peer = peer; }
            if st.dkey == 0 && hops == 0 { st.dkey = p::punch_dkey(key.0, key.1); }
            remote = st.remote_addr;
            dkey = st.dkey;
            ext = hops > 0;
            need_addr = st.remote_asked && st.sent_addr != Some(local_addr) && (!ext || dkey != 0);
            need_ask = !st.remote_asked;
            peer_idx = st.peer;
        }
        if need_addr {
            let s = Arc::clone(&self);
            tokio::spawn(async move { s.send_punch_addr(peer_idx, key, local_addr, dkey, ext, hops, hops).await; });
        }
        if let Some(remote) = remote {
            self.send_direct_answer(local_pair, local_secret, local_addr, remote, dkey).await;
        }
        if need_ask {
            let s = Arc::clone(&self);
            tokio::spawn(async move { s.send_punch_ask(peer_idx, key, ext, hops, hops).await; });
        }
    }

    async fn punch_connect(&self, peer: i32) -> Option<tokio_rustls::client::TlsStream<TcpStream>> {
        if peer < 0 { return None; }
        let fed = self.fed.read().await;
        let (_tls, _pk) = crate::federation::control_connect(&fed, &self.identity, peer as usize).await.ok()?;
        Some(_tls)
    }

    async fn send_punch_ask(self: &Arc<Self>, peer: i32, key: (u32, u64), ext: bool, hops: u8, back: u8) {
        let Some(mut s) = self.punch_connect(peer).await else { return };
        let mut payload = Vec::new();
        payload.extend_from_slice(&key.0.to_le_bytes());
        payload.extend_from_slice(&key.1.to_le_bytes());
        let typ = if ext { payload.push(hops); payload.push(back); p::T_FED_PUNCH_ASK_EXT } else { p::T_FED_PUNCH_ASK };
        if write_frame_generic(&mut s, &p::frame(typ, &[&payload])).await.is_err() { return; }
        let Ok((t, reply)) = read_frame_async_generic(&mut s).await else { return };
        if t == p::T_FED_PUNCH_ADDR || t == p::T_FED_PUNCH_ADDR_EXT {
            self.punch_addr_received(peer, key, &reply, t == p::T_FED_PUNCH_ADDR_EXT).await;
        }
    }

    async fn send_punch_addr(&self, peer: i32, key: (u32, u64), addr: SocketAddr, dkey: u64, ext: bool, hops: u8, back: u8) {
        let Some(ip) = ipv4(&addr) else { return };
        let Some(mut s) = self.punch_connect(peer).await else { return };
        let mut payload = Vec::new();
        payload.extend_from_slice(&key.0.to_le_bytes());
        payload.extend_from_slice(&key.1.to_le_bytes());
        payload.extend_from_slice(&ip.octets());
        payload.extend_from_slice(&addr.port().to_be_bytes());
        payload.extend_from_slice(&dkey.to_le_bytes());
        let typ = if ext { payload.push(hops); payload.push(back); p::T_FED_PUNCH_ADDR_EXT } else { p::T_FED_PUNCH_ADDR };
        if write_frame_generic(&mut s, &p::frame(typ, &[&payload])).await.is_err() { return; }
        let Ok((t, _)) = read_frame_async_generic(&mut s).await else { return };
        if t != p::T_ERROR {
            let punch = self.punch_state(key).await;
            punch.state.lock().await.sent_addr = Some(addr);
        }
    }

    async fn serve_punch_ask<S>(self: &Arc<Self>, s: &mut S, peer_idx: i32, key: (u32, u64), ext: bool, hops: u8, back: u8)
    where S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin {
        let Some(hit) = self.punch_resolve(key).await else {
            let _ = send_error_generic(s, p::ERR_NOT_FOUND).await;
            return;
        };
        if !hit.0 {
            if peer_idx < 0 { let _ = write_frame_generic(s, &p::frame(p::T_FED_OK, &[])).await; return; }
            let (mut ext, mut hops, back) = (ext, hops, back);
            if !ext { ext = true; hops = self.punch_ttl(); }
            if hops > 0 {
                let s2 = Arc::clone(&self);
                let (from_key, next_peer, next_key) = (key, hit.4, hit.5);
                let back2 = back.max(self.punch_ttl());
                tokio::spawn(async move { s2.forward_punch_ask(peer_idx, from_key, next_peer, next_key, hops - 1, back2).await; });
            }
            let _ = write_frame_generic(s, &p::frame(p::T_FED_OK, &[])).await;
            return;
        }
        let punch = self.punch_state(key).await;
        let (answer, addr, dkey, hops_out);
        {
            let mut st = punch.state.lock().await;
            st.remote_asked = true;
            st.hops = hit.6;
            if st.peer < 0 { st.peer = peer_idx; }
            answer = st.local_asked && st.local_addr.is_some() && (st.dkey != 0 || !ext);
            if answer {
                if st.dkey == 0 { st.dkey = p::punch_dkey(key.0, key.1); }
                st.sent_addr = st.local_addr;
                addr = st.local_addr;
                dkey = st.dkey;
                hops_out = back;
            } else { addr = None; dkey = 0; hops_out = 0; }
        }
        if answer {
            if let Some(addr) = addr {
                write_punch_addr(s, key, addr, dkey, ext, hops_out, hops_out).await;
                return;
            }
        }
        let _ = write_frame_generic(s, &p::frame(p::T_FED_OK, &[])).await;
    }

    async fn serve_punch_addr<S>(self: &Arc<Self>, s: &mut S, peer_idx: i32, key: (u32, u64), addr: SocketAddr, dkey: u64, ext: bool, hops: u8, back: u8)
    where S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin {
        let Some(hit) = self.punch_resolve(key).await else {
            let _ = send_error_generic(s, p::ERR_NOT_FOUND).await;
            return;
        };
        if !hit.0 {
            if peer_idx < 0 { let _ = write_frame_generic(s, &p::frame(p::T_FED_OK, &[])).await; return; }
            let (mut ext, mut hops) = (ext, hops);
            if !ext { ext = true; hops = self.punch_ttl(); }
            if hops > 0 {
                let s2 = Arc::clone(&self);
                let next_peer = hit.4;
                let next_key = hit.5;
                tokio::spawn(async move { s2.forward_punch_addr(next_peer, next_key, addr, dkey, hops - 1, back).await; });
            }
            let _ = write_frame_generic(s, &p::frame(p::T_FED_OK, &[])).await;
            return;
        }
        let incoming_dkey = dkey;
        let punch = self.punch_state(key).await;
        let (answer, local, dkey, need_addr, hops_out);
        {
            let mut st = punch.state.lock().await;
            st.remote_asked = true;
            st.remote_addr = Some(addr);
            st.hops = hit.6;
            if st.peer < 0 { st.peer = peer_idx; }
            if incoming_dkey != 0 { st.dkey = incoming_dkey; }
            if st.dkey == 0 { st.dkey = p::punch_dkey(key.0, key.1); }
            answer = st.local_asked && st.local_addr.is_some();
            local = st.local_addr;
            dkey = st.dkey;
            need_addr = st.local_asked && st.local_addr.is_some() && st.sent_addr != st.local_addr;
            hops_out = back;
        }
        if answer {
            if let Some(local) = local {
                self.send_direct_answer(hit.1, hit.2, local, addr, dkey).await;
            }
        }
        if need_addr {
            if let Some(local) = local {
                self.send_punch_addr(peer_idx, key, local, dkey, ext, hops_out, hops_out).await;
            }
        }
        let _ = write_frame_generic(s, &p::frame(p::T_FED_OK, &[])).await;
    }

    async fn punch_addr_received(self: &Arc<Self>, peer: i32, key: (u32, u64), payload: &[u8], ext: bool) {
        let Some((addr, dkey)) = crate::federation::parse_punch_addr(payload) else { return };
        let Some(hit) = self.punch_resolve(key).await else { return };
        if !hit.0 { return; }
        let incoming_dkey = dkey;
        let punch = self.punch_state(key).await;
        let (answer, local, dkey, need_addr, hops);
        {
            let mut st = punch.state.lock().await;
            st.remote_asked = true;
            st.remote_addr = Some(addr);
            st.hops = hit.6;
            if st.peer < 0 { st.peer = peer; }
            if incoming_dkey != 0 { st.dkey = incoming_dkey; }
            if st.dkey == 0 && !ext { st.dkey = p::punch_dkey(key.0, key.1); }
            answer = st.local_asked && st.local_addr.is_some();
            local = st.local_addr;
            dkey = st.dkey;
            need_addr = st.local_asked && st.local_addr.is_some() && st.sent_addr != st.local_addr && (!ext || st.dkey != 0);
            hops = st.hops;
        }
        if answer {
            if let Some(local) = local {
                self.send_direct_answer(hit.1, hit.2, local, addr, dkey).await;
            }
        }
        if need_addr {
            let s = Arc::clone(&self);
            tokio::spawn(async move {
                if let Some(local) = local { s.send_punch_addr(peer, key, local, dkey, ext, hops, hops).await; }
            });
        }
    }

    async fn forward_punch_ask(&self, from_peer: i32, from_key: (u32, u64), to_peer: i32, to_key: (u32, u64), hops: u8, back: u8) {
        if to_peer < 0 { return; }
        let Some(mut s) = self.punch_connect(to_peer).await else { return };
        let mut payload = Vec::new();
        payload.extend_from_slice(&to_key.0.to_le_bytes());
        payload.extend_from_slice(&to_key.1.to_le_bytes());
        payload.push(hops); payload.push(back);
        if write_frame_generic(&mut s, &p::frame(p::T_FED_PUNCH_ASK_EXT, &[&payload])).await.is_err() { return; }
        let Ok((t, reply)) = read_frame_async_generic(&mut s).await else { return };
        if t == p::T_FED_PUNCH_ADDR || t == p::T_FED_PUNCH_ADDR_EXT {
            if let Some((addr, dkey)) = crate::federation::parse_punch_addr(&reply) {
                self.send_punch_addr(from_peer, from_key, addr, dkey, true, back, back).await;
            }
        }
    }

    async fn forward_punch_addr(&self, to_peer: i32, to_key: (u32, u64), addr: SocketAddr, dkey: u64, hops: u8, back: u8) {
        if to_peer < 0 { return; }
        let Some(ip) = ipv4(&addr) else { return };
        let Some(mut s) = self.punch_connect(to_peer).await else { return };
        let mut payload = Vec::new();
        payload.extend_from_slice(&to_key.0.to_le_bytes());
        payload.extend_from_slice(&to_key.1.to_le_bytes());
        payload.extend_from_slice(&ip.octets());
        payload.extend_from_slice(&addr.port().to_be_bytes());
        payload.extend_from_slice(&dkey.to_le_bytes());
        payload.push(hops); payload.push(back);
        if write_frame_generic(&mut s, &p::frame(p::T_FED_PUNCH_ADDR_EXT, &[&payload])).await.is_err() { return; }
        let _ = read_frame_async_generic(&mut s).await;
    }

    async fn send_direct_answer(&self, local_pair: u32, local_secret: u64, local_addr: SocketAddr, remote: SocketAddr, dkey: u64) {
        let Some(ip) = ipv4(&remote) else { return };
        let mut a = Vec::new();
        a.extend_from_slice(p::PEER_ANSWER);
        a.extend_from_slice(&local_pair.to_le_bytes());
        a.extend_from_slice(&local_secret.to_le_bytes());
        a.extend_from_slice(&ip.octets());
        a.extend_from_slice(&remote.port().to_be_bytes());
        a.extend_from_slice(&[0, 0]);
        a.extend_from_slice(&dkey.to_le_bytes());
        let _ = self.udp.send_to(&a, local_addr).await;
    }

    async fn udp_loop(self: Arc<Self>) {
        let mut buf = vec![0u8; 9000];
        loop {
            let Ok((n, from)) = self.udp.recv_from(&mut buf).await else { continue };
            if n < p::UDP_HEADER || &buf[..4] != p::UDP_MAGIC { continue; }
            let id = u32::from_le_bytes(buf[4..8].try_into().unwrap());
            let secret = u64::from_le_bytes(buf[8..16].try_into().unwrap());
            let (bridge, from_peer) = {
                let b = self.bridges.lock().await.get(&id).cloned();
                match b {
                    Some(b) if b.local_secret == secret => (Some(b), false),
                    _ => {
                        let local = self.bridge_by_remote.lock().await.get(&(id, secret)).copied();
                        let b = match local { Some(l) => self.bridges.lock().await.get(&l).cloned(), None => None };
                        (b, true)
                    }
                }
            };
            if let Some(b) = bridge {
                if from_peer {
                    if n > p::UDP_HEADER {
                        if let Some(to) = *b.player.lock().await {
                            if b.player_is_peer {
                                let mut out = Vec::with_capacity(n);
                                out.extend_from_slice(p::UDP_MAGIC);
                                out.extend_from_slice(&b.local.to_le_bytes());
                                out.extend_from_slice(&b.local_secret.to_le_bytes());
                                out.extend_from_slice(&buf[p::UDP_HEADER..n]);
                                let _ = self.udp.send_to(&out, to).await;
                            } else {
                                let _ = self.udp.send_to(&buf[p::UDP_HEADER..n], to).await;
                            }
                        }
                    }
                } else {
                    *b.player.lock().await = Some(from);
                    let query = n == p::PEER_QUERY_SIZE && &buf[p::UDP_HEADER..p::UDP_HEADER + 4] == p::PEER_QUERY;
                    if query {
                        let s = Arc::clone(&self);
                        let key = (b.remote, b.remote_secret);
                        let (lp, ls, hops, peer) = (b.local, b.local_secret, b.hops, b.peer);
                        tokio::spawn(async move { s.start_local_punch(key, lp, ls, from, hops, peer).await; });
                        continue;
                    }
                    if n > p::UDP_HEADER {
                        let mut out = Vec::with_capacity(n);
                        out.extend_from_slice(p::UDP_MAGIC);
                        out.extend_from_slice(&b.remote.to_le_bytes());
                        out.extend_from_slice(&b.remote_secret.to_le_bytes());
                        out.extend_from_slice(&buf[p::UDP_HEADER..n]);
                        let _ = self.udp.send_to(&out, b.peer_udp).await;
                    }
                }
                continue;
            }
            let pair = self.pairs.lock().await.get(&id).cloned();
            let Some(pair) = pair else { continue };
            let mut st = pair.state.lock().await;
            let side = if st.secrets[0] == secret { 0 } else if st.secrets[1] == secret { 1 } else { continue };
            st.addrs[side] = Some(from);
            let query = n == p::PEER_QUERY_SIZE && &buf[p::UDP_HEADER..p::UDP_HEADER + 4] == p::PEER_QUERY;
            if query && st.fed_player {
                if side == 0 {
                    if let Some(host_addr) = st.addrs[0] {
                        let s = Arc::clone(&self);
                        let key = (id, st.secrets[1]);
                        let (lp, ls, peer) = (id, st.secrets[0], st.peer);
                        drop(st);
                        tokio::spawn(async move { s.start_local_punch(key, lp, ls, host_addr, 0, peer).await; });
                    }
                }
                continue;
            }
            if query {
                st.direct[side] = true;
                if st.direct[0] && st.direct[1] {
                    if let Some(to) = st.addrs[1 - side] {
                        if let std::net::IpAddr::V4(ip) = to.ip() {
                            let mut a = Vec::new();
                            a.extend_from_slice(p::PEER_ANSWER);
                            a.extend_from_slice(&id.to_le_bytes());
                            a.extend_from_slice(&secret.to_le_bytes());
                            a.extend_from_slice(&ip.octets());
                            a.extend_from_slice(&to.port().to_be_bytes());
                            a.extend_from_slice(&[0, 0]);
                            a.extend_from_slice(&st.dkey.to_le_bytes());
                            let _ = self.udp.send_to(&a, from).await;
                        }
                    }
                }
                continue;
            }
            if n > p::UDP_HEADER {
                if let Some(to) = st.addrs[1 - side] {
                    if side == 0 && st.fed_player {
                        let mut out = Vec::with_capacity(n);
                        out.extend_from_slice(p::UDP_MAGIC);
                        out.extend_from_slice(&id.to_le_bytes());
                        out.extend_from_slice(&st.secrets[1].to_le_bytes());
                        out.extend_from_slice(&buf[p::UDP_HEADER..n]);
                        let _ = self.udp.send_to(&out, to).await;
                    } else {
                        let _ = self.udp.send_to(&buf[p::UDP_HEADER..n], to).await;
                    }
                }
            }
        }
    }
}

async fn read_frame_async(stream: &mut TcpStream, max: u32) -> std::io::Result<(u8, Vec<u8>)> {
    let mut h = [0u8; 4];
    stream.read_exact(&mut h).await?;
    let size = u32::from_le_bytes(h);
    if size < 1 || size > max + 1 { return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "frame")); }
    let mut body = vec![0u8; size as usize];
    stream.read_exact(&mut body).await?;
    Ok((body[0], body[1..].to_vec()))
}

async fn write_frame_async(stream: &mut TcpStream, data: &[u8]) -> std::io::Result<()> {
    stream.write_all(data).await
}

async fn send_error(stream: &mut TcpStream, code: u32) -> std::io::Result<()> {
    write_frame_async(stream, &p::frame(p::T_ERROR, &[&code.to_le_bytes()])).await
}

async fn write_hubs(stream: &mut TcpStream, session: bool, entries: &[(u64, [u8; p::NETINFO_SIZE], u16, [u8; p::CODE_LEN])]) -> std::io::Result<()> {
    let mut out = Vec::new();
    out.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    for (id, info, proto, code) in entries {
        out.extend_from_slice(&id.to_le_bytes());
        if session {
            out.extend_from_slice(&proto.to_le_bytes());
            out.extend_from_slice(code);
        }
        out.extend_from_slice(info);
    }
    write_frame_async(stream, &p::frame(if session { p::T_HUBS4 } else { p::T_HUBS }, &[&out])).await
}


async fn read_frame_async_owned<R: tokio::io::AsyncRead + Unpin>(r: &mut R) -> std::io::Result<(u8, Vec<u8>)> {
    use tokio::io::AsyncReadExt;
    let mut h = [0u8; 4];
    r.read_exact(&mut h).await?;
    let size = u32::from_le_bytes(h);
    if size < 1 || size > p::MAX_FRAME + 1 {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "frame"));
    }
    let mut body = vec![0u8; size as usize];
    r.read_exact(&mut body).await?;
    Ok((body[0], body[1..].to_vec()))
}

async fn write_frame_owned<W: tokio::io::AsyncWrite + Unpin>(w: &mut W, data: &[u8]) -> std::io::Result<()> {
    use tokio::io::AsyncWriteExt;
    w.write_all(data).await
}

async fn send_error_owned<W: tokio::io::AsyncWrite + Unpin>(w: &mut W, code: u32) -> std::io::Result<()> {
    write_frame_owned(w, &p::frame(p::T_ERROR, &[&code.to_le_bytes()])).await
}


async fn read_frame_async_generic<S>(s: &mut S) -> std::io::Result<(u8, Vec<u8>)>
where S: tokio::io::AsyncRead + Unpin {
    use tokio::io::AsyncReadExt;
    let mut h=[0u8;4]; s.read_exact(&mut h).await?;
    let n=u32::from_le_bytes(h);
    if n<1 || n>p::FED_MAX_FRAME+1 { return Err(std::io::Error::new(std::io::ErrorKind::InvalidData,"frame")); }
    let mut b=vec![0u8;n as usize]; s.read_exact(&mut b).await?;
    Ok((b[0],b[1..].to_vec()))
}
async fn write_frame_generic<S>(s: &mut S, d: &[u8]) -> std::io::Result<()>
where S: tokio::io::AsyncWrite + Unpin {
    use tokio::io::AsyncWriteExt; s.write_all(d).await
}

async fn send_error_generic<S>(s: &mut S, code: u32) -> std::io::Result<()>
where S: tokio::io::AsyncWrite + Unpin {
    write_frame_generic(s, &p::frame(p::T_ERROR, &[&code.to_le_bytes()])).await
}

async fn write_punch_addr<S>(s: &mut S, key: (u32, u64), addr: SocketAddr, dkey: u64, ext: bool, hops: u8, back: u8)
where S: tokio::io::AsyncWrite + Unpin {
    let Some(ip) = ipv4(&addr) else { return };
    let mut payload = Vec::new();
    payload.extend_from_slice(&key.0.to_le_bytes());
    payload.extend_from_slice(&key.1.to_le_bytes());
    payload.extend_from_slice(&ip.octets());
    payload.extend_from_slice(&addr.port().to_be_bytes());
    payload.extend_from_slice(&dkey.to_le_bytes());
    let typ = if ext {
        payload.push(hops); payload.push(back);
        p::T_FED_PUNCH_ADDR_EXT
    } else { p::T_FED_PUNCH_ADDR };
    let _ = write_frame_generic(s, &p::frame(typ, &[&payload])).await;
}

fn ipv4(a: &SocketAddr) -> Option<std::net::Ipv4Addr> {
    match a.ip() { std::net::IpAddr::V4(ip) => Some(ip), _ => None }
}

fn log_stamp() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("{:02}:{:02}:{:02}", (secs / 3600) % 24, (secs / 60) % 60, secs % 60)
}

fn random_token() -> String {
    use rand::RngCore;
    let mut b = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut b);
    crate::identity::hex_bytes(&b)
}

/// Passes bytes through while counting them (federated relay traffic).
struct Counted<T> {
    inner: T,
    bytes: Arc<AtomicU64>,
}

impl<T> Counted<T> {
    fn new(inner: T, bytes: Arc<AtomicU64>) -> Self {
        Self { inner, bytes }
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for Counted<T> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let out = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &out {
            let n = buf.filled().len().saturating_sub(before) as u64;
            self.bytes.fetch_add(n, Ordering::Relaxed);
        }
        out
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for Counted<T> {
    // Reads are counted: every relayed byte is read once from its source.
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

fn parse_path(payload: &[u8], mut at: usize) -> (Vec<String>, usize) {
    if at >= payload.len() { return (Vec::new(), at); }
    let n = payload[at] as usize; at += 1;
    let mut out = Vec::new();
    for _ in 0..n {
        if at >= payload.len() { break; }
        let l = payload[at] as usize; at += 1;
        if at + l > payload.len() { break; }
        out.push(String::from_utf8_lossy(&payload[at..at + l]).into_owned());
        at += l;
    }
    (out, at)
}
