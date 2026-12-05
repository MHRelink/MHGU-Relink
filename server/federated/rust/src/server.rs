//! Async hub server: the game-facing protocol from `server/original/server.go`.
//! Federation v3 is layered on top in later modules.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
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
    player: Mutex<Option<SocketAddr>>,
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
    udp: Arc<UdpSocket>,
    fed: RwLock<crate::federation::Fed>,
    addr: SocketAddr,
    control_addr: SocketAddr,
    rng: AtomicU64,
}

impl Server {
    pub async fn bind(cfg: Config) -> std::io::Result<Arc<Self>> {
        let identity = Identity::load(&cfg.identity_file)?;
        let addr = if cfg.addr.starts_with(':') { format!("0.0.0.0{}", cfg.addr) } else { cfg.addr.clone() };
        let listener = TcpListener::bind(&addr).await?;
        let port = listener.local_addr()?.port();
        let udp = UdpSocket::bind(("0.0.0.0", port)).await?;
        let udp = Arc::new(udp);
        let local = listener.local_addr()?;
        let fed = crate::federation::Fed::new(
            cfg.peers.clone(), cfg.allow.clone(), cfg.auto,
            cfg.federation_name.clone(), cfg.advertise.clone(), &identity,
        )?;
        let control_bind = if cfg.control.starts_with(':') { format!("0.0.0.0{}", cfg.control) } else { cfg.control.clone() };
        let control = TcpListener::bind(&control_bind).await?;
        let control_addr = control.local_addr()?;
        let server = Arc::new(Self {
            cfg,
            identity,
            hubs: RwLock::new(HashMap::new()),
            codes: Mutex::new(HashMap::new()),
            pending: Mutex::new(HashMap::new()),
            pairs: Mutex::new(HashMap::new()),
            bridges: Mutex::new(HashMap::new()),
            bridge_by_remote: Mutex::new(HashMap::new()),
            udp: Arc::clone(&udp),
            fed: RwLock::new(fed),
            addr: local,
            control_addr,
            rng: AtomicU64::new(1),
        });
        let s = Arc::clone(&server);
        tokio::spawn(async move { s.accept_loop(listener).await });
        let s = Arc::clone(&server);
        tokio::spawn(async move { s.udp_loop().await });
        let s = Arc::clone(&server);
        tokio::spawn(async move { s.control_loop(control).await });
        let s = Arc::clone(&server);
        tokio::spawn(async move { s.gossip_loop().await });
        Ok(server)
    }

    pub fn addr(&self) -> SocketAddr { self.addr }

    pub fn control_addr(&self) -> SocketAddr { self.control_addr }

    pub fn identity(&self) -> &Identity {
        &self.identity
    }

    async fn accept_loop(self: &Arc<Self>, listener: TcpListener) {
        loop {
            match listener.accept().await {
                Ok((stream, _)) => {
                    let s = Arc::clone(self);
                    tokio::spawn(async move { let _ = s.handle(stream).await; });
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
        let body = &payload[p::HEADER_SIZE..];
        let v4 = header.link_proto >= 4;
        match typ {
            p::T_LIST => self.list(&mut stream, header.link_proto, header.room).await,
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
                self.join(stream, header.link_proto, header.room, u64::from_le_bytes(body[..8].try_into().unwrap()), code, false).await
            }
            p::T_FIND => {
                if !v4 || body.len() < p::CODE_LEN { return Ok(()); }
                let mut code = [0u8; p::CODE_LEN];
                code.copy_from_slice(&body[..p::CODE_LEN]);
                self.find(&mut stream, header.link_proto, code).await
            }
            _ => Ok(()),
        }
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
                let mut fed = self.fed.write().await;
                if fed.auto {
                    for p in introduced {
                        if p.id.is_empty() || fed.peers.iter().any(|x| x.id == p.id || x.addr == p.game_addr) {
                            continue;
                        }
                        if fed.peers.len() >= 64 { break; }
                        fed.allow.push(p.id.clone());
                        fed.peers.push(crate::federation::Peer {
                            addr: p.game_addr, id: p.id, name: if p.name.is_empty() { p.control_addr.clone() } else { p.name },
                            control: p.control_addr,
                        });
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
                let fed = s.fed.read().await;
                let Ok(mut tls) = fed.tls_acceptor.accept(tcp).await else { return };
                drop(fed);
                if crate::federation::server_handshake(&mut tls, &s.identity, &s.cfg.allow, &s.cfg.federation_name, &s.cfg.advertise).await.is_err() {
                    return;
                }
                let (t, payload) = match read_frame_async_generic(&mut tls).await { Ok(v) => v, Err(_) => return };
                let ads: Vec<HubAd> = if t == p::T_FED_LIST && payload.len() >= 16 {
                    let mut room = [0u8; 16];
                    room.copy_from_slice(&payload[..16]);
                    s.hubs.read().await.values().filter(|h| h.room == room).take(p::FED_HUBS_MAX)
                        .map(|h| HubAd::sign(&s.identity, room, h.id, h.link_proto, h.code, h.info, 0)).collect()
                } else if t == p::T_FED_FIND && payload.len() >= p::CODE_LEN {
                    let mut code = [0u8; p::CODE_LEN];
                    code.copy_from_slice(&payload[..p::CODE_LEN]);
                    let id = s.codes.lock().await.get(&code).copied();
                    let hubs = s.hubs.read().await;
                    id.and_then(|id| hubs.get(&id).map(|h| vec![HubAd::sign(&s.identity, h.room, h.id, h.link_proto, h.code, h.info, 0)])).unwrap_or_default()
                } else if t == p::T_FED_PEERS3 {
                    let fed = s.fed.read().await;
                    let peers: Vec<p::PeerAd> = fed.peers.iter().map(|p| p::PeerAd {
                        id: p.id.clone(), game_addr: p.addr.clone(),
                        control_addr: crate::federation::Fed::control_addr(p),
                        name: p.name.clone(), issued_at: p::now_unix(),
                    }).collect();
                    let payload = p::encode_peer_list(&peers);
                    let signed = p::sign_peer_list(&s.identity, &payload);
                    let _ = write_frame_generic(&mut tls, &p::frame(p::T_FED_PEERS3_SIG, &[&signed])).await;
                    return;
                } else { return; };
                let _ = write_frame_generic(&mut tls, &p::frame(p::T_FED_HUBS3, &[&p::encode_hubs3(&ads)])).await;
            });
        }
    }

    async fn refresh(&self, room: [u8; 16]) {
        let n = self.fed.read().await.peers.len();
        let mut all = Vec::new();
        for idx in 0..n {
            let res = {
                let fed = self.fed.read().await;
                crate::federation::query_hubs(&fed, &self.identity, idx, room).await
            };
            match res {
                Ok(ads) => all.push((idx, ads)),
                Err(e) => eprintln!("[fed] list {} failed: {e}", idx),
            }
        }
        let mut f = self.fed.write().await;
        let avoid: Vec<u64> = self.hubs.read().await.keys().copied().collect();
        for (idx, ads) in all {
            for ad in ads {
                if !ad.verify() {
                    continue;
                }
                let aid = f.alias_for(&ad.origin, ad.hub_id, &avoid);
                f.remote.insert(aid, crate::federation::RemoteAd {
                    alias: aid, peer: idx, ad: ad.clone(), room, seen: Instant::now(),
                });
            }
        }
    }

    fn group(&self, proto: u16) -> u16 { proto } // link pool is added with settings

    async fn list(&self, stream: &mut TcpStream, link_proto: u16, room: [u8; 16]) -> std::io::Result<()> {
        self.refresh(room).await;
        let hubs = self.hubs.read().await;
        let mut entries = Vec::new();
        for h in hubs.values() {
            if h.room == room {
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
        write_hubs(stream, link_proto, &entries).await
    }

    async fn find(&self, stream: &mut TcpStream, link_proto: u16, code: [u8; p::CODE_LEN]) -> std::io::Result<()> {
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
            for idx in 0..n {
                let res = { let fed = self.fed.read().await; crate::federation::query_code(&fed, &self.identity, idx, code).await };
                if let Ok(ads) = res {
                    if let Some(ad) = ads.into_iter().next() {
                        if ad.verify() {
                            let avoid: Vec<u64> = self.hubs.read().await.keys().copied().collect();
                            let mut fed = self.fed.write().await;
                            let alias = fed.alias_for(&ad.origin, ad.hub_id, &avoid);
                            fed.remote.insert(alias, crate::federation::RemoteAd { alias, peer: idx, ad: ad.clone(), room: [0u8; 16], seen: Instant::now() });
                            entries.push((alias, ad.info, ad.link_proto, ad.code));
                            break;
                        }
                    }
                }
            }
        }
        write_hubs(stream, link_proto, &entries).await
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
        hubs.insert(id, Hub { id, room, link_proto, code, info, out: tx, joins: 0 });
        if has_code { codes.insert(code, id); }
        drop(hubs); drop(codes);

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
        }
        Ok(())
    }

    async fn federation_game(self: Arc<Self>, mut stream: TcpStream, hello: Vec<u8>) -> std::io::Result<()> {
        let allow = self.cfg.allow.clone();
        if crate::federation::server_auth(&mut stream, &self.identity, &allow, &hello, &self.cfg.federation_name, &self.cfg.advertise).await.is_err() {
            return Ok(());
        }
        let Ok((t, payload)) = read_frame_async_generic(&mut stream).await else { return Ok(()) };
        if t != p::T_FED_JOIN || payload.len() < 27 { return Ok(()); }
        let mut room = [0u8; 16];
        room.copy_from_slice(&payload[..16]);
        let link_proto = u16::from_le_bytes([payload[16], payload[17]]);
        let hub = u64::from_le_bytes(payload[18..26].try_into().unwrap());
        let has = payload[26] != 0;
        let code = if has && payload.len() >= 27 + p::CODE_LEN {
            Some(payload[27..27 + p::CODE_LEN].to_vec())
        } else { None };
        self.join(stream, link_proto, room, hub, code.as_deref(), true).await
    }

    async fn federation_join(self: Arc<Self>, mut player: TcpStream, remote: crate::federation::RemoteAd, room: [u8; 16], link_proto: u16, _code: Option<&[u8]>) -> std::io::Result<()> {
        let peer = { self.fed.read().await.peers.get(remote.peer).cloned() };
        let Some(peer) = peer else { send_error(&mut player, p::ERR_NOT_FOUND).await?; return Ok(()); };
        let mut stream = match TcpStream::connect(&peer.addr).await {
            Ok(s) => s,
            Err(_) => { send_error(&mut player, p::ERR_NO_ANSWER).await?; return Ok(()); }
        };
        if crate::federation::client_handshake(&mut stream, &self.identity, &peer.id).await.is_err() {
            send_error(&mut player, p::ERR_NO_ANSWER).await?;
            return Ok(());
        }
        let mut req = Vec::new();
        req.extend_from_slice(&room);
        req.extend_from_slice(&link_proto.to_le_bytes());
        req.extend_from_slice(&remote.ad.hub_id.to_le_bytes());
        req.push(0);
        req.extend_from_slice(&[0u8; p::CODE_LEN]);
        write_frame_generic(&mut stream, &p::frame(p::T_FED_JOIN, &[&req])).await?;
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
        let local_pair = loop { let x = self.rand64() as u32; if x != 0 && !self.pairs.lock().await.contains_key(&x) && !self.bridges.lock().await.contains_key(&x) { break x; } };
        let local_secret = self.rand64() | 1;
        self.pairs.lock().await.insert(local_pair, Arc::new(Pair { state: Mutex::new(PairState {
            secrets: [0, local_secret], dkey: self.rand64() | 1, addrs: [None, None],
            direct: [false, false], hub: remote.ad.hub_id, fed_player: false, started: Instant::now(),
        }) }));
        let peer_udp = match tokio::net::lookup_host(&peer.addr).await.ok().and_then(|mut it| it.next()) {
            Some(a) => a,
            None => { send_error(&mut player, p::ERR_NOT_FOUND).await?; return Ok(()); }
        };
        let bridge = Arc::new(Bridge { local: local_pair, local_secret, remote: remote_pair, remote_secret, peer_udp, player: Mutex::new(None) });
        self.bridges.lock().await.insert(local_pair, Arc::clone(&bridge));
        self.bridge_by_remote.lock().await.insert((remote_pair, remote_secret), local_pair);
        write_frame_async(&mut player, &p::frame(p::T_SPLICED, &[&local_pair.to_le_bytes(), &local_secret.to_le_bytes()])).await?;
        let mut reg = Vec::new();
        reg.extend_from_slice(p::UDP_MAGIC);
        reg.extend_from_slice(&remote_pair.to_le_bytes());
        reg.extend_from_slice(&remote_secret.to_le_bytes());
        let _ = self.udp.send_to(&reg, peer_udp).await;
        let _ = tokio::io::copy_bidirectional(&mut player, &mut stream).await;
        self.bridges.lock().await.remove(&local_pair);
        self.bridge_by_remote.lock().await.remove(&(remote_pair, remote_secret));
        Ok(())
    }

    async fn join(self: Arc<Self>, mut player: TcpStream, link_proto: u16, room: [u8; 16], id: u64, code: Option<&[u8]>, fed_player: bool) -> std::io::Result<()> {
        let local = self.hubs.read().await.contains_key(&id);
        if !local {
            let remote = { self.fed.read().await.remote.get(&id).cloned() };
            if let Some(remote) = remote {
                return self.federation_join(player, remote, room, link_proto, code).await;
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
            started: Instant::now(),
        }) }));
        let mut host = host;
        write_frame_async(&mut host, &p::frame(p::T_SPLICED, &[&pair_id.to_le_bytes(), &secrets[0].to_le_bytes()])).await?;
        write_frame_async(&mut player, &p::frame(p::T_SPLICED, &[&pair_id.to_le_bytes(), &secrets[1].to_le_bytes()])).await?;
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

    async fn udp_loop(self: Arc<Self>) {
        let mut buf = vec![0u8; 9000];
        loop {
            let Ok((n, from)) = self.udp.recv_from(&mut buf).await else { continue };
            if n < p::UDP_HEADER || &buf[..4] != p::UDP_MAGIC { continue; }
            let id = u32::from_le_bytes(buf[4..8].try_into().unwrap());
            let secret = u64::from_le_bytes(buf[8..16].try_into().unwrap());
            let bridge = self.bridges.lock().await.get(&id).cloned();
            if let Some(b) = bridge {
                if b.local_secret == secret {
                    if n > p::UDP_HEADER {
                        *b.player.lock().await = Some(from);
                        let mut out = Vec::new();
                        out.extend_from_slice(p::UDP_MAGIC);
                        out.extend_from_slice(&b.remote.to_le_bytes());
                        out.extend_from_slice(&b.remote_secret.to_le_bytes());
                        out.extend_from_slice(&buf[p::UDP_HEADER..n]);
                        let _ = self.udp.send_to(&out, b.peer_udp).await;
                    }
                    continue;
                }
            }
            let local = self.bridge_by_remote.lock().await.get(&(id, secret)).copied();
            if let Some(local) = local {
                if let Some(b) = self.bridges.lock().await.get(&local).cloned() {
                    if n > p::UDP_HEADER {
                        if let Some(to) = *b.player.lock().await {
                            let _ = self.udp.send_to(&buf[p::UDP_HEADER..n], to).await;
                        }
                    }
                    continue;
                }
            }
            let pair = self.pairs.lock().await.get(&id).cloned();
            let Some(pair) = pair else { continue };
            let mut st = pair.state.lock().await;
            let side = if st.secrets[0] == secret { 0 } else if st.secrets[1] == secret { 1 } else { continue };
            st.addrs[side] = Some(from);
            let query = n == p::PEER_QUERY_SIZE && &buf[p::UDP_HEADER..p::UDP_HEADER + 4] == p::PEER_QUERY;
            if query {
                st.direct[side] = true;
                if st.direct[0] && st.direct[1] {
                    if let Some(to) = st.addrs[1 - side] {
                        let mut a = Vec::new();
                        a.extend_from_slice(p::PEER_ANSWER);
                        a.extend_from_slice(&id.to_le_bytes());
                        a.extend_from_slice(&secret.to_le_bytes());
                        a.extend_from_slice(&to.ip().to_string().parse::<std::net::Ipv4Addr>().unwrap().octets());
                        a.extend_from_slice(&to.port().to_be_bytes());
                        a.extend_from_slice(&[0, 0]);
                        a.extend_from_slice(&st.dkey.to_le_bytes());
                        let _ = self.udp.send_to(&a, from).await;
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

async fn write_hubs(stream: &mut TcpStream, link_proto: u16, entries: &[(u64, [u8; p::NETINFO_SIZE], u16, [u8; p::CODE_LEN])]) -> std::io::Result<()> {
    let v4 = link_proto >= 4;
    let mut out = Vec::new();
    out.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    for (id, info, proto, code) in entries {
        out.extend_from_slice(&id.to_le_bytes());
        if v4 {
            out.extend_from_slice(&proto.to_le_bytes());
            out.extend_from_slice(code);
        }
        out.extend_from_slice(info);
    }
    write_frame_async(stream, &p::frame(if v4 { p::T_HUBS4 } else { p::T_HUBS }, &[&out])).await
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
