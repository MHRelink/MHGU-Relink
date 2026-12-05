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
    started: Instant,
}

struct Pair {
    state: Mutex<PairState>,
}

pub struct Server {
    cfg: Config,
    identity: Identity,
    hubs: RwLock<HashMap<u64, Hub>>,
    codes: Mutex<HashMap<[u8; p::CODE_LEN], u64>>,
    pending: Mutex<HashMap<u64, Pending>>,
    pairs: Mutex<HashMap<u32, Arc<Pair>>>,
    udp: Arc<UdpSocket>,
    addr: SocketAddr,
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
        let server = Arc::new(Self {
            cfg,
            identity,
            hubs: RwLock::new(HashMap::new()),
            codes: Mutex::new(HashMap::new()),
            pending: Mutex::new(HashMap::new()),
            pairs: Mutex::new(HashMap::new()),
            udp: Arc::clone(&udp),
            addr: local,
            rng: AtomicU64::new(1),
        });
        let s = Arc::clone(&server);
        tokio::spawn(async move { s.accept_loop(listener).await });
        let s = Arc::clone(&server);
        tokio::spawn(async move { s.udp_loop().await });
        Ok(server)
    }

    pub fn addr(&self) -> SocketAddr { self.addr }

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
                self.join(stream, header.link_proto, header.room, u64::from_le_bytes(body[..8].try_into().unwrap()), code).await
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

    fn group(&self, proto: u16) -> u16 { proto } // link pool is added with settings

    async fn list(&self, stream: &mut TcpStream, link_proto: u16, room: [u8; 16]) -> std::io::Result<()> {
        let hubs = self.hubs.read().await;
        let mut entries = Vec::new();
        for h in hubs.values() {
            if h.room == room {
                entries.push((h.id, h.info, h.link_proto, h.code));
            }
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

    async fn join(self: Arc<Self>, mut player: TcpStream, link_proto: u16, room: [u8; 16], id: u64, code: Option<&[u8]>) -> std::io::Result<()> {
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
                    let _ = self.udp.send_to(&buf[p::UDP_HEADER..n], to).await;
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
