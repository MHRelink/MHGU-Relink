// SPDX-License-Identifier: GPL-3.0-only
// Based on the MIT-licensed original hub server, Copyright (c) 2026 Rokk; MIT notice kept in LICENSE-MIT as attribution.

//! MHGF v3 federation: TLS control connections, HELLO3, signed hub ads and proxied joins.

use std::collections::{HashMap, HashSet};
use std::io::Write as _;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, ServerConfig, SignatureScheme};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::{TlsAcceptor, TlsConnector};

use crate::identity::{identity_id, Identity};
use crate::protocol as p;
use crate::protocol::HubAd;

#[derive(Clone, Debug)]
pub struct Peer {
    pub addr: String,
    pub id: String,
    pub name: String,
    pub control: String,
}

// ---- LAN discovery (MHGFDISC) -------------------------------------------

/// Lan discovery beacons, as Go and Python send them.
pub const DISCOVERY_MAGIC: &[u8; 8] = b"MHGFDISC";
pub const DISCOVERY_PORT: u16 = 39513;
pub const DISCOVERY_EVERY: Duration = Duration::from_secs(30);
pub const CANDIDATE_TTL: Duration = Duration::from_secs(90);

pub struct Beacon {
    pub id: String,
    pub name: String,
    pub endpoint: String,
    pub public: [u8; 32],
}

/// `MHGFDISC` | u16 1 | u8 id_len | id | pk32 | u8 endpoint_len | endpoint | u8 name_len | name | sig[64].
pub fn beacon(identity: &Identity, endpoint: &str, name: &str) -> Vec<u8> {
    let id = identity.id.as_bytes();
    let ep = endpoint.as_bytes();
    let nm = &name.as_bytes()[..name.len().min(64)];
    let mut b = Vec::with_capacity(8 + 2 + 1 + id.len() + 32 + 1 + ep.len() + 1 + nm.len() + 64);
    b.extend_from_slice(DISCOVERY_MAGIC);
    b.extend_from_slice(&1u16.to_le_bytes());
    b.push(id.len().min(255) as u8);
    b.extend_from_slice(&id[..id.len().min(255)]);
    b.extend_from_slice(&identity.public);
    b.push(ep.len().min(255) as u8);
    b.extend_from_slice(&ep[..ep.len().min(255)]);
    b.push(nm.len() as u8);
    b.extend_from_slice(nm);
    let sig = identity.sign(&[&b]);
    b.extend_from_slice(&sig);
    b
}

pub fn parse_beacon(b: &[u8]) -> Option<Beacon> {
    if b.len() < 8 + 2 + 1 + 1 + 32 + 1 + 1 + 64 || &b[..8] != DISCOVERY_MAGIC {
        return None;
    }
    if u16::from_le_bytes([b[8], b[9]]) != 1 {
        return None;
    }
    let mut at = 10usize;
    let il = b[at] as usize;
    at += 1;
    if at + il + 32 + 1 > b.len() {
        return None;
    }
    let id = String::from_utf8_lossy(&b[at..at + il]).into_owned();
    at += il;
    let mut public = [0u8; 32];
    public.copy_from_slice(&b[at..at + 32]);
    at += 32;
    let el = b[at] as usize;
    at += 1;
    if at + el + 1 > b.len() {
        return None;
    }
    let endpoint = String::from_utf8_lossy(&b[at..at + el]).into_owned();
    at += el;
    let nl = b[at] as usize;
    at += 1;
    if at + nl + 64 > b.len() {
        return None;
    }
    let name = String::from_utf8_lossy(&b[at..at + nl]).into_owned();
    at += nl;
    let sig: [u8; 64] = b[at..at + 64].try_into().ok()?;
    if identity_id(&public) != id || !Identity::verify(&public, &[&b[..at]], &sig) {
        return None;
    }
    Some(Beacon { id, name, endpoint, public })
}

/// The game endpoint a beacon names, substituting the sender's IP for a wildcard host.
pub fn candidate_endpoint(endpoint: &str, from: std::net::IpAddr) -> Option<String> {
    let (host, port) = match endpoint.rsplit_once(':') {
        Some((h, p)) if p.parse::<u16>().is_ok() => (h.trim_matches(['[', ']']).to_string(), p.to_string()),
        _ => (endpoint.trim_matches(['[', ']']).to_string(), "39510".to_string()),
    };
    if host.is_empty() || host == "0.0.0.0" || host == "::" {
        let text = match from {
            std::net::IpAddr::V4(ip) => ip.to_string(),
            std::net::IpAddr::V6(ip) => format!("[{ip}]"),
        };
        Some(format!("{text}:{port}"))
    } else {
        Some(format!("{host}:{port}"))
    }
}

/// The TLS control endpoint that goes with a game endpoint (default control port).
pub fn control_for(game_addr: &str) -> String {
    match game_addr.rsplit_once(':') {
        Some((host, _)) if !host.is_empty() => format!("{host}:39514"),
        _ => format!("{game_addr}:39514"),
    }
}

#[derive(Clone)]
pub struct RemoteAd {
    pub alias: u64,
    pub peer: usize,
    pub ad: HubAd,
    pub room: [u8; 16],
    pub seen: Instant,
}

pub type PeerStream = tokio_rustls::client::TlsStream<TcpStream>;

pub struct Fed {
    pub peers: Vec<Peer>,
    pub allow: Vec<String>,
    pub auto: bool,
    pub name: String,
    pub advertise: String,
    pub game_endpoint: String,
    pub control_endpoint: String,
    pub remote: HashMap<u64, RemoteAd>,
    peer_pubs: std::sync::Mutex<HashMap<String, [u8; 32]>>,
    pub aliases: HashMap<(String, u64), u64>,
    pub aliases_rev: HashMap<u64, (String, u64)>,
    pub tls_acceptor: TlsAcceptor,
    pub tls_connector: TlsConnector,
    pub cache: std::sync::Mutex<HashMap<[u8; 16], std::time::Instant>>,
    pub refreshing: std::sync::Mutex<std::collections::HashSet<[u8; 16]>>,
    pub seen: std::sync::Mutex<HashMap<[u8; 8], std::time::Instant>>,
    pub conns: tokio::sync::Mutex<HashMap<usize, Arc<tokio::sync::Mutex<Option<(PeerStream, Instant)>>>>>,
}

#[derive(Debug)]
struct NoVerify;

impl ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::ED25519,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PKCS1_SHA256,
        ]
    }
}

impl Fed {
    /// Record a forwarded query id; true when another path already brought it here.
    pub fn query_seen(&self, id: [u8; 8]) -> bool {
        const TTL: std::time::Duration = std::time::Duration::from_secs(10);
        const MAX: usize = 4096;
        let now = std::time::Instant::now();
        let mut seen = self.seen.lock().unwrap();
        if let Some(at) = seen.get(&id) {
            if at.elapsed() < TTL {
                return true;
            }
        }
        if seen.len() >= MAX {
            seen.retain(|_, at| at.elapsed() < TTL);
            if seen.len() >= MAX {
                seen.clear();
            }
        }
        seen.insert(id, now);
        false
    }

    pub fn set_peer_pub(&self, id: &str, pk: [u8; 32]) {
        self.peer_pubs.lock().unwrap().insert(id.to_string(), pk);
    }
    pub fn peer_pub(&self, id: &str) -> Option<[u8; 32]> {
        self.peer_pubs.lock().unwrap().get(id).copied()
    }

    pub fn new(peers: Vec<Peer>, allow: Vec<String>, auto: bool, name: String, advertise: String,
               game_endpoint: String, control_endpoint: String, id: &Identity) -> std::io::Result<Self> {
        let certified = rcgen::generate_simple_self_signed(vec!["mhgu-hub".to_string()])
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e.to_string()))?;
        let cert = CertificateDer::from(certified.cert.der().to_vec());
        let key = PrivateKeyDer::Pkcs8(certified.key_pair.serialize_der().into());
        let server = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e.to_string()))?;
        let client = ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerify))
            .with_no_client_auth();
        let _ = id;
        Ok(Self {
            peers,
            allow,
            auto,
            name,
            advertise,
            game_endpoint,
            control_endpoint,
            remote: HashMap::new(),
            peer_pubs: std::sync::Mutex::new(HashMap::new()),
            aliases: HashMap::new(),
            aliases_rev: HashMap::new(),
            tls_acceptor: TlsAcceptor::from(Arc::new(server)),
            tls_connector: TlsConnector::from(Arc::new(client)),
            cache: std::sync::Mutex::new(HashMap::new()),
            refreshing: std::sync::Mutex::new(std::collections::HashSet::new()),
            seen: std::sync::Mutex::new(HashMap::new()),
            conns: tokio::sync::Mutex::new(HashMap::new()),
        })
    }

    pub fn peer_allowed(&self, id: &str) -> bool {
        self.allow.iter().any(|a| a == "*" || a == id)
    }

    pub fn control_addr(p: &Peer) -> String {
        if !p.control.is_empty() {
            return p.control.clone();
        }
        let host = p.addr.rsplit_once(':').map(|x| x.0).unwrap_or(&p.addr);
        format!("{host}:39514")
    }

    pub fn alias_for(&mut self, origin: &str, id: u64, avoid: &[u64]) -> u64 {
        let key = (origin.to_string(), id);
        if let Some(a) = self.aliases.get(&key) {
            return *a;
        }
        let mut a = 0u64;
        while a == 0 || self.aliases_rev.contains_key(&a) || avoid.contains(&a) {
            a = rand::random::<u64>();
        }
        self.aliases.insert(key.clone(), a);
        self.aliases_rev.insert(a, key);
        a
    }

    pub fn in_room(&mut self, room: &[u8; 16]) -> Vec<RemoteAd> {
        let now = Instant::now();
        self.remote.retain(|_, r| now.duration_since(r.seen) < Duration::from_secs(30));
        self.remote
            .values()
            .filter(|r| &r.room == room)
            .cloned()
            .collect()
    }
}

fn nonce() -> [u8; p::FED_NONCE] {
    let mut n = [0u8; p::FED_NONCE];
    use rand::RngCore;
    rand::rngs::OsRng.fill_bytes(&mut n);
    n
}

pub async fn server_handshake<S>(stream: &mut S, identity: &Identity, allow: &[String], name: &str, advert: &str) -> std::io::Result<(String, [u8; 32], String, String)>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let (t, hello) = read_frame(stream, p::FED_MAX_FRAME).await?;
    if t != p::T_FED_HELLO3 {
        return Err(bad("not a v3 hello"));
    }
    server_auth(stream, identity, allow, &hello, name, advert).await
}

pub async fn server_auth<S>(stream: &mut S, identity: &Identity, allow: &[String], hello: &[u8], name: &str, advert: &str) -> std::io::Result<(String, [u8; 32], String, String)>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    if hello.len() < 7 + p::FED_NONCE || &hello[..4] != p::FED_MAGIC {
        return Err(bad("not a v3 hello"));
    }
    if u16::from_le_bytes([hello[4], hello[5]]) != p::FED_VERSION3 {
        return Err(bad("version"));
    }
    let il = hello[6] as usize;
    let mut at = 7;
    if hello.len() < at + il + 32 + 1 + p::FED_NONCE {
        return Err(bad("short hello"));
    }
    let peer_id = String::from_utf8_lossy(&hello[at..at + il]).into_owned();
    at += il;
    let mut peer_pk = [0u8; 32];
    peer_pk.copy_from_slice(&hello[at..at + 32]);
    at += 32;
    let nl = hello[at] as usize;
    at += 1;
    if hello.len() < at + nl + p::FED_NONCE {
        return Err(bad("short hello"));
    }
    let peer_name = String::from_utf8_lossy(&hello[at..at + nl]).into_owned();
    at += nl;
    let a_nonce = &hello[at..at + p::FED_NONCE];
    at += p::FED_NONCE;
    let game_ep = parse_extra(hello, &mut at).unwrap_or_default();
    let control_ep = parse_extra(hello, &mut at).unwrap_or_default();
    if identity_id(&peer_pk) != peer_id || !(allow.iter().any(|a| a == "*" || a == &peer_id)) {
        return Err(bad("identity refused"));
    }
    let b_nonce = nonce();
    let parts = auth_parts(&identity.public, &peer_pk, a_nonce, &b_nonce, &identity.id, &peer_id);
    let sig = identity.sign(&parts);
    let mut challenge = Vec::new();
    challenge.push(identity.id.len() as u8);
    challenge.extend_from_slice(identity.id.as_bytes());
    challenge.extend_from_slice(&identity.public);
    challenge.extend_from_slice(&b_nonce);
    challenge.extend_from_slice(&sig);
    write_frame(stream, &p::frame(p::T_FED_CHALLENGE3, &[&challenge])).await?;
    let (t, ap) = read_frame(stream, p::FED_MAX_FRAME).await?;
    if t != p::T_FED_AUTH3 || ap.len() < 64 {
        return Err(bad("auth"));
    }
    let mut sig_a = [0u8; 64];
    sig_a.copy_from_slice(&ap[..64]);
    let parts = auth_parts(&identity.public, &peer_pk, a_nonce, &b_nonce, &identity.id, &peer_id);
    if !Identity::verify(&peer_pk, &parts, &sig_a) {
        return Err(bad("signature"));
    }
    let _ = (name, advert, peer_name);
    write_frame(stream, &p::frame(p::T_FED_OK, &[])).await?;
    Ok((peer_id, peer_pk, game_ep, control_ep))
}

pub async fn client_handshake<S>(stream: &mut S, identity: &Identity, peer_id: &str, name: &str,
                                 game_endpoint: &str, control_endpoint: &str) -> std::io::Result<[u8;32]>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let a_nonce = nonce();
    let name = name.as_bytes();
    let name = &name[..name.len().min(255)];
    let mut hello = Vec::new();
    hello.extend_from_slice(p::FED_MAGIC);
    hello.extend_from_slice(&p::FED_VERSION3.to_le_bytes());
    hello.push(identity.id.len() as u8);
    hello.extend_from_slice(identity.id.as_bytes());
    hello.extend_from_slice(&identity.public);
    hello.push(name.len() as u8);
    hello.extend_from_slice(name);
    hello.extend_from_slice(&a_nonce);
    for ep in [game_endpoint, control_endpoint] {
        let ep = ep.as_bytes();
        let ep = &ep[..ep.len().min(255)];
        hello.push(ep.len() as u8);
        hello.extend_from_slice(ep);
    }
    write_frame(stream, &p::frame(p::T_FED_HELLO3, &[&hello])).await?;
    let (t, chal) = read_frame(stream, p::FED_MAX_FRAME).await?;
    if t != p::T_FED_CHALLENGE3 || chal.len() < 1 + 32 + p::FED_NONCE + 64 {
        return Err(bad("challenge"));
    }
    let il = chal[0] as usize;
    if chal.len() < 1 + il + 32 + p::FED_NONCE + 64 {
        return Err(bad("challenge"));
    }
    let b_id = String::from_utf8_lossy(&chal[1..1 + il]).into_owned();
    let mut b_pk = [0u8; 32];
    b_pk.copy_from_slice(&chal[1 + il..1 + il + 32]);
    let b_nonce = &chal[1 + il + 32..1 + il + 32 + p::FED_NONCE];
    let sig_b = &chal[1 + il + 32 + p::FED_NONCE..1 + il + 32 + p::FED_NONCE + 64];
    if identity_id(&b_pk) != b_id || (!peer_id.is_empty() && peer_id != b_id) {
        return Err(bad("peer id"));
    }
    let parts = auth_parts(&b_pk, &identity.public, &a_nonce, b_nonce, &b_id, &identity.id);
    if !Identity::verify(&b_pk, &parts, sig_b.try_into().unwrap()) {
        return Err(bad("peer signature"));
    }
    let sig_a = identity.sign(&parts);
    write_frame(stream, &p::frame(p::T_FED_AUTH3, &[&sig_a])).await?;
    let (t, _) = read_frame(stream, p::FED_MAX_FRAME).await?;
    if t != p::T_FED_OK {
        return Err(bad("auth refused"));
    }
    Ok(b_pk)
}

fn parse_extra(p: &[u8], at: &mut usize) -> Option<String> {
    if *at >= p.len() { return None; }
    let n = p[*at] as usize;
    *at += 1;
    if *at + n > p.len() { return None; }
    let out = String::from_utf8_lossy(&p[*at..*at+n]).into_owned();
    *at += n;
    Some(out)
}

fn auth_parts<'a>(pk_b: &'a [u8; 32], pk_a: &'a [u8; 32], a_nonce: &'a [u8], b_nonce: &'a [u8], id_b: &'a str, id_a: &'a str) -> [&'a [u8]; 7] {
    [p::FED_AUTH2_SALT_V3, pk_b, pk_a, a_nonce, b_nonce, id_b.as_bytes(), id_a.as_bytes()]
}

async fn read_frame<S>(s: &mut S, max: u32) -> std::io::Result<(u8, Vec<u8>)>
where
    S: tokio::io::AsyncRead + Unpin,
{
    let mut h = [0u8; 4];
    s.read_exact(&mut h).await?;
    let n = u32::from_le_bytes(h);
    if n < 1 || n > max + 1 {
        return Err(bad("frame"));
    }
    let mut body = vec![0u8; n as usize];
    s.read_exact(&mut body).await?;
    Ok((body[0], body[1..].to_vec()))
}

async fn write_frame<S>(s: &mut S, data: &[u8]) -> std::io::Result<()>
where
    S: tokio::io::AsyncWrite + Unpin,
{
    s.write_all(data).await
}

fn bad(msg: &str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, msg.to_string())
}

pub async fn control_connect(fed: &Fed, identity: &Identity, idx: usize) -> std::io::Result<(tokio_rustls::client::TlsStream<TcpStream>, [u8;32])> {
    let peer = fed.peers.get(idx).ok_or_else(|| bad("peer"))?;
    let addr = Fed::control_addr(peer);
    let tcp = tokio::time::timeout(Duration::from_secs(3), TcpStream::connect(&addr)).await??;
    let server_name = ServerName::try_from("mhgu-hub").map_err(|_| bad("name"))?.to_owned();
    let mut tls = tokio::time::timeout(Duration::from_secs(3), fed.tls_connector.connect(server_name, tcp)).await??;
    let pubkey = client_handshake(&mut tls, identity, &peer.id, &fed.name, &fed.game_endpoint, &fed.control_endpoint).await?;
    fed.set_peer_pub(&peer.id, pubkey);
    Ok((tls, pubkey))
}

const PEER_IDLE: Duration = Duration::from_secs(60);

async fn conn_slot(fed: &Fed, idx: usize) -> Arc<tokio::sync::Mutex<Option<(PeerStream, Instant)>>> {
    let mut m = fed.conns.lock().await;
    m.entry(idx).or_insert_with(|| Arc::new(tokio::sync::Mutex::new(None))).clone()
}

pub async fn query_hubs(fed: &Fed, identity: &Identity, idx: usize, room: [u8; 16]) -> std::io::Result<Vec<HubAd>> {
    let slot = conn_slot(fed, idx).await;
    let mut g = slot.lock().await;
    if g.as_ref().map_or(true, |(_, t)| t.elapsed() > PEER_IDLE) {
        *g = None;
    }
    if g.is_none() {
        let (s, _) = control_connect(fed, identity, idx).await?;
        *g = Some((s, Instant::now()));
    }
    let res = {
        let s = &mut g.as_mut().unwrap().0;
        let mut req = Vec::new();
        req.extend_from_slice(&room);
        req.extend_from_slice(&4u16.to_le_bytes());
        async {
            write_frame(s, &p::frame(p::T_FED_LIST, &[&req])).await?;
            let (t, payload) = read_frame(s, p::FED_MAX_FRAME).await?;
            if t != p::T_FED_HUBS3 {
                return Err(bad("not signed hubs"));
            }
            Ok(p::parse_hubs3(&payload))
        }
        .await
    };
    match res {
        Ok(v) => {
            g.as_mut().unwrap().1 = Instant::now();
            Ok(v)
        }
        Err(e) => {
            *g = None;
            Err(e)
        }
    }
}


pub async fn query_code(fed: &Fed, identity: &Identity, idx: usize, code: [u8; p::CODE_LEN]) -> std::io::Result<Vec<HubAd>> {
    let slot = conn_slot(fed, idx).await;
    let mut g = slot.lock().await;
    if g.as_ref().map_or(true, |(_, t)| t.elapsed() > PEER_IDLE) {
        *g = None;
    }
    if g.is_none() {
        let (s, _) = control_connect(fed, identity, idx).await?;
        *g = Some((s, Instant::now()));
    }
    let res = {
        let s = &mut g.as_mut().unwrap().0;
        async {
            write_frame(s, &p::frame(p::T_FED_FIND, &[&code])).await?;
            let (t, payload) = read_frame(s, p::FED_MAX_FRAME).await?;
            if t != p::T_FED_HUBS3 {
                return Err(bad("not signed hubs"));
            }
            Ok(p::parse_hubs3(&payload))
        }
        .await
    };
    match res {
        Ok(v) => {
            g.as_mut().unwrap().1 = Instant::now();
            Ok(v)
        }
        Err(e) => {
            *g = None;
            Err(e)
        }
    }
}

fn ext_req(prefix: &[u8], depth: u8, path: &[String], qid: [u8; 8]) -> Vec<u8> {
    let mut req = prefix.to_vec();
    req.push(depth);
    let n = path.len().min(255);
    req.push(n as u8);
    for x in path.iter().take(255) {
        let b = x.as_bytes();
        let b = &b[..b.len().min(255)];
        req.push(b.len() as u8);
        req.extend_from_slice(b);
    }
    req.extend_from_slice(&qid);
    req
}

pub async fn query_hubs_ext(fed: &Fed, identity: &Identity, idx: usize, room: [u8; 16], depth: u8, path: &[String], qid: [u8; 8]) -> std::io::Result<Vec<HubAd>> {
    let slot = conn_slot(fed, idx).await;
    let mut g = slot.lock().await;
    if g.as_ref().map_or(true, |(_, t)| t.elapsed() > PEER_IDLE) {
        *g = None;
    }
    if g.is_none() {
        let (s, _) = control_connect(fed, identity, idx).await?;
        *g = Some((s, Instant::now()));
    }
    let mut prefix = Vec::new();
    prefix.extend_from_slice(&room);
    prefix.extend_from_slice(&4u16.to_le_bytes());
    let req = ext_req(&prefix, depth, path, qid);
    let res = {
        let s = &mut g.as_mut().unwrap().0;
        async {
            write_frame(s, &p::frame(p::T_FED_LIST_EXT, &[&req])).await?;
            let (t, payload) = read_frame(s, p::FED_MAX_FRAME).await?;
            if t != p::T_FED_HUBS_EXT3 {
                return Err(bad("not signed ext hubs"));
            }
            Ok(p::parse_hubs3(&payload))
        }
        .await
    };
    match res {
        Ok(v) => {
            g.as_mut().unwrap().1 = Instant::now();
            Ok(v)
        }
        Err(e) => {
            *g = None;
            Err(e)
        }
    }
}

pub async fn query_code_ext(fed: &Fed, identity: &Identity, idx: usize, code: [u8; p::CODE_LEN], depth: u8, path: &[String], qid: [u8; 8]) -> std::io::Result<Vec<HubAd>> {
    let slot = conn_slot(fed, idx).await;
    let mut g = slot.lock().await;
    if g.as_ref().map_or(true, |(_, t)| t.elapsed() > PEER_IDLE) {
        *g = None;
    }
    if g.is_none() {
        let (s, _) = control_connect(fed, identity, idx).await?;
        *g = Some((s, Instant::now()));
    }
    let req = ext_req(&code, depth, path, qid);
    let res = {
        let s = &mut g.as_mut().unwrap().0;
        async {
            write_frame(s, &p::frame(p::T_FED_FIND_EXT, &[&req])).await?;
            let (t, payload) = read_frame(s, p::FED_MAX_FRAME).await?;
            if t != p::T_FED_HUBS_EXT3 {
                return Err(bad("not signed ext hubs"));
            }
            Ok(p::parse_hubs3(&payload))
        }
        .await
    };
    match res {
        Ok(v) => {
            g.as_mut().unwrap().1 = Instant::now();
            Ok(v)
        }
        Err(e) => {
            *g = None;
            Err(e)
        }
    }
}

pub fn parse_punch_addr(p: &[u8]) -> Option<(std::net::SocketAddr, u64)> {
    if p.len() < 26 { return None; }
    let ip = std::net::Ipv4Addr::new(p[12], p[13], p[14], p[15]);
    let port = u16::from_be_bytes([p[16], p[17]]);
    let dkey = u64::from_le_bytes(p[18..26].try_into().ok()?);
    Some((std::net::SocketAddr::from((ip, port)), dkey))
}

// ---- federation state (-federation-state) -------------------------------

/// Load `allow ID` / `peer ID ADDR [control:ADDR] NAME` lines (Go layout; `control=` is accepted too).
pub fn load_state(path: &str, allow: &mut Vec<String>, peers: &mut Vec<Peer>) {
    if path.is_empty() || path == "none" {
        return;
    }
    let Ok(text) = std::fs::read_to_string(path) else { return };
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 2 || !fields[1].starts_with(crate::identity::ID_PREFIX) {
            continue;
        }
        match fields[0] {
            "allow" => {
                if !allow.iter().any(|a| a == fields[1]) {
                    allow.push(fields[1].to_string());
                }
            }
            "peer" if fields.len() >= 3 => {
                let addr = fields[2].to_string();
                let mut control = String::new();
                let mut name = Vec::new();
                for field in &fields[3..] {
                    if let Some(c) = field.strip_prefix("control:") {
                        control = c.to_string();
                    } else if let Some(c) = field.strip_prefix("control=") {
                        control = c.to_string();
                    } else {
                        name.push(*field);
                    }
                }
                if !peers.iter().any(|p| p.id == fields[1] || p.addr == addr) {
                    peers.push(Peer { addr, id: fields[1].to_string(), name: name.join(" "), control });
                }
            }
            _ => {}
        }
    }
}

/// Write approvals: one `allow` line per identity and one `peer` line per keyed peer.
pub fn save_state(path: &str, allow: &[String], peers: &[Peer]) -> std::io::Result<()> {
    if path.is_empty() || path == "none" {
        return Ok(());
    }
    let mut out = String::from("# mhgu-hub federation approvals (edited by the admin page; one id per line)\n");
    let mut seen = HashSet::new();
    for id in allow {
        if id.starts_with(crate::identity::ID_PREFIX) && seen.insert(id.clone()) {
            out.push_str(&format!("allow {id}\n"));
        }
    }
    let mut seen_peers = HashSet::new();
    for p in peers {
        if !p.id.starts_with(crate::identity::ID_PREFIX) || !seen_peers.insert(p.id.clone()) {
            continue;
        }
        let control = if p.control.is_empty() { String::new() } else { format!(" control:{}", p.control) };
        let name = if p.name.is_empty() { &p.addr } else { &p.name };
        out.push_str(&format!("peer {} {}{} {}\n", p.id, p.addr, control, name));
    }
    let tmp = format!("{path}.new");
    {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(out.as_bytes())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = f.set_permissions(std::fs::Permissions::from_mode(0o600));
        }
    }
    std::fs::rename(&tmp, path)
}


pub async fn query_peers(fed: &Fed, identity: &Identity, idx: usize) -> std::io::Result<Vec<p::PeerAd>> {
    let (mut s, _pubkey) = control_connect(fed, identity, idx).await?;
    write_frame(&mut s, &p::frame(p::T_FED_PEERS3, &[])).await?;
    let (t, payload) = read_frame(&mut s, p::FED_MAX_FRAME).await?;
    if t != p::T_FED_PEERS3_SIG {
        return Err(bad("not signed peers"));
    }
    p::verify_peer_list(&payload).ok_or_else(|| bad("bad peer list signature"))
}
