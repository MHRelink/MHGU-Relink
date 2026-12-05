//! MHGF v3 federation: TLS control connections, HELLO3, signed hub ads and proxied joins.

use std::collections::HashMap;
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

#[derive(Clone)]
pub struct RemoteAd {
    pub alias: u64,
    pub peer: usize,
    pub ad: HubAd,
    pub room: [u8; 16],
    pub seen: Instant,
}

pub struct Fed {
    pub peers: Vec<Peer>,
    pub allow: Vec<String>,
    pub auto: bool,
    pub name: String,
    pub advertise: String,
    pub remote: HashMap<u64, RemoteAd>,
    pub aliases: HashMap<(String, u64), u64>,
    pub aliases_rev: HashMap<u64, (String, u64)>,
    pub tls_acceptor: TlsAcceptor,
    pub tls_connector: TlsConnector,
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
    pub fn new(peers: Vec<Peer>, allow: Vec<String>, auto: bool, name: String, advertise: String, id: &Identity) -> std::io::Result<Self> {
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
            remote: HashMap::new(),
            aliases: HashMap::new(),
            aliases_rev: HashMap::new(),
            tls_acceptor: TlsAcceptor::from(Arc::new(server)),
            tls_connector: TlsConnector::from(Arc::new(client)),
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

pub async fn server_handshake<S>(stream: &mut S, identity: &Identity, allow: &[String], name: &str, advert: &str) -> std::io::Result<String>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let (t, hello) = read_frame(stream, p::FED_MAX_FRAME).await?;
    if t != p::T_FED_HELLO3 {
        return Err(bad("not a v3 hello"));
    }
    server_auth(stream, identity, allow, &hello, name, advert).await
}

pub async fn server_auth<S>(stream: &mut S, identity: &Identity, allow: &[String], hello: &[u8], name: &str, advert: &str) -> std::io::Result<String>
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
    let _peer_name = String::from_utf8_lossy(&hello[at..at + nl]).into_owned();
    at += nl;
    let a_nonce = &hello[at..at + p::FED_NONCE];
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
    let _ = (name, advert);
    write_frame(stream, &p::frame(p::T_FED_OK, &[])).await?;
    Ok(peer_id)
}

pub async fn client_handshake<S>(stream: &mut S, identity: &Identity, peer_id: &str) -> std::io::Result<[u8;32]>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let a_nonce = nonce();
    let name = b"rust-hub";
    let mut hello = Vec::new();
    hello.extend_from_slice(p::FED_MAGIC);
    hello.extend_from_slice(&p::FED_VERSION3.to_le_bytes());
    hello.push(identity.id.len() as u8);
    hello.extend_from_slice(identity.id.as_bytes());
    hello.extend_from_slice(&identity.public);
    hello.push(name.len() as u8);
    hello.extend_from_slice(name);
    hello.extend_from_slice(&a_nonce);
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
    let pubkey = client_handshake(&mut tls, identity, &peer.id).await?;
    Ok((tls, pubkey))
}

pub async fn query_hubs(fed: &Fed, identity: &Identity, idx: usize, room: [u8; 16]) -> std::io::Result<Vec<HubAd>> {
    let (mut s, _) = control_connect(fed, identity, idx).await?;
    let mut req = Vec::new();
    req.extend_from_slice(&room);
    req.extend_from_slice(&4u16.to_le_bytes());
    write_frame(&mut s, &p::frame(p::T_FED_LIST, &[&req])).await?;
    let (t, payload) = read_frame(&mut s, p::FED_MAX_FRAME).await?;
    if t != p::T_FED_HUBS3 {
        return Err(bad("not signed hubs"));
    }
    Ok(p::parse_hubs3(&payload))
}


pub async fn query_code(fed: &Fed, identity: &Identity, idx: usize, code: [u8; p::CODE_LEN]) -> std::io::Result<Vec<HubAd>> {
    let (mut s, _) = control_connect(fed, identity, idx).await?;
    write_frame(&mut s, &p::frame(p::T_FED_FIND, &[&code])).await?;
    let (t, payload) = read_frame(&mut s, p::FED_MAX_FRAME).await?;
    if t != p::T_FED_HUBS3 { return Err(bad("not signed hubs")); }
    Ok(p::parse_hubs3(&payload))
}

fn ext_req(prefix: &[u8], depth: u8, path: &[String]) -> Vec<u8> {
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
    req
}

pub async fn query_hubs_ext(fed: &Fed, identity: &Identity, idx: usize, room: [u8; 16], depth: u8, path: &[String]) -> std::io::Result<Vec<HubAd>> {
    let (mut s, _) = control_connect(fed, identity, idx).await?;
    let mut prefix = Vec::new();
    prefix.extend_from_slice(&room);
    prefix.extend_from_slice(&4u16.to_le_bytes());
    let req = ext_req(&prefix, depth, path);
    write_frame(&mut s, &p::frame(p::T_FED_LIST_EXT, &[&req])).await?;
    let (t, payload) = read_frame(&mut s, p::FED_MAX_FRAME).await?;
    if t != p::T_FED_HUBS_EXT3 { return Err(bad("not signed ext hubs")); }
    Ok(p::parse_hubs3(&payload))
}

pub async fn query_code_ext(fed: &Fed, identity: &Identity, idx: usize, code: [u8; p::CODE_LEN], depth: u8, path: &[String]) -> std::io::Result<Vec<HubAd>> {
    let (mut s, _) = control_connect(fed, identity, idx).await?;
    let req = ext_req(&code, depth, path);
    write_frame(&mut s, &p::frame(p::T_FED_FIND_EXT, &[&req])).await?;
    let (t, payload) = read_frame(&mut s, p::FED_MAX_FRAME).await?;
    if t != p::T_FED_HUBS_EXT3 { return Err(bad("not signed ext hubs")); }
    Ok(p::parse_hubs3(&payload))
}

pub fn parse_punch_addr(p: &[u8]) -> Option<(std::net::SocketAddr, u64)> {
    if p.len() < 26 { return None; }
    let ip = std::net::Ipv4Addr::new(p[12], p[13], p[14], p[15]);
    let port = u16::from_be_bytes([p[16], p[17]]);
    let dkey = u64::from_le_bytes(p[18..26].try_into().ok()?);
    Some((std::net::SocketAddr::from((ip, port)), dkey))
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
