// SPDX-License-Identifier: GPL-3.0-only
// Based on the MIT-licensed original hub server, Copyright (c) 2026 Rokk; MIT notice kept in LICENSE-MIT as attribution.

//! HTTP surface: well-known, status API, admin token/log/approve, LAN beacons and state.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use mhgu_hub::federation::{beacon, candidate_endpoint, control_for, parse_beacon};
use mhgu_hub::identity::Identity;
use mhgu_hub::protocol as p;
use mhgu_hub::{Config, Server};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

fn frame(t: u8, parts: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    let n = 1 + parts.iter().map(|x| x.len()).sum::<usize>();
    out.extend_from_slice(&(n as u32).to_le_bytes());
    out.push(t);
    for x in parts { out.extend_from_slice(x); }
    out
}

async fn read_frame(s: &mut TcpStream) -> (u8, Vec<u8>) {
    let mut h = [0u8; 4];
    s.read_exact(&mut h).await.unwrap();
    let n = u32::from_le_bytes(h) as usize;
    let mut b = vec![0u8; n];
    s.read_exact(&mut b).await.unwrap();
    (b[0], b[1..].to_vec())
}

fn header(room: u8) -> Vec<u8> {
    let mut h = vec![0u8; p::HEADER_SIZE];
    h[..4].copy_from_slice(b"MHGS");
    h[4..6].copy_from_slice(&p::SERVER_PROTO.to_le_bytes());
    h[6..8].copy_from_slice(&4u16.to_le_bytes());
    for b in &mut h[8..24] { *b = room; }
    h
}

fn info(session: u8) -> [u8; p::NETINFO_SIZE] {
    let mut i = [0u8; p::NETINFO_SIZE];
    i[p::NI_NET_TYPE] = 2;
    i[p::NI_SSID] = 10;
    i[p::NI_NODE_MAX] = 4;
    i[p::NI_NODE_COUNT] = 1;
    i[p::NI_SESSION_ID] = session;
    i[p::NI_BSSID..p::NI_BSSID + 6].fill(session);
    i
}

fn cfg(web: &str, token: &str) -> Config {
    Config {
        addr: "127.0.0.1:0".into(),
        control: "127.0.0.1:0".into(),
        identity_file: String::new(),
        web: web.into(),
        web_token: token.into(),
        web_dir: String::new(),
        discover_lan: false,
        federation_state: String::new(),
        ..Config::default()
    }
}

async fn start(web: &str, token: &str) -> std::sync::Arc<Server> {
    Server::bind(cfg(web, token)).await.unwrap()
}

/// Host one hub and return (held connection, hub id).
async fn host_hub(srv: &Server, session: u8) -> (TcpStream, u64) {
    let mut host = TcpStream::connect(srv.addr()).await.unwrap();
    host.write_all(&frame(p::T_HOST, &[&header(0), &info(session)])).await.unwrap();
    let (t, payload) = read_frame(&mut host).await;
    assert_eq!(t, p::T_HOSTED);
    (host, u64::from_le_bytes(payload[..8].try_into().unwrap()))
}

async fn request(addr: std::net::SocketAddr, text: String) -> (u16, String) {
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(text.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    s.read_to_end(&mut out).await.unwrap();
    let text = String::from_utf8_lossy(&out).into_owned();
    let status = text.split_whitespace().nth(1).and_then(|x| x.parse().ok()).unwrap();
    let body = text.split_once("\r\n\r\n").map(|x| x.1.to_string()).unwrap_or_default();
    (status, body)
}

async fn get(addr: std::net::SocketAddr, path: &str) -> (u16, String) {
    request(addr, format!("GET {path} HTTP/1.1\r\nHost: mhgu-hub\r\nConnection: close\r\n\r\n")).await
}

async fn post(addr: std::net::SocketAddr, path: &str, body: &str) -> (u16, String) {
    request(addr, format!(
        "POST {path} HTTP/1.1\r\nHost: mhgu-hub\r\nContent-Type: application/x-www-form-urlencoded\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )).await
}

#[tokio::test]
async fn well_known_has_control_endpoint_versions_and_key() {
    let srv = start("127.0.0.1:0", "tok").await;
    let (status, body) = get(srv.web_addr().unwrap(), "/.well-known/mhgu-federation").await;
    assert_eq!(status, 200);
    let doc: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(doc["server_id"], json!(srv.identity().id));
    assert_eq!(doc["versions"], json!([3, 2]));
    assert_eq!(doc["control_endpoint"], json!(format!("127.0.0.1:{}", srv.control_addr().port())));
    assert_eq!(doc["keys"][0]["key_id"], json!(srv.identity().id));
    assert_eq!(doc["keys"][0]["public_key"], json!(hex::encode(srv.identity().public)));
    let caps: Vec<String> = serde_json::from_value(doc["capabilities"].clone()).unwrap();
    for want in ["list", "find", "join", "identity", "tls-control", "signed-ads", "peers3"] {
        assert!(caps.iter().any(|c| c == want), "capability {want}: {caps:?}");
    }
}

#[tokio::test]
async fn api_hubs_reports_the_hosted_hub() {
    let srv = start("127.0.0.1:0", "tok").await;
    let (_host, hub) = host_hub(&srv, 5).await;
    let (status, body) = get(srv.web_addr().unwrap(), "/api/hubs").await;
    assert_eq!(status, 200);
    let doc: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(doc["hubs"].as_array().unwrap().len(), 1);
    assert_eq!(doc["hubs"][0]["id"], json!(format!("{hub:016x}")));
    assert_eq!(doc["hubs"][0]["players"], json!(1));
    assert_eq!(doc["hubs"][0]["room"], json!("public"));
    assert_eq!(doc["players"], json!(1));
    assert!(doc["uptime"].is_u64());
    assert_eq!(doc["peers"].as_array().unwrap().len(), 0);
    assert_eq!(doc["candidates"].as_array().unwrap().len(), 0);
    assert_eq!(doc["federated_joins"], json!(0));
    assert_eq!(doc["federated_bytes"], json!(0));
    assert_eq!(doc["federated_presence"], json!(0));
}

#[tokio::test]
async fn admin_needs_the_token_and_lists_hubs() {
    let srv = start("127.0.0.1:0", "secret").await;
    let (_host, hub) = host_hub(&srv, 6).await;
    let addr = srv.web_addr().unwrap();

    assert_eq!(get(addr, "/admin").await.0, 401);
    assert_eq!(get(addr, "/admin?token=wrong").await.0, 401);
    assert_eq!(get(addr, "/admin/log").await.0, 401);

    let (status, page) = get(addr, "/admin?token=secret").await;
    assert_eq!(status, 200);
    assert!(page.contains(&srv.identity().id));
    assert!(page.contains(&format!("{hub:016x}")));
    assert!(page.contains("MHGF v3"));

    let (status, log) = get(addr, "/admin/log?token=secret").await;
    assert_eq!(status, 200);
    assert!(log.contains("hub "));
    assert!(log.contains("up"));

    let (status, body) = post(addr, "/admin/approve?token=secret", "id=ed25519:NOPE").await;
    assert_eq!(status, 200);
    assert!(body.contains("approve:"));
    assert!(body.contains("no longer known"));
}

#[tokio::test]
async fn admin_token_is_random_when_not_given() {
    let srv = start("127.0.0.1:0", "").await;
    let token = srv.web_token().to_string();
    assert_eq!(token.len(), 24);
    assert!(token.chars().all(|c| c.is_ascii_hexdigit()));
    assert_eq!(get(srv.web_addr().unwrap(), "/admin").await.0, 401);
    assert_eq!(get(srv.web_addr().unwrap(), &format!("/admin?token={token}")).await.0, 200);
}

#[test]
fn beacon_roundtrip_and_signature() {
    let id = Identity::generate();
    let raw = beacon(&id, "0.0.0.0:39510", "Test Server");
    let parsed = parse_beacon(&raw).unwrap();
    assert_eq!(parsed.id, id.id);
    assert_eq!(parsed.endpoint, "0.0.0.0:39510");
    assert_eq!(parsed.name, "Test Server");
    assert_eq!(parsed.public, id.public);

    let mut bad_sig = raw.clone();
    let last = bad_sig.len() - 1;
    bad_sig[last] ^= 0x01;
    assert!(parse_beacon(&bad_sig).is_none());

    let mut bad_name = raw.clone();
    let name_at = raw.len() - 64 - "Test Server".len();
    bad_name[name_at] ^= 0x01;
    assert!(parse_beacon(&bad_name).is_none());

    assert_eq!(
        candidate_endpoint("0.0.0.0:39510", "192.168.1.5".parse().unwrap()).as_deref(),
        Some("192.168.1.5:39510")
    );
    assert_eq!(control_for("192.168.1.5:39510"), "192.168.1.5:39514");
}

fn temp_state(tag: &str) -> String {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    std::env::temp_dir()
        .join(format!("mhgu-state-{}-{tag}-{nanos}", std::process::id()))
        .to_string_lossy()
        .into_owned()
}

#[tokio::test]
async fn approve_persists_allow_and_peer_lines() {
    let path = temp_state("approve");
    let id = Identity::generate().id;
    let srv = Server::bind(Config {
        federation_state: path.clone(),
        ..cfg("127.0.0.1:0", "tok")
    }).await.unwrap();
    srv.add_candidate(&id, "LAN Peer", "10.0.0.5:39510", "", [7u8; 32]).await;

    let addr = srv.web_addr().unwrap();
    let (_, body) = get(addr, "/api/hubs").await;
    let doc: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(doc["candidates"].as_array().unwrap().len(), 1);
    assert_eq!(doc["candidates"][0]["id"], json!(id));
    assert_eq!(doc["candidates"][0]["configured"], json!(false));

    let (status, body) = post(addr, "/admin/approve?token=tok", &format!("id={id}")).await;
    assert_eq!(status, 200, "{body}");
    assert!(body.contains(&format!("approved {id}")), "{body}");

    let saved = std::fs::read_to_string(&path).unwrap();
    assert!(saved.contains(&format!("allow {id}")), "{saved}");
    assert!(saved.contains(&format!("peer {id} 10.0.0.5:39510")), "{saved}");
    assert!(saved.contains("control:10.0.0.5:39514"), "{saved}");

    let (_, body) = get(addr, "/api/hubs").await;
    let doc: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(doc["peers"].as_array().unwrap().len(), 1);
    assert_eq!(doc["peers"][0]["addr"], json!("10.0.0.5:39510"));
    assert_eq!(doc["peers"][0]["control"], json!("10.0.0.5:39514"));
    assert_eq!(doc["candidates"][0]["configured"], json!(true));

    // A new server reads the approvals at startup.
    let again = Server::bind(Config {
        federation_state: path.clone(),
        ..cfg("127.0.0.1:0", "tok")
    }).await.unwrap();
    let (_, body) = get(again.web_addr().unwrap(), "/api/hubs").await;
    let doc: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(doc["peers"].as_array().unwrap().len(), 1);
    assert_eq!(doc["peers"][0]["addr"], json!("10.0.0.5:39510"));

    let _ = std::fs::remove_file(&path);
}

#[tokio::test]
async fn web_dir_serves_files_and_refuses_traversal() {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let dir = std::env::temp_dir().join(format!("mhgu-web-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("index.html"), "<h1>custom-ui</h1>").unwrap();
    let srv = Server::bind(Config {
        web_dir: dir.to_string_lossy().into_owned(),
        ..cfg("127.0.0.1:0", "tok")
    }).await.unwrap();
    let addr = srv.web_addr().unwrap();

    let (status, body) = get(addr, "/").await;
    assert_eq!(status, 200);
    assert!(body.contains("custom-ui"));

    let (status, _) = get(addr, "/../Cargo.toml").await;
    assert_eq!(status, 404);

    let _ = std::fs::remove_dir_all(&dir);
    tokio::time::sleep(Duration::from_millis(10)).await;
}
