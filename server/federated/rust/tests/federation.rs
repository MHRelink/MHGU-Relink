use std::time::Duration;

use mhgu_hub::federation::Peer;
use mhgu_hub::protocol as p;
use mhgu_hub::{Config, Server};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

async fn read_frame(s: &mut TcpStream) -> (u8, Vec<u8>) {
    let mut h = [0u8; 4];
    s.read_exact(&mut h).await.unwrap();
    let n = u32::from_le_bytes(h) as usize;
    let mut b = vec![0u8; n];
    s.read_exact(&mut b).await.unwrap();
    (b[0], b[1..].to_vec())
}
fn frame(t: u8, parts: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    let n = 1 + parts.iter().map(|x| x.len()).sum::<usize>();
    out.extend_from_slice(&(n as u32).to_le_bytes());
    out.push(t);
    for x in parts { out.extend_from_slice(x); }
    out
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

#[tokio::test]
async fn v3_tls_list_signed_hubs() {
    let b_cfg = Config { addr: "127.0.0.1:0".into(), control: "127.0.0.1:0".into(), identity_file: String::new(), allow: vec!["*".into()], ..Config::default() };
    let b = Server::bind(b_cfg).await.unwrap();
    let mut host = TcpStream::connect(b.addr()).await.unwrap();
    host.write_all(&frame(p::T_HOST, &[&header(0), &info(7)])).await.unwrap();
    assert_eq!(read_frame(&mut host).await.0, p::T_HOSTED);

    let a_cfg = Config {
        addr: "127.0.0.1:0".into(),
        control: "127.0.0.1:0".into(),
        identity_file: String::new(),
        peers: vec![Peer { addr: b.addr().to_string(), id: b.identity().id.clone(), name: "B".into(), control: b.control_addr().to_string() }],
        ..Config::default()
    };
    let a = Server::bind(a_cfg).await.unwrap();
    let mut list = TcpStream::connect(a.addr()).await.unwrap();
    list.write_all(&frame(p::T_LIST, &[&header(0)])).await.unwrap();
    let (t, payload) = read_frame(&mut list).await;
    assert_eq!(t, p::T_HUBS4);
    let count = u32::from_le_bytes(payload[..4].try_into().unwrap());
    assert!(count >= 1, "A sees B hub: {count}");
    tokio::time::sleep(Duration::from_millis(10)).await;
}
