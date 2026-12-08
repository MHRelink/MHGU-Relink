// SPDX-License-Identifier: GPL-3.0-only
// Based on the MIT-licensed original hub server, Copyright (c) 2026 Rokk; MIT notice kept in LICENSE-MIT as attribution.

use std::net::SocketAddr;
use std::time::Duration;

use mhgu_hub::federation::Peer;
use mhgu_hub::protocol as p;
use mhgu_hub::{Config, Server};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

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

fn cfg() -> Config {
    Config {
        addr: "127.0.0.1:0".into(),
        control: "127.0.0.1:0".into(),
        identity_file: String::new(),
        allow: vec!["*".into()],
        ..Config::default()
    }
}

fn prefix(pair: u32, secret: u64) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(p::UDP_MAGIC);
    b.extend_from_slice(&pair.to_le_bytes());
    b.extend_from_slice(&secret.to_le_bytes());
    b
}
fn query(pair: u32, secret: u64) -> Vec<u8> {
    let mut b = prefix(pair, secret);
    b.extend_from_slice(p::PEER_QUERY);
    b.extend_from_slice(&[0u8; 12]);
    b
}
fn udp_addr(s: &Server) -> SocketAddr {
    SocketAddr::new(s.addr().ip(), s.addr().port())
}

async fn direct_answer(sock: &UdpSocket) -> (u32, u64, SocketAddr, u64) {
    let mut buf = [0u8; 128];
    for _ in 0..40 {
        let Ok(Ok((n, _))) = tokio::time::timeout(Duration::from_millis(250), sock.recv_from(&mut buf)).await else { continue };
        if n != p::PEER_QUERY_SIZE || &buf[..4] != p::PEER_ANSWER { continue; }
        let pair = u32::from_le_bytes(buf[4..8].try_into().unwrap());
        let secret = u64::from_le_bytes(buf[8..16].try_into().unwrap());
        let ip = std::net::Ipv4Addr::new(buf[16], buf[17], buf[18], buf[19]);
        let port = u16::from_be_bytes([buf[20], buf[21]]);
        let dkey = u64::from_le_bytes(buf[24..32].try_into().unwrap());
        return (pair, secret, SocketAddr::from((ip, port)), dkey);
    }
    panic!("no direct answer");
}

async fn play(a: &Server, b: &Server) -> (TcpStream, TcpStream, u32, u64, u32, u64) {
    let mut host = TcpStream::connect(b.addr()).await.unwrap();
    host.write_all(&frame(p::T_HOST, &[&header(0), &info(7)])).await.unwrap();
    assert_eq!(read_frame(&mut host).await.0, p::T_HOSTED);

    let mut list = TcpStream::connect(a.addr()).await.unwrap();
    list.write_all(&frame(p::T_LIST, &[&header(0)])).await.unwrap();
    let (t, lp) = read_frame(&mut list).await;
    assert_eq!(t, p::T_HUBS4);
    assert!(u32::from_le_bytes(lp[..4].try_into().unwrap()) >= 1, "no federated hub listed");
    let alias = u64::from_le_bytes(lp[4..12].try_into().unwrap());

    let mut player = TcpStream::connect(a.addr()).await.unwrap();
    player.write_all(&frame(p::T_JOIN, &[&header(0), &alias.to_le_bytes()])).await.unwrap();
    let (t, tp) = read_frame(&mut host).await;
    assert_eq!(t, p::T_INCOMING);
    let ticket = u64::from_le_bytes(tp[..8].try_into().unwrap());
    let mut attach = TcpStream::connect(b.addr()).await.unwrap();
    attach.write_all(&frame(p::T_ATTACH, &[&header(0), &ticket.to_le_bytes()])).await.unwrap();
    let (t, hp) = read_frame(&mut attach).await;
    assert_eq!(t, p::T_SPLICED);
    let (t, pp) = read_frame(&mut player).await;
    assert_eq!(t, p::T_SPLICED);
    let peer_pair = u32::from_le_bytes(hp[..4].try_into().unwrap());
    let host_secret = u64::from_le_bytes(hp[4..12].try_into().unwrap());
    let local_pair = u32::from_le_bytes(pp[..4].try_into().unwrap());
    let local_secret = u64::from_le_bytes(pp[4..12].try_into().unwrap());
    assert_eq!(local_pair, peer_pair, "origin pair id must be reused on the leg");
    player.write_all(b"up").await.unwrap();
    let mut got = [0u8; 2];
    attach.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"up");
    attach.write_all(b"down").await.unwrap();
    let mut back = [0u8; 4];
    player.read_exact(&mut back).await.unwrap();
    assert_eq!(&back, b"down");
    (player, attach, local_pair, local_secret, peer_pair, host_secret)
}

#[tokio::test]
async fn join_by_session_code_across_servers() {
    let b = Server::bind(cfg()).await.unwrap();
    let mut host = TcpStream::connect(b.addr()).await.unwrap();
    let code = b"ABCD2345";
    host.write_all(&frame(p::T_HOST, &[&header(0), &info(3), code])).await.unwrap();
    assert_eq!(read_frame(&mut host).await.0, p::T_HOSTED);

    let a_cfg = Config {
        peers: vec![Peer { addr: b.addr().to_string(), id: b.identity().id.clone(), name: "B".into(), control: b.control_addr().to_string() }],
        ..cfg()
    };
    let a = Server::bind(a_cfg).await.unwrap();

    // FIND by the session code, from a different room: the code is the invitation.
    let mut find = TcpStream::connect(a.addr()).await.unwrap();
    find.write_all(&frame(p::T_FIND, &[&header(5), code])).await.unwrap();
    let (t, fp) = read_frame(&mut find).await;
    assert_eq!(t, p::T_HUBS4);
    assert_eq!(u32::from_le_bytes(fp[..4].try_into().unwrap()), 1, "federated FIND lost the code");
    let alias = u64::from_le_bytes(fp[4..12].try_into().unwrap());

    let mut player = TcpStream::connect(a.addr()).await.unwrap();
    let mut body = Vec::new();
    body.extend_from_slice(&alias.to_le_bytes());
    body.extend_from_slice(code);
    player.write_all(&frame(p::T_JOIN, &[&header(5), &body])).await.unwrap();
    let (t, tp) = read_frame(&mut host).await;
    assert_eq!(t, p::T_INCOMING);
    let ticket = u64::from_le_bytes(tp[..8].try_into().unwrap());
    let mut attach = TcpStream::connect(b.addr()).await.unwrap();
    attach.write_all(&frame(p::T_ATTACH, &[&header(5), &ticket.to_le_bytes()])).await.unwrap();
    assert_eq!(read_frame(&mut attach).await.0, p::T_SPLICED);
    assert_eq!(read_frame(&mut player).await.0, p::T_SPLICED);
    player.write_all(b"invited").await.unwrap();
    let mut got = [0u8; 7];
    attach.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"invited");
}

#[tokio::test]
async fn two_servers_direct_punch() {
    let b = Server::bind(cfg()).await.unwrap();
    let a_cfg = Config {
        peers: vec![Peer { addr: b.addr().to_string(), id: b.identity().id.clone(), name: "B".into(), control: b.control_addr().to_string() }],
        ..cfg()
    };
    let a = Server::bind(a_cfg).await.unwrap();
    let (_player, _attach, local_pair, local_secret, peer_pair, host_secret) = play(&a, &b).await;

    let player_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let host_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    player_udp.send_to(&prefix(local_pair, local_secret), udp_addr(&a)).await.unwrap();
    host_udp.send_to(&prefix(peer_pair, host_secret), udp_addr(&b)).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;

    // Registrations and relay still work as the fallback.
    player_udp.send_to(&[prefix(local_pair, local_secret), b"relay up".to_vec()].concat(), udp_addr(&a)).await.unwrap();
    let mut buf = [0u8; 64];
    let (n, _) = tokio::time::timeout(Duration::from_secs(3), host_udp.recv_from(&mut buf)).await.unwrap().unwrap();
    assert_eq!(&buf[..n], b"relay up");

    player_udp.send_to(&query(local_pair, local_secret), udp_addr(&a)).await.unwrap();
    host_udp.send_to(&query(peer_pair, host_secret), udp_addr(&b)).await.unwrap();
    let (pa, ps, paddr, dk) = direct_answer(&player_udp).await;
    let (ha, hs, haddr, dk2) = direct_answer(&host_udp).await;
    assert_eq!((pa, ps), (local_pair, local_secret));
    assert_eq!((ha, hs), (peer_pair, host_secret));
    assert!(dk != 0 && dk == dk2, "direct keys differ: {dk:016x} / {dk2:016x}");

    player_udp.send_to(&[prefix(local_pair, dk), b"direct up".to_vec()].concat(), paddr).await.unwrap();
    let (n, _) = tokio::time::timeout(Duration::from_secs(3), host_udp.recv_from(&mut buf)).await.unwrap().unwrap();
    assert_eq!(u32::from_le_bytes(buf[4..8].try_into().unwrap()), peer_pair);
    assert_eq!(&buf[p::UDP_HEADER..n], b"direct up");

    host_udp.send_to(&[prefix(peer_pair, dk), b"direct down".to_vec()].concat(), haddr).await.unwrap();
    let (n, _) = tokio::time::timeout(Duration::from_secs(3), player_udp.recv_from(&mut buf)).await.unwrap().unwrap();
    assert_eq!(u32::from_le_bytes(buf[4..8].try_into().unwrap()), local_pair);
    assert_eq!(&buf[p::UDP_HEADER..n], b"direct down");
}

#[tokio::test]
async fn three_servers_transitive_punch() {
    let c = Server::bind(Config { transitive: 1, ..cfg() }).await.unwrap();
    let a = Server::bind(Config { transitive: 1, ..cfg() }).await.unwrap();
    let b_cfg = Config {
        transitive: 1,
        peers: vec![
            Peer { addr: c.addr().to_string(), id: c.identity().id.clone(), name: "C".into(), control: c.control_addr().to_string() },
            Peer { addr: a.addr().to_string(), id: a.identity().id.clone(), name: "A".into(), control: a.control_addr().to_string() },
        ],
        ..cfg()
    };
    let b = Server::bind(b_cfg).await.unwrap();
    a.add_peer(Peer { addr: b.addr().to_string(), id: b.identity().id.clone(), name: "B".into(), control: b.control_addr().to_string() }).await;
    let (_player, _attach, local_pair, local_secret, peer_pair, host_secret) = play(&a, &c).await;
    assert_eq!(local_pair, peer_pair);

    let player_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let host_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    player_udp.send_to(&prefix(local_pair, local_secret), udp_addr(&a)).await.unwrap();
    host_udp.send_to(&prefix(peer_pair, host_secret), udp_addr(&c)).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;

    player_udp.send_to(&[prefix(local_pair, local_secret), b"chain up".to_vec()].concat(), udp_addr(&a)).await.unwrap();
    let mut buf = [0u8; 64];
    let (n, _) = tokio::time::timeout(Duration::from_secs(3), host_udp.recv_from(&mut buf)).await.unwrap().unwrap();
    assert_eq!(&buf[..n], b"chain up");

    player_udp.send_to(&query(local_pair, local_secret), udp_addr(&a)).await.unwrap();
    host_udp.send_to(&query(peer_pair, host_secret), udp_addr(&c)).await.unwrap();
    let (pa, ps, paddr, dk) = direct_answer(&player_udp).await;
    let (ha, hs, haddr, dk2) = direct_answer(&host_udp).await;
    assert_eq!((pa, ps), (local_pair, local_secret));
    assert_eq!((ha, hs), (peer_pair, host_secret));
    assert!(dk != 0 && dk == dk2, "transitive direct keys differ: {dk:016x} / {dk2:016x}");

    player_udp.send_to(&[prefix(local_pair, dk), b"chain direct up".to_vec()].concat(), paddr).await.unwrap();
    let (n, _) = tokio::time::timeout(Duration::from_secs(3), host_udp.recv_from(&mut buf)).await.unwrap().unwrap();
    assert_eq!(&buf[p::UDP_HEADER..n], b"chain direct up");

    host_udp.send_to(&[prefix(peer_pair, dk), b"chain direct down".to_vec()].concat(), haddr).await.unwrap();
    let (n, _) = tokio::time::timeout(Duration::from_secs(3), player_udp.recv_from(&mut buf)).await.unwrap().unwrap();
    assert_eq!(&buf[p::UDP_HEADER..n], b"chain direct down");
}
