// SPDX-License-Identifier: GPL-3.0-only
// Based on the MIT-licensed original hub server, Copyright (c) 2026 Rokk; MIT notice kept in LICENSE-MIT as attribution.

use std::time::Duration;

use mhgu_hub::protocol as p;
use mhgu_hub::{Config, Server};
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
    let mut body = vec![0u8; n];
    s.read_exact(&mut body).await.unwrap();
    (body[0], body[1..].to_vec())
}

fn header(proto: u16, room: u8) -> Vec<u8> {
    let mut h = vec![0u8; p::HEADER_SIZE];
    h[..4].copy_from_slice(b"MHGS");
    h[4..6].copy_from_slice(&p::SERVER_PROTO.to_le_bytes());
    h[6..8].copy_from_slice(&proto.to_le_bytes());
    for b in &mut h[8..24] { *b = room; }
    h
}

fn header2(link: u16, room: u8) -> Vec<u8> {
    let mut h = vec![0u8; p::HEADER_SIZE2];
    h[..4].copy_from_slice(b"MHGS");
    h[4..6].copy_from_slice(&p::SERVER_PROTO2.to_le_bytes());
    h[6..8].copy_from_slice(&link.to_le_bytes());
    for b in &mut h[8..24] { *b = room; }
    h[24..40].fill(0x42); // the port id the player agreed to share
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
async fn host_list_join_tcp() {
    let cfg = Config { addr: "127.0.0.1:0".into(), control: "127.0.0.1:0".into(), identity_file: String::new(), ..Config::default() };
    let srv = Server::bind(cfg).await.unwrap();
    let addr = srv.addr();

    let mut host = TcpStream::connect(addr).await.unwrap();
    host.write_all(&frame(p::T_HOST, &[&header(4, 0), &info(7)])).await.unwrap();
    let (t, hp) = read_frame(&mut host).await;
    assert_eq!(t, p::T_HOSTED);
    let hub = u64::from_le_bytes(hp[..8].try_into().unwrap());

    let mut list = TcpStream::connect(addr).await.unwrap();
    list.write_all(&frame(p::T_LIST, &[&header(4, 0)])).await.unwrap();
    let (t, lp) = read_frame(&mut list).await;
    assert_eq!(t, p::T_HUBS4);
    assert_eq!(u32::from_le_bytes(lp[..4].try_into().unwrap()), 1);

    let mut player = TcpStream::connect(addr).await.unwrap();
    player.write_all(&frame(p::T_JOIN, &[&header(4, 0), &hub.to_le_bytes()])).await.unwrap();
    let (t, tp) = read_frame(&mut host).await;
    assert_eq!(t, p::T_INCOMING);
    let ticket = u64::from_le_bytes(tp[..8].try_into().unwrap());
    let mut attach = TcpStream::connect(addr).await.unwrap();
    attach.write_all(&frame(p::T_ATTACH, &[&header(4, 0), &ticket.to_le_bytes()])).await.unwrap();
    assert_eq!(read_frame(&mut attach).await.0, p::T_SPLICED);
    assert_eq!(read_frame(&mut player).await.0, p::T_SPLICED);

    player.write_all(b"up").await.unwrap();
    let mut got = [0u8; 2];
    attach.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"up");
    attach.write_all(b"down").await.unwrap();
    let mut back = [0u8; 4];
    player.read_exact(&mut back).await.unwrap();
    assert_eq!(&back, b"down");

    tokio::time::sleep(Duration::from_millis(10)).await;
}

// MH3U / MH4U use their own per-region link protocols and the old HUBS form.
#[tokio::test]
async fn mh3g_4g_old_hubs_form() {
    let cfg = Config { addr: "127.0.0.1:0".into(), control: "127.0.0.1:0".into(), identity_file: String::new(), ..Config::default() };
    let srv = Server::bind(cfg).await.unwrap();
    let addr = srv.addr();

    for proto in [p::PROTO_MH4U_US, p::PROTO_MH3U_US] {
        let mut host = TcpStream::connect(addr).await.unwrap();
        host.write_all(&frame(p::T_HOST, &[&header(proto, 0), &info(10)])).await.unwrap();
        let (t, hp) = read_frame(&mut host).await;
        assert_eq!(t, p::T_HOSTED);
        let id = u64::from_le_bytes(hp[..8].try_into().unwrap());

        let mut list = TcpStream::connect(addr).await.unwrap();
        list.write_all(&frame(p::T_LIST, &[&header(proto, 0)])).await.unwrap();
        let (t, lp) = read_frame(&mut list).await;
        assert_eq!(t, p::T_HUBS);
        assert_eq!(u32::from_le_bytes(lp[..4].try_into().unwrap()), 1);
        assert_eq!(u64::from_le_bytes(lp[4..12].try_into().unwrap()), id);
        assert_eq!(lp.len(), 4 + 8 + p::NETINFO_SIZE);
    }

    let mut glist = TcpStream::connect(addr).await.unwrap();
    glist.write_all(&frame(p::T_LIST, &[&header(4, 0)])).await.unwrap();
    let (t, gp) = read_frame(&mut glist).await;
    assert_eq!(t, p::T_HUBS4);
    assert_eq!(u32::from_le_bytes(gp[..4].try_into().unwrap()), 0);
}

// MH Rise hosts under 0x5201/0x5202 and expects the old HUBS form; its hubs stay apart from MHGU's.
#[tokio::test]
async fn mh_rise_old_hubs_form_and_separate_group() {
    let cfg = Config { addr: "127.0.0.1:0".into(), control: "127.0.0.1:0".into(), identity_file: String::new(), ..Config::default() };
    let srv = Server::bind(cfg).await.unwrap();
    let addr = srv.addr();

    let mut host = TcpStream::connect(addr).await.unwrap();
    host.write_all(&frame(p::T_HOST, &[&header(p::PROTO_RISE2, 0), &info(9)])).await.unwrap();
    let (t, hp) = read_frame(&mut host).await;
    assert_eq!(t, p::T_HOSTED);
    let rise_id = u64::from_le_bytes(hp[..8].try_into().unwrap());

    let mut list = TcpStream::connect(addr).await.unwrap();
    list.write_all(&frame(p::T_LIST, &[&header(p::PROTO_RISE2, 0)])).await.unwrap();
    let (t, lp) = read_frame(&mut list).await;
    assert_eq!(t, p::T_HUBS);
    assert_eq!(u32::from_le_bytes(lp[..4].try_into().unwrap()), 1);
    assert_eq!(u64::from_le_bytes(lp[4..12].try_into().unwrap()), rise_id);
    assert_eq!(lp.len(), 4 + 8 + p::NETINFO_SIZE);

    let mut glist = TcpStream::connect(addr).await.unwrap();
    glist.write_all(&frame(p::T_LIST, &[&header(4, 0)])).await.unwrap();
    let (t, gp) = read_frame(&mut glist).await;
    assert_eq!(t, p::T_HUBS4);
    assert_eq!(u32::from_le_bytes(gp[..4].try_into().unwrap()), 0);
}

// MHXX sends lobby protocol 2 and link protocol 0x5802, but expects the old HUBS form.
// Its hubs stay in a group of their own: a GU list never shows them and vice versa.
#[tokio::test]
async fn mhxx_old_hubs_form_and_separate_group() {
    let cfg = Config { addr: "127.0.0.1:0".into(), control: "127.0.0.1:0".into(), identity_file: String::new(), ..Config::default() };
    let srv = Server::bind(cfg).await.unwrap();
    let addr = srv.addr();

    let mut gu = TcpStream::connect(addr).await.unwrap();
    gu.write_all(&frame(p::T_HOST, &[&header(4, 0), &info(7)])).await.unwrap();
    let (t, hp) = read_frame(&mut gu).await;
    assert_eq!(t, p::T_HOSTED);
    let gu_id = u64::from_le_bytes(hp[..8].try_into().unwrap());

    let mut xx = TcpStream::connect(addr).await.unwrap();
    xx.write_all(&frame(p::T_HOST, &[&header2(p::PROTO_MHXX, 0), &info(8)])).await.unwrap();
    let (t, xp) = read_frame(&mut xx).await;
    assert_eq!(t, p::T_HOSTED);
    let xx_id = u64::from_le_bytes(xp[..8].try_into().unwrap());

    let mut list = TcpStream::connect(addr).await.unwrap();
    list.write_all(&frame(p::T_LIST, &[&header2(p::PROTO_MHXX, 0)])).await.unwrap();
    let (t, lp) = read_frame(&mut list).await;
    assert_eq!(t, p::T_HUBS);
    assert_eq!(u32::from_le_bytes(lp[..4].try_into().unwrap()), 1);
    assert_eq!(u64::from_le_bytes(lp[4..12].try_into().unwrap()), xx_id);
    assert_eq!(lp.len(), 4 + 8 + p::NETINFO_SIZE);

    let mut glist = TcpStream::connect(addr).await.unwrap();
    glist.write_all(&frame(p::T_LIST, &[&header(4, 0)])).await.unwrap();
    let (t, gp) = read_frame(&mut glist).await;
    assert_eq!(t, p::T_HUBS4);
    assert_eq!(u32::from_le_bytes(gp[..4].try_into().unwrap()), 1);
    assert_eq!(u64::from_le_bytes(gp[4..12].try_into().unwrap()), gu_id);
}
