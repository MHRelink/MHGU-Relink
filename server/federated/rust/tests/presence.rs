// SPDX-License-Identifier: GPL-3.0-only
// Based on the MIT-licensed original hub server, Copyright (c) 2026 Rokk; MIT notice kept in LICENSE-MIT as attribution.

use std::time::Duration;

use mhgu_hub::federation::Peer;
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
fn cfg(ttl: u64) -> Config {
    Config {
        addr: "127.0.0.1:0".into(),
        control: "127.0.0.1:0".into(),
        identity_file: String::new(),
        allow: vec!["*".into()],
        presence_ttl_secs: ttl,
        ..Config::default()
    }
}

async fn ask(srv: &Server, secret: u8, friends: &[[u8; p::FRIEND_LEN]]) -> (u8, Vec<u8>) {
    let mut c = TcpStream::connect(srv.addr()).await.unwrap();
    let mut body = Vec::new();
    body.extend_from_slice(&[secret; 32]);
    body.push(0); // state online
    body.extend_from_slice(&[0u8; p::CODE_LEN]);
    body.push(friends.len() as u8);
    for f in friends { body.extend_from_slice(f); }
    let name = b"hunter";
    body.push(name.len() as u8);
    body.extend_from_slice(name);
    body.push(0);
    c.write_all(&frame(p::T_PRESENCE, &[&header(0), &body])).await.unwrap();
    let (t, payload) = read_frame(&mut c).await;
    assert_eq!(t, p::T_FRIENDS);
    (payload[0], payload[1 + payload[0] as usize * 19..].to_vec())
}

#[tokio::test]
async fn presence_friends_across_two_servers_and_expiry() {
    let ttl = 2u64;
    let b = Server::bind(cfg(ttl)).await.unwrap();
    let a = Server::bind(Config {
        presence_ttl_secs: ttl,
        peers: vec![Peer { addr: b.addr().to_string(), id: b.identity().id.clone(), name: "B".into(), control: b.control_addr().to_string() }],
        ..cfg(ttl)
    }).await.unwrap();
    let secret_a = 0x11u8;
    let secret_b = 0x22u8;
    let fa = p::friend_id(&[secret_a; 32]);
    let fb = p::friend_id(&[secret_b; 32]);

    // Both list each other, as mutual friends.
    ask(&a, secret_a, &[fb]).await;
    ask(&b, secret_b, &[fa]).await;

    let deadline = tokio::time::Instant::now() + Duration::from_secs(12);
    let seen = loop {
        let (count, _) = ask(&a, secret_a, &[fb]).await;
        if count == 1 { break true; }
        if tokio::time::Instant::now() > deadline { break false; }
        tokio::time::sleep(Duration::from_millis(300)).await;
    };
    assert!(seen, "A never saw B's online player");
    let (count, _) = ask(&b, secret_b, &[fa]).await;
    assert_eq!(count, 1, "B never saw A's online player");

    // Stop polling A. After the TTL B drops it from the remote table and the answer is empty.
    tokio::time::sleep(Duration::from_secs(ttl + 3)).await;
    let (count, _) = ask(&b, secret_b, &[fa]).await;
    assert_eq!(count, 0, "expired remote presence was not cleaned up");
}
