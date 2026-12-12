// SPDX-License-Identifier: GPL-3.0-only
// Based on the MIT-licensed original hub server, Copyright (c) 2026 Rokk; MIT notice kept in LICENSE-MIT as attribution.

//! Wire formats shared by the game-facing hub protocol and MHGF v3.
//!
//! Game-facing constants must stay byte-for-byte identical to `server/original/server.go`.
//! v3 federation adds origin-signed hub advertisements and signed peer lists.

use std::io::{self, Read, Write};
use std::time::{SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};

use crate::identity::{identity_id, Identity};

pub const SERVER_PROTO: u16 = 1; // MHGU's lobby protocol, header 24
pub const SERVER_PROTO2: u16 = 2; // MHXX's: a 16-byte port id after the room, header 40
pub const HEADER_SIZE: usize = 24;
pub const HEADER_SIZE2: usize = 40;
pub const PROTO_MHXX: u16 = 0x5802; // MHXX 1.5.1's link protocol, far above MHGU's
pub const PROTO_RISE1: u16 = 0x5201; // MH Rise before UDP links
pub const PROTO_RISE2: u16 = 0x5202; // MH Rise
pub const PROTO_MH4U_US: u16 = 0x3401; // MH4U / 4G, USA
pub const PROTO_MH4U_EU: u16 = 0x3402; // MH4U / 4G, Europe
pub const PROTO_MH3U_US: u16 = 0x3501; // MH3U / 3G, USA
pub const PROTO_MH3U_EU: u16 = 0x3502; // MH3U / 3G, Europe
pub const NETINFO_SIZE: usize = 0x480;
pub const MAX_FRAME: u32 = 4096;
pub const CODE_LEN: usize = 8;
pub const CODE_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
pub const FRIEND_LEN: usize = 10;
pub const FRIEND_MAX: usize = 64;
pub const FRIEND_NAME_MAX: usize = 32;
pub const PRESENCE_TTL_SECS: u64 = 90;
/// Appearing offline (ini FriendStatus Offline): left out of the other players' answers. 3 (Do Not Disturb) and
/// 0x80 and up (a hub invite) are states the server passes on as they came.
pub const STATE_HIDDEN: u8 = 4;

pub const T_LIST: u8 = 1;
pub const T_HOST: u8 = 2;
pub const T_ATTACH: u8 = 3;
pub const T_JOIN: u8 = 4;
pub const T_UPDATE: u8 = 5;
pub const T_PING: u8 = 6;
pub const T_FIND: u8 = 7;
pub const T_PRESENCE: u8 = 8;
pub const T_HUBS: u8 = 16;
pub const T_HOSTED: u8 = 17;
pub const T_INCOMING: u8 = 18;
pub const T_SPLICED: u8 = 19;
pub const T_ERROR: u8 = 20;
pub const T_HUBS4: u8 = 21;
pub const T_FRIENDS: u8 = 22;

pub const ERR_NOT_FOUND: u32 = 1;
pub const ERR_NO_ANSWER: u32 = 2;
pub const ERR_BUSY: u32 = 3;
pub const ERR_VERSION: u32 = 4;
pub const ERR_BAD_REQ: u32 = 5;
pub const ERR_CODE_TAKEN: u32 = 6;
pub const ERR_FED_AUTH: u32 = 7;

pub const UDP_MAGIC: &[u8; 4] = b"MHGR";
pub const UDP_HEADER: usize = 16;
pub const PEER_QUERY: &[u8; 4] = b"MHGQ";
pub const PEER_ANSWER: &[u8; 4] = b"MHGP";
pub const PEER_QUERY_SIZE: usize = UDP_HEADER + 16;

pub const NI_SESSION_ID: usize = 0x10;
pub const NI_BSSID: usize = 0x20;
pub const NI_SSID: usize = 0x26;
pub const NI_NET_TYPE: usize = 0x4B;
pub const NI_NODE_MAX: usize = 0x66;
pub const NI_NODE_COUNT: usize = 0x67;
pub const NI_ADV_SIZE: usize = 0x26A;
pub const NI_ADV: usize = 0x26C;
pub const ADV_MAX: usize = 0x180;
pub const MAX_NODES: u8 = 8;

/// MHGU's advertise data: u16 passcode at 0xC0, 0xFFFF = none, else the 4-digit code in bits 0-14
/// and bit 15 set when it applies to everyone (clear: everyone but friends).
pub const ADV_PASSCODE: usize = 0xC0;
/// ... and 0xFF at 0x1C in a Hunter Search network (hubs have 1 there).
pub const ADV_HUNT_SEARCH: usize = 0x1C;

// ---- MHGF v3 ----
pub const FED_MAGIC: &[u8; 4] = b"MHGF";
pub const FED_VERSION3: u16 = 3;
pub const FED_VERSION2: u16 = 2;
pub const FED_NONCE: usize = 16;
pub const FED_MAX_FRAME: u32 = 1 << 20;
pub const FED_AUTH2_SALT_V3: &[u8] = b"MHGU federation auth v3";

pub const T_FED_HELLO3: u8 = 32;
pub const T_FED_CHALLENGE3: u8 = 33;
pub const T_FED_AUTH3: u8 = 34;
pub const T_FED_OK: u8 = 35;
pub const T_FED_LIST: u8 = 36;
pub const T_FED_FIND: u8 = 37;
pub const T_FED_JOIN: u8 = 38;
pub const T_FED_HUBS: u8 = 39;
pub const T_FED_PRESENCE: u8 = 43;
pub const T_FED_PRESENCE_UPDATE: u8 = 44;
pub const T_FED_LIST_EXT: u8 = 45;
pub const T_FED_HUBS_EXT: u8 = 46;
pub const T_FED_JOIN_EXT: u8 = 47;
pub const T_FED_FIND_EXT: u8 = 48;
pub const T_FED_PRESENCE_EXT: u8 = 49;
pub const T_FED_PRESENCE_UPDATE_EXT: u8 = 50;
pub const T_FED_PUNCH_ASK: u8 = 51;
pub const T_FED_PUNCH_ADDR: u8 = 52;
pub const T_FED_PUNCH_ASK_EXT: u8 = 53;
pub const T_FED_PUNCH_ADDR_EXT: u8 = 54;

/// v3 origin-signed hub advertisement list.
pub const T_FED_HUBS3: u8 = 60;
pub const T_FED_HUBS_EXT3: u8 = 61;
/// v3 signed peer introduction list.
pub const T_FED_PEERS3: u8 = 62;
pub const T_FED_PEERS3_SIG: u8 = 63;

pub const HUB_AD_SALT: &[u8] = b"MHGU federation hub ad v3";
pub const PEER_AD_SALT: &[u8] = b"MHGU federation peer ad v3";
pub const AD_WINDOW_SECS: u64 = 300;
pub const FED_HUBS_MAX: usize = 64;

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn code_ok(code: &[u8]) -> bool {
    code.len() == CODE_LEN && code.iter().all(|b| CODE_ALPHABET.contains(b))
}

pub fn info_ok(info: &[u8]) -> bool {
    if info.len() != NETINFO_SIZE {
        return false;
    }
    let max = info[NI_NODE_MAX];
    let count = info[NI_NODE_COUNT];
    let adv = u16::from_le_bytes([info[NI_ADV_SIZE], info[NI_ADV_SIZE + 1]]);
    info[NI_NET_TYPE] == 2
        && info[NI_SSID] <= 32
        && (1..=MAX_NODES).contains(&max)
        && count >= 1
        && count <= max
        && adv as usize <= ADV_MAX
}

/// `[u32 size][u8 type][payload]`, little-endian.
pub fn frame(typ: u8, payloads: &[&[u8]]) -> Vec<u8> {
    let n: usize = 1 + payloads.iter().map(|p| p.len()).sum::<usize>();
    let mut out = Vec::with_capacity(4 + n);
    out.extend_from_slice(&(n as u32).to_le_bytes());
    out.push(typ);
    for p in payloads {
        out.extend_from_slice(p);
    }
    out
}

pub fn read_frame<R: Read>(r: &mut R, max: u32) -> io::Result<(u8, Vec<u8>)> {
    let mut h = [0u8; 4];
    r.read_exact(&mut h)?;
    let size = u32::from_le_bytes(h);
    if size < 1 || size > max + 1 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "bad frame size"));
    }
    let mut body = vec![0u8; size as usize];
    r.read_exact(&mut body)?;
    Ok((body[0], body[1..].to_vec()))
}

pub fn write_frame<W: Write>(w: &mut W, f: &[u8]) -> io::Result<()> {
    w.write_all(f)
}

pub fn u32b(v: u32) -> [u8; 4] {
    v.to_le_bytes()
}
pub fn u64b(v: u64) -> [u8; 8] {
    v.to_le_bytes()
}

#[derive(Debug, Clone, Copy)]
pub struct Header {
    pub server_proto: u16,
    pub link_proto: u16,
    pub room: [u8; 16],
    pub size: usize,
}

pub fn parse_header(p: &[u8]) -> Result<Header, &'static str> {
    if p.len() < HEADER_SIZE || &p[..4] != b"MHGS" {
        return Err("bad magic");
    }
    let server_proto = u16::from_le_bytes([p[4], p[5]]);
    let size = match server_proto {
        SERVER_PROTO => HEADER_SIZE,
        SERVER_PROTO2 => {
            if p.len() < HEADER_SIZE2 {
                return Err("short");
            }
            HEADER_SIZE2
        }
        _ => return Err("version"),
    };
    let link_proto = u16::from_le_bytes([p[6], p[7]]);
    let mut room = [0u8; 16];
    room.copy_from_slice(&p[8..24]);
    Ok(Header { server_proto, link_proto, room, size })
}

pub fn room_from_key(key: &str) -> [u8; 16] {
    let key = key.trim_matches(' ');
    let mut room = [0u8; 16];
    if key.is_empty() {
        return room;
    }
    let mut h = Sha256::new();
    h.update(b"MHGURecomp matchmaking key:");
    h.update(key.as_bytes());
    room.copy_from_slice(&h.finalize()[..16]);
    room
}

/// Android's public room: the key "public-phone" (`runtime/net/ldn.c` lobby_header).
pub fn phone_room() -> [u8; 16] {
    static ROOM: std::sync::OnceLock<[u8; 16]> = std::sync::OnceLock::new();
    *ROOM.get_or_init(|| room_from_key("public-phone"))
}

/// "public", "phone" or "key" as the status API names a room.
pub fn room_name(room: &[u8; 16]) -> &'static str {
    if *room == [0u8; 16] {
        "public"
    } else if *room == phone_room() {
        "phone"
    } else {
        "key"
    }
}

/// The passcode a hub asks for, if it is passcoded.
pub fn passcode(info: &[u8]) -> Option<u16> {
    if info.len() < NI_ADV + ADV_PASSCODE + 2 {
        return None;
    }
    let adv_len = u16::from_le_bytes([info[NI_ADV_SIZE], info[NI_ADV_SIZE + 1]]) as usize;
    if adv_len < ADV_PASSCODE + 2 {
        return None;
    }
    let code = u16::from_le_bytes([info[NI_ADV + ADV_PASSCODE], info[NI_ADV + ADV_PASSCODE + 1]]);
    if code == 0xFFFF {
        None
    } else {
        Some(code)
    }
}

/// A Hunter Search network (2 players, 0xFF at advertise byte 0x1C), not a hub.
pub fn hunter_search(info: &[u8]) -> bool {
    if info.len() < NI_ADV + ADV_HUNT_SEARCH + 1 {
        return false;
    }
    let adv_len = u16::from_le_bytes([info[NI_ADV_SIZE], info[NI_ADV_SIZE + 1]]) as usize;
    info[NI_NODE_MAX] == 2 && adv_len > ADV_HUNT_SEARCH && info[NI_ADV + ADV_HUNT_SEARCH] == 0xFF
}

pub fn friend_id(secret: &[u8]) -> [u8; FRIEND_LEN] {
    let mut h = Sha256::new();
    h.update(b"MHGURecomp friend:");
    h.update(secret);
    let d = h.finalize();
    let mut id = [0u8; FRIEND_LEN];
    id.copy_from_slice(&d[..FRIEND_LEN]);
    id
}

/// A friend-request name as the game sent it: valid UTF-8, no control characters, at most 32 bytes
/// and cut at a whole character.
pub fn clean_name(raw: &[u8]) -> String {
    let mut s = String::new();
    for c in String::from_utf8_lossy(raw).chars() {
        if c < ' ' || c == '\u{7f}' {
            continue;
        }
        if s.len() + c.len_utf8() > FRIEND_NAME_MAX {
            break;
        }
        s.push(c);
    }
    s
}

#[derive(Clone, Debug, Default)]
pub struct PresenceUpdate {
    pub id: [u8; FRIEND_LEN],
    pub state: u8,
    pub code: [u8; CODE_LEN],
    pub friends: Vec<[u8; FRIEND_LEN]>,
    pub removed: Vec<[u8; FRIEND_LEN]>,
    pub name: String,
    pub origin: String,
    pub hops: u8,
    pub gone: bool,
}

pub fn encode_presence_updates(items: &[PresenceUpdate], ext: bool) -> Vec<u8> {
    let items = &items[..items.len().min(65535)];
    let mut out = Vec::new();
    out.extend_from_slice(&(items.len() as u16).to_le_bytes());
    for u in items {
        out.extend_from_slice(&u.id);
        out.push(u.state);
        out.extend_from_slice(&u.code);
        let nf = u.friends.len().min(FRIEND_MAX);
        out.push(nf as u8);
        for f in &u.friends[..nf] { out.extend_from_slice(f); }
        let nr = u.removed.len().min(FRIEND_MAX);
        out.push(nr as u8);
        for f in &u.removed[..nr] { out.extend_from_slice(f); }
        let name = u.name.as_bytes();
        let nb = &name[..name.len().min(FRIEND_NAME_MAX)];
        out.push(nb.len() as u8);
        out.extend_from_slice(nb);
        if ext {
            let ob = u.origin.as_bytes();
            let ob = &ob[..ob.len().min(255)];
            out.push(ob.len() as u8);
            out.extend_from_slice(ob);
            out.push(u.hops);
            out.push(if u.gone { 1 } else { 0 });
        }
    }
    out
}

pub fn parse_presence_updates(p: &[u8], ext: bool) -> Vec<PresenceUpdate> {
        if p.len() < 2 { return Vec::new(); }
    let n = u16::from_le_bytes([p[0], p[1]]) as usize;
    let mut at = 2usize;
    let mut out = Vec::new();
    for _ in 0..n {
        if at + FRIEND_LEN + 1 + CODE_LEN + 1 > p.len() { break; }
        let mut id = [0u8; FRIEND_LEN];
        id.copy_from_slice(&p[at..at + FRIEND_LEN]); at += FRIEND_LEN;
        let state = p[at]; at += 1;
        let mut code = [0u8; CODE_LEN];
        code.copy_from_slice(&p[at..at + CODE_LEN]); at += CODE_LEN;
        let nf = p[at] as usize; at += 1;
        if nf > FRIEND_MAX || at + nf * FRIEND_LEN + 1 > p.len() { break; }
        let mut friends = Vec::with_capacity(nf);
        for _ in 0..nf {
            let mut f = [0u8; FRIEND_LEN];
            f.copy_from_slice(&p[at..at + FRIEND_LEN]); at += FRIEND_LEN;
            friends.push(f);
        }
        let nr = p[at] as usize; at += 1;
        if nr > FRIEND_MAX || at + nr * FRIEND_LEN + 1 > p.len() { break; }
        let mut removed = Vec::with_capacity(nr);
        for _ in 0..nr {
            let mut f = [0u8; FRIEND_LEN];
            f.copy_from_slice(&p[at..at + FRIEND_LEN]); at += FRIEND_LEN;
            removed.push(f);
        }
        let nl = p[at] as usize; at += 1;
        if at + nl > p.len() { break; }
        let name = clean_name(&p[at..at + nl]); at += nl;
        let (mut origin, mut hops, mut gone) = (String::new(), 0u8, false);
        if ext {
            if at + 3 > p.len() { break; }
            let ol = p[at] as usize; at += 1;
            if at + ol + 2 > p.len() { break; }
            origin = String::from_utf8_lossy(&p[at..at + ol]).into_owned(); at += ol;
            hops = p[at]; at += 1;
            gone = p[at] & 1 != 0; at += 1;
        }
        if id != [0u8; FRIEND_LEN] {
            out.push(PresenceUpdate { id, state, code, friends, removed, name, origin, hops, gone });
        }
    }
    out
}

pub fn punch_dkey(pair: u32, secret: u64) -> u64 {
    let mut h = Sha256::new();
    h.update(b"MHGU federation direct:");
    h.update(&pair.to_le_bytes());
    h.update(&secret.to_le_bytes());
    let d = h.finalize();
    let v = u64::from_le_bytes(d[..8].try_into().unwrap());
    if v == 0 { 1 } else { v }
}

// ---- signed advertisements ------------------------------------------------

#[derive(Clone, Debug)]
pub struct HubAd {
    pub origin: String,
    pub public: [u8; 32],
    pub hops: u8,
    pub room: [u8; 16],
    pub hub_id: u64,
    pub link_proto: u16,
    pub code: [u8; CODE_LEN],
    pub info: [u8; NETINFO_SIZE],
    pub issued_at: u64,
    pub sig: [u8; 64],
}

impl HubAd {
    pub fn sign(
        identity: &Identity,
        room: [u8; 16],
        hub_id: u64,
        link_proto: u16,
        code: [u8; CODE_LEN],
        info: [u8; NETINFO_SIZE],
        hops: u8,
    ) -> Self {
        let issued_at = now_unix();
        let sig = sign_hub(identity, &room, hub_id, link_proto, &code, &info, issued_at);
        Self {
            origin: identity.id.clone(),
            public: identity.public,
            hops,
            room,
            hub_id,
            link_proto,
            code,
            info,
            issued_at,
            sig,
        }
    }

    pub fn verify(&self) -> bool {
        if identity_id(&self.public) != self.origin {
            return false;
        }
        let now = now_unix();
        if now.abs_diff(self.issued_at) > AD_WINDOW_SECS {
            return false;
        }
        if !info_ok(&self.info) {
            return false;
        }
        if self.code.iter().any(|b| *b != 0) && !code_ok(&self.code) {
            return false;
        }
        let msg = hub_message(
            &self.origin,
            &self.public,
            &self.room,
            self.hub_id,
            self.link_proto,
            &self.code,
            &self.info,
            self.issued_at,
        );
        Identity::verify(&self.public, &[&msg], &self.sig)
    }

    pub fn encode(&self) -> Vec<u8> {
        let origin = self.origin.as_bytes();
        let mut out = Vec::with_capacity(1 + origin.len() + 32 + 1 + 16 + 8 + 2 + 8 + NETINFO_SIZE + 8 + 64);
        out.push(origin.len().min(255) as u8);
        out.extend_from_slice(&origin[..origin.len().min(255)]);
        out.extend_from_slice(&self.public);
        out.push(self.hops);
        out.extend_from_slice(&self.room);
        out.extend_from_slice(&self.hub_id.to_le_bytes());
        out.extend_from_slice(&self.link_proto.to_le_bytes());
        out.extend_from_slice(&self.code);
        out.extend_from_slice(&self.info);
        out.extend_from_slice(&self.issued_at.to_le_bytes());
        out.extend_from_slice(&self.sig);
        out
    }

    pub fn decode(p: &[u8]) -> Option<(Self, usize)> {
        let mut at = 0usize;
        if p.len() < 1 {
            return None;
        }
        let ol = p[at] as usize;
        at += 1;
        if at + ol + 32 + 1 + 16 + 8 + 2 + CODE_LEN + NETINFO_SIZE + 8 + 64 > p.len() {
            return None;
        }
        let origin = String::from_utf8_lossy(&p[at..at + ol]).into_owned();
        at += ol;
        let mut public = [0u8; 32];
        public.copy_from_slice(&p[at..at + 32]);
        at += 32;
        let hops = p[at];
        at += 1;
        let mut room = [0u8; 16];
        room.copy_from_slice(&p[at..at + 16]);
        at += 16;
        let hub_id = u64::from_le_bytes(p[at..at + 8].try_into().ok()?);
        at += 8;
        let link_proto = u16::from_le_bytes([p[at], p[at + 1]]);
        at += 2;
        let mut code = [0u8; CODE_LEN];
        code.copy_from_slice(&p[at..at + CODE_LEN]);
        at += CODE_LEN;
        let mut info = [0u8; NETINFO_SIZE];
        info.copy_from_slice(&p[at..at + NETINFO_SIZE]);
        at += NETINFO_SIZE;
        let issued_at = u64::from_le_bytes(p[at..at + 8].try_into().ok()?);
        at += 8;
        let mut sig = [0u8; 64];
        sig.copy_from_slice(&p[at..at + 64]);
        at += 64;
        Some((
            Self { origin, public, hops, room, hub_id, link_proto, code, info, issued_at, sig },
            at,
        ))
    }
}

fn sign_hub(
    identity: &Identity,
    room: &[u8; 16],
    hub_id: u64,
    link_proto: u16,
    code: &[u8; CODE_LEN],
    info: &[u8; NETINFO_SIZE],
    issued_at: u64,
) -> [u8; 64] {
    let msg = hub_message(
        &identity.id,
        &identity.public,
        room,
        hub_id,
        link_proto,
        code,
        info,
        issued_at,
    );
    identity.sign(&[&msg])
}

fn hub_message(
    origin: &str,
    public: &[u8; 32],
    room: &[u8; 16],
    hub_id: u64,
    link_proto: u16,
    code: &[u8; CODE_LEN],
    info: &[u8; NETINFO_SIZE],
    issued_at: u64,
) -> Vec<u8> {
    let mut msg = Vec::with_capacity(HUB_AD_SALT.len() + origin.len() + 32 + 16 + 8 + 2 + 8 + NETINFO_SIZE + 8);
    msg.extend_from_slice(HUB_AD_SALT);
    msg.extend_from_slice(origin.as_bytes());
    msg.extend_from_slice(public);
    msg.extend_from_slice(room);
    msg.extend_from_slice(&hub_id.to_le_bytes());
    msg.extend_from_slice(&link_proto.to_le_bytes());
    msg.extend_from_slice(code);
    msg.extend_from_slice(info);
    msg.extend_from_slice(&issued_at.to_le_bytes());
    msg
}

pub fn encode_hubs3(ads: &[HubAd]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&(ads.len().min(FED_HUBS_MAX) as u32).to_le_bytes());
    for ad in ads.iter().take(FED_HUBS_MAX) {
        out.extend_from_slice(&ad.encode());
    }
    out
}

pub fn parse_hubs3(p: &[u8]) -> Vec<HubAd> {
    if p.len() < 4 {
        return Vec::new();
    }
    let n = (u32::from_le_bytes(p[..4].try_into().unwrap()) as usize).min(FED_HUBS_MAX);
    let mut at = 4;
    let mut out = Vec::new();
    for _ in 0..n {
        let Some((ad, used)) = HubAd::decode(&p[at..]) else { break };
        if !ad.verify() {
            break;
        }
        at += used;
        out.push(ad);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::Identity;

    fn info(session: u8) -> [u8; NETINFO_SIZE] {
        let mut i = [0u8; NETINFO_SIZE];
        i[NI_NET_TYPE] = 2;
        i[NI_SSID] = 10;
        i[NI_NODE_MAX] = 4;
        i[NI_NODE_COUNT] = 1;
        i[NI_SESSION_ID] = session;
        i[NI_BSSID..NI_BSSID + 6].fill(session);
        i
    }

    #[test]
    fn signed_hub_ad_roundtrip_and_tamper() {
        let id = Identity::generate();
        let mut room = [0u8; 16];
        room[0] = 9;
        let mut ad = HubAd::sign(&id, room, 42, 4, *b"ABCD2345", info(7), 0);
        assert!(ad.verify());
        let raw = encode_hubs3(&[ad.clone()]);
        let parsed = parse_hubs3(&raw);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].hub_id, 42);

        ad.hub_id = 43;
        assert!(!ad.verify());
    }

    #[test]
    fn identity_id_is_stable() {
        let a = Identity::generate();
        let b = Identity::generate();
        assert!(a.id.starts_with("ed25519:"));
        assert_eq!(a.id.len(), 24);
        assert_ne!(a.id, b.id);
        let sig = a.sign(&[b"hello"]);
        assert!(Identity::verify(&a.public, &[b"hello"], &sig));
        assert!(!Identity::verify(&a.public, &[b"other"], &sig));
    }

    #[test]
    fn passcode_and_hunter_search_fields() {
        let mut i = info(1);
        assert_eq!(passcode(&i), None);
        assert!(!hunter_search(&i));
        i[NI_ADV_SIZE..NI_ADV_SIZE + 2].copy_from_slice(&((ADV_PASSCODE + 2) as u16).to_le_bytes());
        i[NI_ADV + ADV_PASSCODE..NI_ADV + ADV_PASSCODE + 2].copy_from_slice(&0x1234u16.to_le_bytes());
        assert_eq!(passcode(&i), Some(0x1234));
        i[NI_ADV + ADV_PASSCODE..NI_ADV + ADV_PASSCODE + 2].copy_from_slice(&0xFFFFu16.to_le_bytes());
        assert_eq!(passcode(&i), None);

        i[NI_NODE_MAX] = 2;
        i[NI_ADV_SIZE..NI_ADV_SIZE + 2].copy_from_slice(&((ADV_HUNT_SEARCH + 1) as u16).to_le_bytes());
        i[NI_ADV + ADV_HUNT_SEARCH] = 0xFF;
        assert!(hunter_search(&i));
        assert_eq!(room_name(&phone_room()), "phone");
        assert_eq!(room_name(&[0u8; 16]), "public");
    }

    #[test]
    fn frames_and_headers() {
        let f = frame(T_FED_LIST, &[&[1, 2, 3]]);
        let mut c = std::io::Cursor::new(f);
        let (t, p) = read_frame(&mut c, FED_MAX_FRAME).unwrap();
        assert_eq!(t, T_FED_LIST);
        assert_eq!(p, vec![1, 2, 3]);
        let mut h = vec![0u8; HEADER_SIZE];
        h[..4].copy_from_slice(b"MHGS");
        h[4..6].copy_from_slice(&SERVER_PROTO.to_le_bytes());
        h[6..8].copy_from_slice(&4u16.to_le_bytes());
        let header = parse_header(&h).unwrap();
        assert_eq!(header.link_proto, 4);
    }
}

#[derive(Clone, Debug)]
pub struct PeerAd {
    pub id: String,
    pub public: [u8; 32],
    pub game_addr: String,
    pub control_addr: String,
    pub name: String,
    pub issued_at: u64,
}

pub fn encode_peer_list(peers: &[PeerAd]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&(peers.len().min(256) as u32).to_le_bytes());
    for p in peers.iter().take(256) {
        for f in [p.id.as_bytes(), &p.public[..], p.game_addr.as_bytes(), p.control_addr.as_bytes(), p.name.as_bytes()] {
            let f = &f[..f.len().min(255)];
            out.push(f.len() as u8);
            out.extend_from_slice(f);
        }
        out.extend_from_slice(&p.issued_at.to_le_bytes());
    }
    out
}

pub fn parse_peer_list(p: &[u8]) -> Vec<PeerAd> {
    if p.len() < 4 { return Vec::new(); }
    let n = (u32::from_le_bytes(p[..4].try_into().unwrap()) as usize).min(256);
    let mut at = 4;
    let mut out = Vec::new();
    for _ in 0..n {
        let mut f = Vec::new();
        for _ in 0..5 {
            if at >= p.len() { return out; }
            let l = p[at] as usize; at += 1;
            if at + l > p.len() { return out; }
            f.push(String::from_utf8_lossy(&p[at..at+l]).into_owned()); at += l;
        }
        if at + 8 > p.len() { return out; }
        let issued_at = u64::from_le_bytes(p[at..at+8].try_into().unwrap()); at += 8;
        let mut public = [0u8; 32];
        if let Ok(raw) = f[1].as_bytes().try_into() { public = raw; }
        out.push(PeerAd { id: f[0].clone(), public, game_addr: f[2].clone(), control_addr: f[3].clone(), name: f[4].clone(), issued_at });
    }
    out
}

pub fn sign_peer_list(identity: &Identity, payload: &[u8]) -> Vec<u8> {
    let issued = now_unix();
    let mut body = Vec::new();
    body.push(identity.id.len() as u8);
    body.extend_from_slice(identity.id.as_bytes());
    body.extend_from_slice(&identity.public);
    body.extend_from_slice(&issued.to_le_bytes());
    body.extend_from_slice(payload);
    let sig = identity.sign(&[PEER_AD_SALT, &identity.id.as_bytes(), &identity.public, &issued.to_le_bytes(), payload]);
    body.extend_from_slice(&sig);
    body
}

pub fn verify_peer_list(body: &[u8]) -> Option<Vec<PeerAd>> {
    if body.len() < 1 + 32 + 8 + 64 { return None; }
    let il = body[0] as usize;
    let mut at = 1;
    if body.len() < at + il + 32 + 8 + 64 { return None; }
    let id = String::from_utf8_lossy(&body[at..at+il]).into_owned(); at += il;
    let mut pk = [0u8;32]; pk.copy_from_slice(&body[at..at+32]); at += 32;
    let issued = u64::from_le_bytes(body[at..at+8].try_into().ok()?); at += 8;
    if now_unix().abs_diff(issued) > AD_WINDOW_SECS { return None; }
    let payload = &body[at..body.len()-64];
    let mut sig=[0u8;64]; sig.copy_from_slice(&body[body.len()-64..]);
    if identity_id(&pk) != id { return None; }
    if !Identity::verify(&pk, &[PEER_AD_SALT, id.as_bytes(), &pk, &issued.to_le_bytes(), payload], &sig) { return None; }
    Some(parse_peer_list(payload))
}
