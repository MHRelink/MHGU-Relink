// SPDX-License-Identifier: GPL-3.0-only
// Based on the MIT-licensed original hub server, Copyright (c) 2026 Rokk; MIT notice kept in LICENSE-MIT as attribution.

//! Small HTTP/1.1 UI: `/.well-known/mhgu-federation`, `/api/hubs`, `/admin` and `/admin/log`.
//!
//! No framework: one request per connection, `Content-Length` always set and `Connection: close`.

use std::path::{Component, Path};
use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::identity::hex_bytes;
use crate::server::Server;

pub(crate) async fn serve(srv: Arc<Server>, listener: TcpListener) {
    loop {
        match listener.accept().await {
            Ok((mut stream, _)) => {
                let s = Arc::clone(&srv);
                tokio::spawn(async move {
                    let _ = handle(&s, &mut stream).await;
                    let _ = stream.shutdown().await;
                });
            }
            Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
        }
    }
}

struct Request {
    method: String,
    path: String,
    query: Vec<(String, String)>,
    form: Vec<(String, String)>,
}

async fn handle(srv: &Server, stream: &mut TcpStream) -> std::io::Result<()> {
    let req = match tokio::time::timeout(Duration::from_secs(5), read_request(stream)).await {
        Ok(Ok(Some(r))) => r,
        Ok(Ok(None)) => return Ok(()),
        Ok(Err(_)) | Err(_) => return Ok(()),
    };
    let (status, ctype, body) = route(srv, &req).await;
    stream.write_all(&response(status, ctype, &body)).await
}

async fn read_request(stream: &mut TcpStream) -> std::io::Result<Option<Request>> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 1024];
    let head_end = loop {
        if let Some(at) = find(&buf, b"\r\n\r\n") {
            break at + 4;
        }
        if buf.len() > 16 * 1024 {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "header too large"));
        }
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            if buf.is_empty() {
                return Ok(None);
            }
            return Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "short request"));
        }
        buf.extend_from_slice(&tmp[..n]);
    };
    let text = String::from_utf8_lossy(&buf[..head_end - 4]).into_owned();
    let mut lines = text.split("\r\n");
    let request_line = lines.next().unwrap_or_default();
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or_default().to_string();
    let target = parts.next().unwrap_or_default().to_string();
    let mut length = 0usize;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else { continue };
        if name.eq_ignore_ascii_case("content-length") {
            length = value.trim().parse::<usize>().unwrap_or(0);
        }
    }
    let length = length.min(64 * 1024);
    let mut body = buf[head_end..].to_vec();
    while body.len() < length {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(length);

    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), pairs(q)),
        None => (target, Vec::new()),
    };
    let form = pairs(&String::from_utf8_lossy(&body));
    Ok(Some(Request { method, path, query, form }))
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn pairs(s: &str) -> Vec<(String, String)> {
    s.split('&')
        .filter(|p| !p.is_empty())
        .map(|p| {
            let (k, v) = p.split_once('=').unwrap_or((p, ""));
            (unquote(k), unquote(v))
        })
        .collect()
}

fn unquote(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < b.len() => {
                let hex = std::str::from_utf8(&b[i + 1..i + 3]).ok();
                match hex.and_then(|h| u8::from_str_radix(h, 16).ok()) {
                    Some(v) => {
                        out.push(v);
                        i += 2;
                    }
                    None => out.push(b'%'),
                }
            }
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn param<'a>(req: &'a Request, key: &str) -> Option<&'a str> {
    req.query.iter().chain(req.form.iter())
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
}

async fn route(srv: &Server, req: &Request) -> (u16, &'static str, Vec<u8>) {
    let text = |status: u16, s: String| (status, "text/plain; charset=utf-8", s.into_bytes());
    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/.well-known/mhgu-federation") => {
            (200, "application/json; charset=utf-8", srv.well_known_json().into_bytes())
        }
        ("GET", "/api/hubs") => {
            (200, "application/json; charset=utf-8", api_json(srv).await.into_bytes())
        }
        ("GET", "/") => {
            if !srv.web_dir().is_empty() {
                if let Some((ctype, body)) = static_file(srv.web_dir(), "/") {
                    return (200, ctype, body);
                }
            }
            let hubs = srv.hub_views().await.len();
            let body = format!(
                "<!doctype html><meta charset=utf-8><title>mhgu-hub</title>\
                 <h1>MHGU hub server</h1><p>{hubs} hub(s), {} connection(s).</p>\
                 <p><a href=\"/api/hubs\">JSON</a> · <a href=\"/admin\">admin</a> · \
                 <a href=\"/.well-known/mhgu-federation\">well-known</a> · \
                 <a href=\"/admin/log\">log</a></p>",
                srv.conn_count()
            );
            (200, "text/html; charset=utf-8", body.into_bytes())
        }
        (method, path) if path == "/admin" || path.starts_with("/admin/") => {
            if param(req, "token") != Some(srv.web_token()) {
                return text(401, "admin token required\n".to_string());
            }
            if method == "POST" && path == "/admin/approve" {
                let id = param(req, "id").unwrap_or_default().to_string();
                return match srv.approve_candidate(&id).await {
                    Ok(message) => text(200, format!("{message}\n")),
                    Err(e) => text(200, format!("approve: {e}\n")),
                };
            }
            if method == "GET" && path == "/admin/log" {
                let mut out = srv.note_lines(300).join("\n");
                if !out.is_empty() {
                    out.push('\n');
                }
                return text(200, out);
            }
            if method == "GET" && path == "/admin" {
                return (200, "text/html; charset=utf-8", admin_page(srv).await.into_bytes());
            }
            text(404, "not found\n".to_string())
        }
        ("GET", path) => {
            if !srv.web_dir().is_empty() {
                if let Some((ctype, body)) = static_file(srv.web_dir(), path) {
                    return (200, ctype, body);
                }
            }
            text(404, "not found\n".to_string())
        }
        _ => text(404, "not found\n".to_string()),
    }
}

fn static_file(dir: &str, path: &str) -> Option<(&'static str, Vec<u8>)> {
    let rel = if path == "/" { "index.html" } else { path.strip_prefix('/')? };
    if rel.is_empty() || rel.contains('\\') {
        return None;
    }
    let candidate = Path::new(rel);
    if candidate.components().any(|c| !matches!(c, Component::Normal(_))) {
        return None;
    }
    let base = std::fs::canonicalize(dir).ok()?;
    let full = std::fs::canonicalize(base.join(candidate)).ok()?;
    if !full.starts_with(&base) {
        return None;
    }
    let body = std::fs::read(&full).ok()?;
    Some((content_type(rel), body))
}

fn content_type(name: &str) -> &'static str {
    match name.rsplit_once('.').map(|x| x.1).unwrap_or("") {
        "html" | "htm" => "text/html; charset=utf-8",
        "css" => "text/css",
        "js" => "application/javascript",
        "json" => "application/json",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "ico" => "image/x-icon",
        _ => "text/plain; charset=utf-8",
    }
}

async fn api_json(srv: &Server) -> String {
    let hubs = srv.hub_views().await;
    let players: usize = hubs.iter().map(|h| h.players).sum();
    let hub_json: Vec<Value> = hubs.iter().map(|h| json!({
        "id": format!("{:016x}", h.id),
        "players": h.players,
        "link": h.link,
        "age": h.age,
        "room": h.room,
        "count": h.count,
        "max": h.max,
        "passcode": h.passcode,
        "hunter_search": h.hunter_search,
    })).collect();
    let peer_json: Vec<Value> = srv.peer_views().await.iter().map(|p| json!({
        "name": p.name,
        "addr": p.addr,
        "control": p.control,
        "online": p.online,
        "rtt_ms": p.rtt_ms,
        "hubs": p.hubs,
        "error": if p.error.is_empty() { Value::Null } else { Value::String(p.error.clone()) },
        "version": p.version,
    })).collect();
    let candidate_json: Vec<Value> = srv.candidate_views().await.iter().map(|c| json!({
        "id": c.id,
        "name": c.name,
        "addr": c.addr,
        "age": c.age,
        "configured": c.configured,
        "public_key": hex_bytes(&c.public),
    })).collect();
    json!({
        "uptime": srv.uptime_secs(),
        "conns": srv.conn_count(),
        "players": players,
        "hubs": hub_json,
        "peers": peer_json,
        "candidates": candidate_json,
        "federated_joins": srv.federated_joins(),
        "federated_bytes": srv.federated_bytes(),
        "federated_presence": srv.federated_presence().await,
    })
    .to_string()
}

async fn admin_page(srv: &Server) -> String {
    let esc = html_escape;
    let token = esc(srv.web_token());
    let mut out = String::new();
    out.push_str("<!doctype html><meta charset=utf-8><title>mhgu-hub admin</title><h1>mhgu-hub</h1>");
    out.push_str(&format!("<p>identity <code>{}</code></p>", esc(&srv.identity().id)));
    out.push_str(&format!(
        "<p>MHGF v3 (versions 3, 2), control <code>{}</code>, uptime {}s, {} connection(s)</p>",
        esc(&srv.control_endpoint_text()),
        srv.uptime_secs(),
        srv.conn_count()
    ));

    out.push_str("<h2>Federation peers</h2><table border=1 cellpadding=4><tr>\
                  <th>name</th><th>address</th><th>control</th><th>version</th><th>status</th>\
                  <th>rtt</th><th>hubs</th><th>error</th></tr>");
    for p in srv.peer_views().await {
        let status = if p.online { "online" } else { "offline" };
        out.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{} ms</td><td>{}</td><td>{}</td></tr>",
            esc(&p.name), esc(&p.addr), esc(&p.control), esc(&p.version), status,
            p.rtt_ms, p.hubs, esc(&p.error)
        ));
    }
    out.push_str("</table>");

    out.push_str("<h2>Hubs</h2><table border=1 cellpadding=4><tr>\
                  <th>id</th><th>room</th><th>players</th><th>count</th><th>max</th>\
                  <th>link</th><th>age</th><th>passcode</th><th>hunter search</th></tr>");
    for h in srv.hub_views().await {
        let passcode = h.passcode.map(|p| p.to_string()).unwrap_or_else(|| "-".to_string());
        out.push_str(&format!(
            "<tr><td><code>{:016x}</code></td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}s</td><td>{}</td><td>{}</td></tr>",
            h.id, h.room, h.players, h.count, h.max, h.link, h.age, passcode, h.hunter_search
        ));
    }
    out.push_str("</table>");

    out.push_str("<h2>Discovered peers (LAN / PEERS3)</h2><table border=1 cellpadding=4><tr>\
                  <th>id</th><th>name</th><th>address</th><th>age</th><th>approved</th><th></th></tr>");
    let candidates = srv.candidate_views().await;
    if candidates.is_empty() {
        out.push_str("<tr><td colspan=6>no candidates</td></tr>");
    }
    for c in candidates {
        out.push_str(&format!(
            "<tr><td><code>{}</code></td><td>{}</td><td>{}</td><td>{}s</td><td>{}</td><td>",
            esc(&c.id), esc(&c.name), esc(&c.addr), c.age, c.configured
        ));
        if !c.configured {
            out.push_str(&format!(
                "<form method=post action=\"/admin/approve?token={token}\">\
                 <input type=hidden name=id value=\"{}\"><button>Approve</button></form>",
                esc(&c.id)
            ));
        }
        out.push_str("</td></tr>");
    }
    out.push_str("</table>");
    out.push_str(&format!(
        "<p><a href=\"/api/hubs\">/api/hubs</a> · <a href=\"/admin/log?token={token}\">log</a> · \
         <a href=\"/.well-known/mhgu-federation\">well-known</a></p>"
    ));

    out.push_str("<h2>Last events</h2><pre>");
    for line in srv.note_lines(50) {
        out.push_str(&esc(&line));
        out.push('\n');
    }
    out.push_str("</pre>");
    out
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn response(status: u16, ctype: &str, body: &[u8]) -> Vec<u8> {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        405 => "Method Not Allowed",
        500 => "Internal Server Error",
        _ => "Error",
    };
    let mut out = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\n\
         Cache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    out.extend_from_slice(body);
    out
}
