# SPDX-License-Identifier: GPL-3.0-only
# Based on the MIT-licensed original hub server, Copyright (c) 2026 Rokk; MIT notice kept in LICENSE-MIT as attribution.

"""Small asyncio HTTP server: well-known, /api/hubs and an admin page."""

from __future__ import annotations

import asyncio
import html
import json
import time
from urllib.parse import parse_qs, urlsplit

from . import protocol as P


async def serve_web(server):
    host, port = _split(server.cfg.web)
    srv = await asyncio.start_server(lambda r, w: handle(server, r, w), host, port)
    async with srv:
        await srv.serve_forever()


def _split(addr: str):
    if addr.startswith("["):
        host, _, port = addr[1:].partition("]:")
        return host, int(port)
    if addr.startswith(":"):
        return "0.0.0.0", int(addr[1:])
    host, _, port = addr.rpartition(":")
    return host or "0.0.0.0", int(port)


async def handle(server, reader, writer):
    try:
        line = await reader.readline()
        if not line:
            return
        parts = line.decode("latin-1").split()
        if len(parts) < 2:
            return
        method, target = parts[0], parts[1]
        length = 0
        while True:
            header = await reader.readline()
            if not header or header in (b"\r\n", b"\n"):
                break
            name, _, value = header.decode("latin-1").partition(":")
            if name.lower() == "content-length":
                length = int(value.strip() or 0)
        body = await reader.readexactly(min(length, 4096)) if length else b""
        parsed = urlsplit(target)
        query = parse_qs(parsed.query)
        form = parse_qs(body.decode("utf-8", "replace"))
        status, ctype, text = route(server, method, parsed.path, query, form)
    except Exception:
        status, ctype, text = 500, "text/plain; charset=utf-8", "internal error"
    raw = text.encode()
    writer.write(
        f"HTTP/1.1 {status} {'OK' if status == 200 else 'ERR'}\r\n"
        f"Content-Type: {ctype}\r\nContent-Length: {len(raw)}\r\n"
        "Cache-Control: no-store\r\nConnection: close\r\n\r\n".encode() + raw
    )
    try:
        await writer.drain()
    finally:
        writer.close()


def _token(server, query, form):
    value = query.get("token", [""])[0] or form.get("token", [""])[0]
    return value == server.cfg.web_token


def route(server, method, path, query, form):
    if method == "GET" and path == "/.well-known/mhgu-federation":
        return 200, "application/json; charset=utf-8", server.fed.well_known()
    if method == "GET" and path == "/api/hubs":
        return 200, "application/json; charset=utf-8", api(server)
    if path == "/admin" or path.startswith("/admin/"):
        if not _token(server, query, form):
            return 401, "text/plain; charset=utf-8", "admin token required\n"
        if method == "POST" and path == "/admin/approve":
            ident = form.get("id", [""])[0]
            try:
                message = server.fed.approve_candidate(ident)
                return 200, "text/plain; charset=utf-8", f"approved {ident}\n{message}"
            except Exception as exc:
                return 200, "text/plain; charset=utf-8", f"approve: {exc}\n"
        if path == "/admin/log":
            lines = getattr(server, "log_lines", [])[-300:]
            return 200, "text/plain; charset=utf-8", "\n".join(lines) + "\n"
        return 200, "text/html; charset=utf-8", admin(server)
    if method == "GET" and path == "/":
        if server.cfg.web_dir:
            from pathlib import Path

            name = "index.html" if path == "/" else path.lstrip("/")
            full = Path(server.cfg.web_dir) / name
            if ".." not in name and full.is_file():
                return 200, _ctype(name), full.read_text(errors="replace")
        return 200, "text/html; charset=utf-8", (
            "<!doctype html><meta charset=utf-8><title>mhgu-hub</title>"
            f"<h1>MHGU hub server</h1><p>{len(server.hubs)} hub(s), {server.conns} connection(s).</p>"
            "<p><a href=\"/api/hubs\">JSON</a> · <a href=\"/admin\">admin</a> · "
            "<a href=\"/.well-known/mhgu-federation\">well-known</a></p>"
        )
    return 404, "text/plain; charset=utf-8", "not found\n"


def _ctype(name: str) -> str:
    if name.endswith(".html"):
        return "text/html; charset=utf-8"
    if name.endswith(".css"):
        return "text/css"
    if name.endswith(".js"):
        return "application/javascript"
    if name.endswith(".json"):
        return "application/json"
    return "text/plain; charset=utf-8"


def api(server) -> str:
    now = time.monotonic()
    hubs = []
    players = 0
    for hub in server.hubs.values():
        count = 1 + sum(1 for pair in server.pairs.values() if pair.hub_id == hub.id)
        players += count
        room = "public"
        if hub.room != P.PUBLIC_ROOM:
            room = "phone" if hub.room == P.PHONE_ROOM else "key"
        item = {
            "id": f"{hub.id:016x}",
            "players": count,
            "link": hub.link_proto,
            "age": int(now - hub.created),
            "room": room,
            "count": hub.info[P.NI_NODE_COUNT],
            "max": hub.info[P.NI_NODE_MAX],
            "passcode": None,
            "hunter_search": P.hunt_search(hub.info),
        }
        if P.passcoded(hub.info):
            item["passcode"] = int.from_bytes(hub.info[P.NI_ADV + P.ADV_PASSCODE : P.NI_ADV + P.ADV_PASSCODE + 2], "little")
        hubs.append(item)
    doc = {
        "uptime": int(now - server.started),
        "conns": server.conns,
        "players": players,
        "hubs": hubs,
        "federation": server.fed.federation_views(),
        "peers": server.fed.peer_views(),
        "candidates": server.fed.candidate_views(),
        "federated_joins": server.fed.joins,
        "federated_bytes": server.fed.bytes,
        "federated_presence": len(server.fed.remote_presence),
    }
    return json.dumps(doc, separators=(",", ":"))


def admin(server) -> str:
    esc = html.escape
    out = [
        "<!doctype html><meta charset=utf-8><title>mhgu-hub admin</title><h1>mhgu-hub</h1>",
        f"<p>identity <code>{esc(server.identity.id)}</code></p>",
        "<h2>Federation peers</h2><table border=1 cellpadding=4><tr>"
        "<th>name</th><th>address</th><th>control</th><th>version</th><th>online</th>"
        "<th>rtt</th><th>hubs</th><th>error</th></tr>",
    ]
    for peer in server.fed.peer_views():
        version = f"v{peer['version']}" if peer["version"] else "-"
        if peer["degraded"]:
            version += " degraded"
        out.append(
            f"<tr><td>{esc(peer['name'])}</td><td>{esc(peer['addr'])}</td>"
            f"<td>{esc(peer.get('control') or '')}</td><td>{esc(version)}</td><td>{peer['online']}</td>"
            f"<td>{peer['rtt_ms']} ms</td><td>{peer['hubs']}</td><td>{esc(peer['error'] or '')}</td></tr>"
        )
    out.append("</table><p>")
    fed = server.fed.federation_views()
    out.append(
        f"MHGF version <code>v{fed['min_version']}</code>, "
        f"TLS control <code>{esc(fed['control_endpoint'] or 'off')}</code>, "
        f"signed origins <code>{fed['introduced']}</code></p>"
    )
    out.append("<h2>Discovered peers (LAN / PEERS3)</h2><table border=1 cellpadding=4><tr>"
               "<th>id</th><th>name</th><th>address</th><th>age</th><th>approved</th><th></th></tr>")
    token = esc(server.cfg.web_token)
    for cand in server.fed.candidate_views():
        out.append(
            f"<tr><td><code>{esc(cand['id'])}</code></td><td>{esc(cand['name'])}</td>"
            f"<td>{esc(cand['addr'])}</td><td>{cand['age']}s</td><td>{cand['configured']}</td><td>"
        )
        if not cand["configured"]:
            out.append(
                f"<form method=post action=\"/admin/approve?token={token}\">"
                f"<input type=hidden name=id value=\"{esc(cand['id'])}\"><button>Approve</button></form>"
            )
        out.append("</td></tr>")
    out.append(f"</table><p><a href=\"/api/hubs\">/api/hubs</a> · <a href=\"/admin/log?token={token}\">log</a></p>")
    return "".join(out)
