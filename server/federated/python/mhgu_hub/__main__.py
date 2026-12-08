# SPDX-License-Identifier: GPL-3.0-only
# Based on the MIT-licensed original hub server, Copyright (c) 2026 Rokk; MIT notice kept in LICENSE-MIT as attribution.

from __future__ import annotations

import argparse
import asyncio
import logging
import signal
import sys

from .config import Config, parse_federate, parse_pool, read_settings
from .server import Server, split_addr


def _bool(value: str) -> bool:
    return str(value).lower() not in ("false", "0", "off", "no")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="python -m mhgu_hub", description="MHGU hub server with MHGF federation")
    p.add_argument("-addr", default=":39510", help="address and port for TCP and UDP (default :39510)")
    p.add_argument("-control-addr", default=":39514",
                   help="MHGF v3 TLS control plane address (empty: v3 off, v2 only)")
    p.add_argument("-federation-min-version", type=int, default=3,
                   help="oldest MHGF version accepted: 3 (default) or 2 to allow v2 peers")
    for name, attr, typ in (
        ("-max-conns", "max_conns", int),
        ("-max-conns-per-ip", "max_conns_per_ip", int),
        ("-max-hubs", "max_hubs", int),
        ("-max-hubs-per-ip", "max_hubs_per_ip", int),
        ("-list-max", "list_max", int),
        ("-list-search-max", "list_search_max", int),
        ("-max-presence", "max_presence", int),
    ):
        p.add_argument(name, dest=attr, type=typ, default=getattr(Config(), attr))
    p.add_argument("-bandwidth", type=float, default=Config().bandwidth,
                   help="bytes a second per player link and direction")
    p.add_argument("-presence-ttl", type=float, default=Config().presence_ttl,
                   help="seconds a PRESENCE poll keeps a player online")
    p.add_argument("-min-proto", type=int, default=0, help="oldest link protocol served (0: any)")
    p.add_argument("-max-proto", type=int, default=100, help="newest link protocol served (0: any)")
    p.add_argument("-link-pool", default="3-4", help="link protocols that play together, low-high, or off")
    p.add_argument("-separate-phones", nargs="?", const="true", default="true",
                   help="Android public hubs in their own room (default on; false: one public room)")
    p.add_argument("-settings", default="", help="settings file for the four live settings (SIGHUP reload)")
    p.add_argument("-v", "--verbose", action="store_true")
    p.add_argument("-web", default=":39511", help="web UI address (empty: off)")
    p.add_argument("-web-token", default="", help="token /admin needs (default: random)")
    p.add_argument("-web-dir", default="", help="directory of your own web UI")
    p.add_argument("-key", default="", help="only serve the matchmaking room of this key")
    p.add_argument("-identity", default="mhgu-hub.identity", help="Ed25519 seed file (empty: ephemeral)")
    p.add_argument("-federation-state", default="mhgu-hub.federation",
                   help="admin-approved peers (empty: not persisted)")
    p.add_argument("-advertise", default="", help="address published in /.well-known/mhgu-federation")
    p.add_argument("-federation-token", default="", help="deprecated: MHGF v1 is refused")
    p.add_argument("-federation-name", default="", help="our name in peers' logs")
    p.add_argument("-federation-allow", action="append", default=[], help="identity accepted, or *")
    p.add_argument("-federate", action="append", default=[], help="ADDR[,TOKEN_OR_ID[,NAME]] (repeatable)")
    p.add_argument("-discover-lan", action="store_true", help="announce/collect LAN candidates (never auto-join)")
    p.add_argument("-federation-presence", nargs="?", const="true", default="true",
                   help="share online friends with peers (default on)")
    p.add_argument("-federation-transitive", default="0", help="advertise hubs up to N extra hops away")
    p.add_argument("-federation-auto", action="store_true",
                   help="automatically federate with peers introduced by configured peers")
    p.add_argument("-federation-auto-max", type=int, default=64, help="most peers -federation-auto may add")
    return p


def config_from_args(args) -> Config:
    cfg = Config()
    for attr in ("addr", "control_addr", "federation_min_version", "max_conns", "max_conns_per_ip", "max_hubs",
                 "max_hubs_per_ip", "list_max", "list_search_max", "bandwidth", "max_presence", "presence_ttl",
                 "min_proto", "max_proto", "separate_phones", "verbose", "web", "web_token", "web_dir", "key",
                 "identity_file", "federation_state", "advertise", "federation_token", "federation_name",
                 "discover_lan", "federation_presence", "federation_auto", "federation_auto_max"):
        if hasattr(args, attr):
            setattr(cfg, attr, getattr(args, attr))
    cfg.identity_file = args.identity
    if cfg.federation_min_version not in (2, 3):
        raise SystemExit("-federation-min-version must be 2 or 3")
    cfg.separate_phones = _bool(args.separate_phones)
    cfg.federation_presence = _bool(args.federation_presence)
    cfg.link_pool_low, cfg.link_pool_high = parse_pool(args.link_pool)
    for value in args.federation_allow:
        for ident in value.split(","):
            ident = ident.strip()
            if ident:
                cfg.federation_allow.append(ident)
    for value in args.federate:
        cfg.federate.append(parse_federate(value))
    try:
        cfg.federation_transitive = max(0, min(255, int(args.federation_transitive)))
    except ValueError:
        raise SystemExit("-federation-transitive must be a number of hops")
    cfg.settings_file = args.settings
    if args.settings:
        st = read_settings(args.settings, cfg.settings())
        cfg.min_proto, cfg.max_proto = st.min_proto, st.max_proto
        cfg.link_pool_low, cfg.link_pool_high = st.link_pool_low, st.link_pool_high
        cfg.separate_phones = st.separate_phones
    if cfg.max_proto and cfg.max_proto < cfg.min_proto:
        raise SystemExit("max-proto is below min-proto: every game would be refused")
    return cfg


async def run(cfg: Config):
    server = await Server(cfg).start()
    host, port = server.addr
    print(f"mhgu-hub: MHGU hub server on {host}:{port} (TCP and UDP)")
    if cfg.min_proto:
        print(f"mhgu-hub: refusing games older than link protocol {cfg.min_proto}")
    if cfg.max_proto:
        print(f"mhgu-hub: refusing games newer than link protocol {cfg.max_proto}")
    print(f"mhgu-hub: link protocols that play together: {cfg.settings().pool_text()}")
    print(f"mhgu-hub: federation identity {server.identity.id}"
          + (" (ephemeral: -identity FILE to keep it)" if not cfg.identity_file else ""))
    if server.control_port:
        print(f"mhgu-hub: MHGF v3 TLS control plane on {server.control_host}:{server.control_port}"
              f" (min version {cfg.federation_min_version})")
    else:
        print("mhgu-hub: MHGF v3 control plane off (empty -control-addr); only v2 peers can connect")
    if cfg.federation_min_version <= 2:
        print("mhgu-hub: federation v2 fallback enabled (degraded links are marked in /api/hubs)")
    else:
        print("mhgu-hub: accepting MHGF v3 only; v1 and v2 peers are refused")
    if cfg.federation_allow:
        print("mhgu-hub: accepting federated identities: " + ", ".join(cfg.federation_allow))
    if cfg.federation_state:
        print(f"mhgu-hub: admin approvals are saved in {cfg.federation_state}")
    if cfg.web:
        web_host, web_port = split_addr(cfg.web)
        shown = f"{web_host or '127.0.0.1'}:{web_port}"
        print(f"mhgu-hub: web UI on {cfg.web} (well-known: http://{shown}"
              "/.well-known/mhgu-federation, admin token " + cfg.web_token + ")")
    if not cfg.federation_presence:
        print("mhgu-hub: federation presence off: friends' online states stay local")
    if cfg.federation_transitive:
        print(f"mhgu-hub: transitive hub advertisements up to {cfg.federation_transitive} hop(s)")
    if cfg.federation_auto:
        print(f"mhgu-hub: automatic federation on: peers introduced by peers up to {cfg.federation_auto_max} server(s)")
    if cfg.federate:
        print(f"mhgu-hub: federating with {len(cfg.federate)} server(s); v3 control over TLS, "
              "JOIN over the plaintext game port")

    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop.set)
        except NotImplementedError:
            pass
    reload_event = asyncio.Event()
    if cfg.settings_file:
        try:
            loop.add_signal_handler(signal.SIGHUP, reload_event.set)
        except (NotImplementedError, AttributeError):
            pass

    async def reloader():
        while True:
            await reload_event.wait()
            reload_event.clear()
            try:
                st = read_settings(cfg.settings_file, cfg.settings())
                closed = server.apply(st)
                print(f"mhgu-hub: reloaded {cfg.settings_file} (min-proto {st.min_proto}, max-proto {st.max_proto}, "
                      f"link-pool {st.pool_text()}, separate-phones {st.separate_phones}; {closed} hub(s) closed)")
            except Exception as exc:
                print(f"mhgu-hub: settings unchanged: {exc}", file=sys.stderr)

    reload_task = asyncio.create_task(reloader()) if cfg.settings_file else None
    await stop.wait()
    if reload_task:
        reload_task.cancel()
        await asyncio.gather(reload_task, return_exceptions=True)
    await server.close()


def main(argv=None):
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s", datefmt="%H:%M:%S")
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        cfg = config_from_args(args)
    except (ValueError, OSError) as exc:
        parser.error(str(exc))
    try:
        asyncio.run(run(cfg))
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
