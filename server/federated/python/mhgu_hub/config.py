# SPDX-License-Identifier: GPL-3.0-only
# Based on the MIT-licensed original hub server, Copyright (c) 2026 Rokk; MIT notice kept in LICENSE-MIT as attribution.

"""Configuration, live settings and federation peers."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .protocol import (
    PROTO_MH3U_EU, PROTO_MH3U_US, PROTO_MH4U_EU, PROTO_MH4U_US, PROTO_MHXX, PROTO_RISE1, PROTO_RISE2,
)


@dataclass
class Peer:
    addr: str
    token: str = ""
    name: str = ""
    key: str = ""
    control: str = ""


@dataclass
class Settings:
    min_proto: int = 0
    max_proto: int = 100
    link_pool_low: int = 3
    link_pool_high: int = 4
    separate_phones: bool = True

    def serves(self, proto: int) -> bool:
        # MHXX's and MH Rise's link protocols are far above MHGU's, so the range that keeps other ports out
        # would refuse them. They are served on their own: the lobby and link protocols tell the games apart.
        if proto in (PROTO_MHXX, PROTO_RISE1, PROTO_RISE2,
                     PROTO_MH4U_US, PROTO_MH4U_EU, PROTO_MH3U_US, PROTO_MH3U_EU):
            return True
        return proto >= self.min_proto and (self.max_proto == 0 or proto <= self.max_proto)

    def group(self, proto: int) -> int:
        if self.link_pool_low and self.link_pool_low <= proto <= self.link_pool_high:
            return self.link_pool_low
        return proto

    def pool_text(self) -> str:
        if not self.link_pool_low:
            return "off"
        return f"{self.link_pool_low}-{self.link_pool_high}"


@dataclass
class Config:
    addr: str = ":39510"
    max_conns: int = 4000
    max_conns_per_ip: int = 24
    max_hubs: int = 2000
    max_hubs_per_ip: int = 4
    list_max: int = 18
    list_search_max: int = 6
    req_rate: float = 2.0
    req_burst: float = 15.0
    bandwidth: float = 1024 * 1024
    max_presence: int = 20000
    presence_ttl: float = 90.0
    handshake: float = 10.0
    ping_every: float = 15.0

    min_proto: int = 0
    max_proto: int = 100
    link_pool_low: int = 3
    link_pool_high: int = 4
    separate_phones: bool = True
    verbose: bool = False

    web: str = ":39511"
    web_token: str = ""
    web_dir: str = ""
    key: str = ""

    federate: list[Peer] = field(default_factory=list)
    control_addr: str = ":39514"
    federation_min_version: int = 3
    federation_token: str = ""
    federation_name: str = ""
    identity_file: str = "mhgu-hub.identity"
    advertise: str = ""
    federation_allow: list[str] = field(default_factory=list)
    discover_lan: bool = False
    federation_state: str = "mhgu-hub.federation"
    federation_presence: bool = True
    federation_transitive: int = 0
    federation_auto: bool = False
    federation_auto_max: int = 64
    settings_file: str = ""

    def settings(self) -> Settings:
        return Settings(self.min_proto, self.max_proto, self.link_pool_low, self.link_pool_high, self.separate_phones)


def parse_pool(value: str) -> tuple[int, int]:
    value = value.strip().lower()
    if value in ("off", "0", "none"):
        return 0, 0
    match = re.fullmatch(r"\s*(\d+)\s*-\s*(\d+)\s*", value)
    if not match:
        raise ValueError("link-pool must be low-high, or off")
    low, high = int(match.group(1)), int(match.group(2))
    if low == 0 or high < low or high > 0xFFFF:
        raise ValueError("link-pool must be low-high, low at most high and above zero")
    return low, high


def parse_federate(value: str) -> Peer:
    parts = value.split(",", 3)
    addr = parts[0].strip()
    if not addr:
        raise ValueError("-federate needs addr[,id_or_token[,name[,control_endpoint]]]")
    peer = Peer(addr=addr)
    if len(parts) > 1:
        second = parts[1].strip()
        if second.startswith("ed25519:"):
            peer.key = second
        else:
            peer.token = second
    if len(parts) > 2:
        peer.name = parts[2].strip()
    if len(parts) > 3:
        peer.control = parts[3].strip()
    if not peer.name:
        peer.name = addr
    return peer


def read_settings(path: str, flags: Settings) -> Settings:
    st = Settings(flags.min_proto, flags.max_proto, flags.link_pool_low, flags.link_pool_high, flags.separate_phones)
    with open(path, "r", encoding="utf-8") as f:
        for number, raw in enumerate(f, 1):
            line = raw.split("#", 1)[0].strip()
            if not line:
                continue
            if "=" not in line:
                raise ValueError(f"{path} line {number}: expected key = value")
            key, value = (x.strip().lower() for x in line.split("=", 1))
            try:
                if key == "min-proto":
                    st.min_proto = int(value)
                elif key == "max-proto":
                    st.max_proto = int(value)
                elif key == "link-pool":
                    st.link_pool_low, st.link_pool_high = parse_pool(value)
                elif key == "separate-phones":
                    if value in ("on", "true", "yes", "1"):
                        st.separate_phones = True
                    elif value in ("off", "false", "no", "0"):
                        st.separate_phones = False
                    else:
                        raise ValueError
                else:
                    raise ValueError(f"unknown setting {key!r}")
            except ValueError as exc:
                raise ValueError(f"{path} line {number}: {exc or line!r}") from None
    if st.max_proto and st.max_proto < st.min_proto:
        raise ValueError(f"{path}: max-proto {st.max_proto} is below min-proto {st.min_proto}")
    return st
