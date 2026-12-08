// SPDX-License-Identifier: GPL-3.0-only
// Based on the MIT-licensed original hub server, Copyright (c) 2026 Rokk; MIT notice kept in LICENSE-MIT as attribution.

use std::time::Duration;

use mhgu_hub::federation::Peer;
use mhgu_hub::{Config, Server};

fn arg(args: &mut impl Iterator<Item = String>, flag: &str) -> String {
    args.next().unwrap_or_else(|| panic!("{flag} needs a value"))
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let mut cfg = Config::default();
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "-addr" => cfg.addr = arg(&mut args, "-addr"),
            "-control" => cfg.control = arg(&mut args, "-control"),
            "-identity" => cfg.identity_file = arg(&mut args, "-identity"),
            "-max-hubs" => cfg.max_hubs = arg(&mut args, "-max-hubs").parse().unwrap(),
            "-max-hubs-per-ip" => cfg.max_hubs_per_ip = arg(&mut args, "-max-hubs-per-ip").parse().unwrap(),
            "-list-max" => cfg.list_max = arg(&mut args, "-list-max").parse().unwrap(),
            "-federation-name" => cfg.federation_name = arg(&mut args, "-federation-name"),
            "-advertise" => cfg.advertise = arg(&mut args, "-advertise"),
            "-federation-allow" => cfg.allow.push(arg(&mut args, "-federation-allow")),
            "-federation-auto" => cfg.auto = true,
            "-federation-transitive" => cfg.transitive = arg(&mut args, "-federation-transitive").parse().unwrap(),
            "-federation-presence" => cfg.federation_presence = arg(&mut args, "-federation-presence") != "off",
            "-web" => cfg.web = arg(&mut args, "-web"),
            "-web-token" => cfg.web_token = arg(&mut args, "-web-token"),
            "-web-dir" => cfg.web_dir = arg(&mut args, "-web-dir"),
            "-discover-lan" => cfg.discover_lan = true,
            "-federation-state" => cfg.federation_state = arg(&mut args, "-federation-state"),
            "-federate" => {
                let v = arg(&mut args, "-federate");
                let mut it = v.splitn(3, ',');
                let addr = it.next().unwrap_or_default().to_string();
                let id = it.next().unwrap_or_default().to_string();
                let name = it.next().map(|s| s.to_string()).unwrap_or_else(|| addr.clone());
                cfg.peers.push(Peer { addr, id, name, control: String::new() });
            }
            "-h" | "--help" => {
                println!("mhgu-hub (Rust, MHGF v3) -addr :39510 -control :39514 -identity FILE\n  -federate ADDR,ID[,NAME]  -federation-allow ID  -federation-auto\n  -federation-transitive N  -federation-presence on|off  -advertise HOST:PORT\n  -federation-state FILE  -discover-lan\n  -web :39511 (empty: off)  -web-token TOKEN  -web-dir DIR");
                return Ok(());
            }
            other => {
                eprintln!("unknown argument {other}");
                std::process::exit(2);
            }
        }
    }
    cfg.handshake = Duration::from_secs(10);
    let s = Server::bind(cfg).await?;
    println!(
        "mhgu-hub: MHGU hub server on {} (TCP and UDP)",
        s.addr()
    );
    println!("mhgu-hub: federation identity {} (MHGF v3, control {})", s.identity().id, s.control_addr());
    if !s.web_config().is_empty() {
        match s.web_addr() {
            Some(addr) => {
                println!(
                    "mhgu-hub: web UI on http://{addr}/ (well-known: http://{addr}/.well-known/mhgu-federation, admin token {})",
                    s.web_token()
                );
            }
            None => eprintln!("mhgu-hub: web UI {} could not be bound", s.web_config()),
        }
    }
    if s.discovering_lan() {
        println!("mhgu-hub: LAN discovery on UDP :39513 (never auto-joins)");
    }
    tokio::signal::ctrl_c().await?;
    Ok(())
}
