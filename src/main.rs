// SPDX-License-Identifier: MPL-2.0
#![deny(unsafe_code)]

mod identity;
#[allow(unsafe_code)]
mod link;
mod packet;

use link::Link;
use packet::{BROADCAST, HELLO, REPLY};
use std::{
    fs::File,
    io::{self, Read},
    process::ExitCode,
    time::{Duration, Instant},
};

const HELP: &str = "Usage: astnet <listen|discover> <interface>\n       astnet identity <init|show> [key-file]\n       astnet --version";

fn run(mode: &str, interface: &str) -> io::Result<()> {
    let link = Link::open(interface)?;
    let id = identity::system_identity()?;
    eprintln!("Node ID: {}", identity::hex(&id));
    let mut buf = [0; 1514];
    let mut token = [0; 8];
    if mode == "discover" {
        File::open("/dev/urandom")?.read_exact(&mut token)?;
        link.send(
            BROADCAST,
            &packet::encode(BROADCAST, link.mac, HELLO, token),
        )?;
    }
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut found = false;
    let mut last_reply = None;
    loop {
        let timeout = if mode == "discover" {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            Some(left)
        } else {
            None
        };
        let Some(n) = link.receive(&mut buf, timeout)? else {
            continue;
        };
        let Some(p) = packet::decode(&buf[..n]) else {
            continue;
        };
        if p.src == link.mac || (p.dst != link.mac && p.dst != BROADCAST) {
            continue;
        }
        if mode == "listen" && p.kind == HELLO {
            // Bound reply rate even on a hostile local link.
            if last_reply.is_some_and(|t: Instant| t.elapsed() < Duration::from_millis(100)) {
                continue;
            }
            link.send(p.src, &packet::encode(p.src, link.mac, REPLY, p.token))?;
            last_reply = Some(Instant::now());
        } else if mode == "discover" && p.kind == REPLY && p.dst == link.mac && p.token == token {
            println!("{:02x?}", p.src);
            found = true;
        }
    }
    if found {
        Ok(())
    } else {
        Err(io::Error::new(io::ErrorKind::TimedOut, "no ASTNet reply"))
    }
}

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let args: Vec<_> = args.iter().map(|a| a.to_str()).collect();
    match args.as_slice() {
        [] | [Some("--help" | "-h")] => println!("{HELP}"),
        [Some("--version" | "-V")] => match option_env!("ASTNET_BUILD_SHA") {
            Some(sha) => println!("astnet {}-dev+{sha}", env!("CARGO_PKG_VERSION")),
            None => println!("astnet {}", env!("CARGO_PKG_VERSION")),
        },
        [Some("identity"), Some(mode @ ("init" | "show"))]
        | [Some("identity"), Some(mode @ ("init" | "show")), Some(_)] => {
            let path = std::path::Path::new(
                args.get(2)
                    .copied()
                    .flatten()
                    .unwrap_or(identity::SYSTEM_KEY),
            );
            let result = if *mode == "init" {
                if args.len() == 2 {
                    identity::system_identity()
                } else {
                    identity::init(path)
                }
            } else {
                identity::show(path)
            };
            match result {
                Ok(id) => println!("{}", identity::hex(&id)),
                Err(e) => {
                    eprintln!("astnet: {e}");
                    return ExitCode::FAILURE;
                }
            }
        }
        [Some(mode @ ("listen" | "discover")), Some(interface)] => {
            if let Err(e) = run(mode, interface) {
                eprintln!("astnet: {e}");
                return ExitCode::FAILURE;
            }
        }
        _ => {
            eprintln!("{HELP}");
            return ExitCode::from(2);
        }
    }
    ExitCode::SUCCESS
}
