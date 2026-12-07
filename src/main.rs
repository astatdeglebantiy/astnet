// SPDX-License-Identifier: MPL-2.0
#![deny(unsafe_code)]

mod discovery;
mod file_transfer;
mod identity;
#[allow(unsafe_code)]
mod link;
mod network;
mod objects;
mod packet;
mod path_quality;

use link::Link;
use network::NodeId;
use std::{io, path::Path, process::ExitCode};

const HELP: &str = "Usage: astnet <run|relay|listen|discover> <interface[,interface...]> [key-file]\n       astnet ping <interface[,interface...]> <node-id> [key-file]\n       astnet ping <interface> <node-id> --via <relay-id>\n       astnet send <interface> <node-id> <text> [key-file]\n       astnet receive <interface> [key-file]\n       astnet send-file <interface[,interface...]> <node-id> <path> [key-file]\n       astnet receive-file <interface[,interface...]> <path> [key-file]\n       astnet identity <init|show> [key-file]\n       astnet object <store> <publish|revise|import|export|read|inspect|list|history|verify|conflicts> ...\n       astnet --version";

fn run(
    mode: &str,
    interface: &str,
    key_file: Option<&str>,
    target: Option<NodeId>,
    via: Option<NodeId>,
    data: Option<&[u8]>,
) -> io::Result<()> {
    let names: Vec<_> = interface.split(',').collect();
    if names.len() > 8
        || (!matches!(
            mode,
            "run" | "relay" | "ping" | "send" | "receive" | "send-file" | "receive-file"
        ) && names.len() != 1)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "run, relay, ping and transfer modes accept up to eight interfaces; listen/discover accept one",
        ));
    }
    let mut links = Vec::with_capacity(names.len());
    for name in names {
        let link = Link::open(name)?;
        if links.iter().any(|other: &Link| other.name == link.name) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "duplicate interface",
            ));
        }
        links.push(link);
    }
    let key = match key_file {
        Some(path) => identity::load(Path::new(path))?,
        None => {
            identity::system_identity()?;
            identity::load(Path::new(identity::SYSTEM_KEY))?
        }
    };
    eprintln!("Node ID: {}", identity::hex(&*key.pk));
    for link in &links {
        eprintln!("Interface: {} ({:02x?})", link.name, link.mac);
    }
    discovery::run(mode, &links, &key, target, via, data)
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
        [Some("object"), rest @ ..] => {
            if let Err(e) = objects::run(rest) {
                eprintln!("astnet: {e}");
                return ExitCode::FAILURE;
            }
        }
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
        [
            Some("ping"),
            Some(interface),
            Some(target),
            Some("--via"),
            Some(via),
        ] => {
            let result = network::parse_id(target).and_then(|id| {
                let relay = network::parse_id(via)?;
                run("ping", interface, None, Some(id), Some(relay), None)
            });
            if let Err(e) = result {
                eprintln!("astnet: {e}");
                return ExitCode::FAILURE;
            }
        }
        [Some("receive-file"), Some(interface), Some(path)]
        | [Some("receive-file"), Some(interface), Some(path), Some(_)] => {
            if let Err(e) = run(
                "receive-file",
                interface,
                args.get(3).copied().flatten(),
                None,
                None,
                Some(path.as_bytes()),
            ) {
                eprintln!("astnet: {e}");
                return ExitCode::FAILURE;
            }
        }
        [
            Some(mode @ ("send" | "send-file")),
            Some(interface),
            Some(target),
            Some(data),
        ]
        | [
            Some(mode @ ("send" | "send-file")),
            Some(interface),
            Some(target),
            Some(data),
            Some(_),
        ] => {
            let result = network::parse_id(target).and_then(|id| {
                run(
                    mode,
                    interface,
                    args.get(4).copied().flatten(),
                    Some(id),
                    None,
                    Some(data.as_bytes()),
                )
            });
            if let Err(e) = result {
                eprintln!("astnet: {e}");
                return ExitCode::FAILURE;
            }
        }
        [Some("ping"), Some(interface), Some(target)]
        | [Some("ping"), Some(interface), Some(target), Some(_)] => {
            let result = network::parse_id(target).and_then(|id| {
                run(
                    "ping",
                    interface,
                    args.get(3).copied().flatten(),
                    Some(id),
                    None,
                    None,
                )
            });
            if let Err(e) = result {
                eprintln!("astnet: {e}");
                return ExitCode::FAILURE;
            }
        }
        [
            Some(mode @ ("listen" | "discover" | "run" | "relay" | "receive")),
            Some(interface),
        ]
        | [
            Some(mode @ ("listen" | "discover" | "run" | "relay" | "receive")),
            Some(interface),
            Some(_),
        ] => {
            if let Err(e) = run(
                mode,
                interface,
                args.get(2).copied().flatten(),
                None,
                None,
                None,
            ) {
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
