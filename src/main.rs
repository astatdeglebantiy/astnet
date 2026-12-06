// SPDX-License-Identifier: MPL-2.0
#![deny(unsafe_code)]

mod discovery;
mod identity;
#[allow(unsafe_code)]
mod link;
mod packet;

use link::Link;
use std::{io, path::Path, process::ExitCode};

const HELP: &str = "Usage: astnet <run|listen|discover> <interface> [key-file]\n       astnet identity <init|show> [key-file]\n       astnet --version";

fn run(mode: &str, interface: &str, key_file: Option<&str>) -> io::Result<()> {
    let link = Link::open(interface)?;
    let key = match key_file {
        Some(path) => identity::load(Path::new(path))?,
        None => {
            identity::system_identity()?;
            identity::load(Path::new(identity::SYSTEM_KEY))?
        }
    };
    eprintln!("Node ID: {}", identity::hex(&*key.pk));
    discovery::run(mode, &link, &key)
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
        [
            Some(mode @ ("listen" | "discover" | "run")),
            Some(interface),
        ]
        | [
            Some(mode @ ("listen" | "discover" | "run")),
            Some(interface),
            Some(_),
        ] => {
            if let Err(e) = run(mode, interface, args.get(2).copied().flatten()) {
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
