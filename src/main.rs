// SPDX-License-Identifier: MPL-2.0
#![forbid(unsafe_code)]

use std::process::ExitCode;

const VERSION: &str = concat!("astnet ", env!("CARGO_PKG_VERSION"));
const HELP: &str = "Usage: astnet [--help | --version]";

fn command(arg: Option<&str>) -> Option<&'static str> {
    match arg {
        None | Some("--help" | "-h") => Some(HELP),
        Some("--version" | "-V") => Some(VERSION),
        _ => None,
    }
}

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    let arg = args.next();
    let output = match arg.as_deref() {
        None => command(None),
        Some(value) => value.to_str().and_then(|s| command(Some(s))),
    };
    if let (Some(output), None) = (output, args.next()) {
        println!("{output}");
        ExitCode::SUCCESS
    } else {
        eprintln!("{HELP}");
        ExitCode::from(2)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commands() {
        assert_eq!(command(None), Some(HELP));
        assert_eq!(command(Some("--help")), Some(HELP));
        assert_eq!(command(Some("--version")), Some(VERSION));
        assert_eq!(command(Some("unknown")), None);
    }
}
