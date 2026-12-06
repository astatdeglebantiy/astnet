# ASTNet

[![CI](https://github.com/astatdeglebantiy/astnet/actions/workflows/build.yml/badge.svg)](https://github.com/astatdeglebantiy/astnet/actions/workflows/build.yml)

Independent infrastructure. Distributed information. Autonomous communication.

ASTNet is an experimental network architecture for low-resource devices, autonomous segments and replicated information. Native communication is intended to operate without TCP/IP; external IP networks are optional carriers.

**Status:** Foundation (0.0.0). No network protocol is implemented yet.

## Build

Requires Rust stable and Cargo on Linux.

```sh
cargo build --release --locked
cargo test --locked
cargo run -- --version
```

CI builds Linux x86_64, i686 and aarch64 binaries. Tagged versions matching Cargo.toml produce GitHub releases after successful checks.

See [Codex](CODEX.md) and [Roadmap](ROADMAP.md).

License: MPL-2.0.
