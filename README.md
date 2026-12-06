# ASTNet

[![CI](https://github.com/astatdeglebantiy/astnet/actions/workflows/build.yml/badge.svg)](https://github.com/astatdeglebantiy/astnet/actions/workflows/build.yml)

Independent infrastructure. Distributed information. Autonomous communication.

ASTNet is an experimental network architecture for low-resource devices, autonomous segments and replicated information.

**Status:** 0.0.1 — First Contact, physically validated on DIR-300 B5 (Ethernet ↔ Wi-Fi). Only unauthenticated local Ethernet discovery is implemented.

## Build

```sh
cargo build --release --locked
cargo test --locked
```

## Node identity (development branch)

Development builds automatically create a system identity on the first network start, in `/var/lib/astnet/identity.key` (directory 0700, file 0600). Subsequent starts load it. If the directory exists but the key is missing or corrupt, startup fails rather than silently changing the node ID. Back up the key securely. To display the system ID, run `sudo astnet identity show`. Optional explicit initialization of a separate key for administration or testing uses a private directory:

```sh
mkdir -p -m 700 "$HOME/.astnet"
./target/release/astnet identity init "$HOME/.astnet/identity.key"
./target/release/astnet identity show "$HOME/.astnet/identity.key"
```

Both commands print the 32-byte Ed25519 public key in hexadecimal. Initialization never overwrites an existing file. Keep the seed private and back it up securely; do not copy it to another node. Development listen/discover now use wire version 2 authenticated discovery. Both nodes must use the development build; release 0.0.1 is incompatible. The optional network key-file argument selects a separate preinitialized identity for testing.

## Automatic discovery (development)

Run `sudo astnet run <interface>` on every node. Each node periodically broadcasts a fresh challenge, authenticates responding neighbors and handles incoming handshakes. The in-memory table holds up to 128 identities; logs report Authenticated, Moved and Lost events. Entries expire after 20 seconds without verified traffic. Ctrl-C stops the process. No network settings are changed.

## First contact

Connect two Linux computers to an isolated, authorized Ethernet LAN (DIR-300 LAN ports, WAN disconnected). Find the interface on each computer with `ip -br link`; ensure it is up.

On the first computer:

```sh
sudo ./target/release/astnet listen enp3s0
```

On the second computer (substitute its interface name):

```sh
sudo ./target/release/astnet discover enp3s0
```

In release 0.0.1 discover prints responding MAC addresses; in development it prints verified peer public keys and MAC locators for three seconds. Stop the listener with Ctrl-C. Raw sockets require CAP_NET_RAW. Do not use a production or third-party LAN for this experimental protocol.

Inspect frames with `sudo tcpdump -eni enp3s0 ether proto 0x88b5`. No IP address is required; existing IP traffic may coexist. For a strict no-IP test use dedicated isolated interfaces with IP configuration disabled, or the namespace test in CI.

For direct installation and optional automatic updates, see [Updates](docs/UPDATES.md).

CI builds Linux x86_64, i686 and aarch64 binaries. Tagged versions matching Cargo.toml produce prereleases after successful checks.

See [Codex](CODEX.md), [Roadmap](ROADMAP.md), and [Ethernet Binding](docs/standards/AST-0101.md).

License: MPL-2.0.
