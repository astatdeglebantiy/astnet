# ASTNet

[![CI](https://github.com/astatdeglebantiy/astnet/actions/workflows/build.yml/badge.svg)](https://github.com/astatdeglebantiy/astnet/actions/workflows/build.yml)

**Independent infrastructure. Distributed information. Autonomous communication.**

ASTNet is an experimental native networking system for autonomous communities and low-resource devices. It communicates directly over Ethernet-compatible links without requiring TCP/IP.

## Quick start

Linux x86_64, i686 and aarch64. Requires curl, jq, sudo and standard GNU/Linux utilities. No Rust toolchain required.

Install dependencies if needed:

```sh
# Arch Linux
sudo pacman -S --needed curl jq
# Debian / Ubuntu / Raspberry Pi OS (alternative)
sudo apt install curl jq
```

Download the updater:

```sh
curl -fL https://raw.githubusercontent.com/astatdeglebantiy/astnet/v0.0.3/tools/astnet-update -o astnet-update
```

Review the downloaded script before granting root access. Install the updater and the latest numbered release:

```sh
sh -n astnet-update && sudo install -m 755 astnet-update /usr/local/bin/astnet-update && sudo astnet-update
```

To try the newest development build instead:

```sh
sudo astnet-update --dev
```

```sh
astnet --version
ip -br link
```

The updater selects your CPU architecture automatically, verifies the archive checksum and installs ASTNet into /usr/local/bin. The versioned updater URL avoids stale branch caches. Internet access is needed for installation, not for ASTNet communication.

## Run a node

The following instructions require version 0.0.2 or later. Check the version after installation.

Connect two Linux devices to an isolated LAN you control. Choose an active Ethernet or Wi-Fi interface from the output of ip -br link.

### ASTNet 0.0.2 — Discovery & Identity

On each device, replacing eth0 with its actual interface:

```sh
sudo astnet run eth0
```

Nodes generate their own permanent Ed25519 identity on first launch and discover one another automatically. Logs report Authenticated, Moved and Lost events. Ctrl-C stops the process.

### Legacy version (0.0.1 — First Contact)

On one device:

```sh
sudo astnet listen eth0
```

On another:

```sh
sudo astnet discover eth0
```

This release only supports unauthenticated local discovery. Wire versions 1 and 2 are incompatible. Use compatible versions on both devices.

## Update

| Command | Purpose |
|---|---|
| `sudo astnet-update` | Update the numbered release |
| `sudo astnet-update --dev` | Install or update nightly |
| `sudo astnet-update --stable` | Return to a numbered release |

Stop running nodes before switching versions. The updater does not restart processes or replace node identities. See [update documentation](docs/UPDATES.md) for optional systemd scheduling and security limitations.

## Project status

- **0.0.1 — First Contact:** Ethernet discovery, physically tested over DIR-300 B5 (Ethernet ↔ Wi-Fi).
- **0.0.2 — Discovery & Identity:** persistent Ed25519 identities, authenticated discovery, automatic neighbor tracking; CI and physical discovery/loss tests passed.
- **0.0.3 — Network:** multi-interface discovery, signed echo, and bounded on-demand relay routing; physical direct and single-relay automatic ping verified.
- **0.0.4 — Transport:** signed text and file delivery, adaptive pacing, sliding window, first-hop scheduling and persistent resume; physical SHA-512 verification after process restart reported by project owner.
- **0.0.5 — Information:** immutable signed objects, local content-addressed storage, version history and conflict detection; verified local publication and import on hardware.
- Automatic replication and services are future milestones.

The neighbor table is limited to 128 entries; peers expire after 20 seconds without a verified handshake. This is experimental software, not a production network or a replacement for the Internet yet. Authentication does not establish trust or encryption.

### Multi-interface node (0.0.3)

Use comma-separated interface names to attach a single node identity to several links:

```sh
sudo astnet run eth0,wlan0
```

This discovers neighbors on each interface independently; it does not yet forward packets between them.

### Native ping (0.0.3)

With the target running ASTNet, stop the local run process and use:

```sh
sudo astnet ping eth0 <node-id>
```

Replace the interface and Node ID with actual values. Ping discovers a direct authenticated neighbor, sends one signed echo and reports round-trip time. It accepts a comma-separated interface list. No IP is required. Experimental on-demand relay routing is available.

### Explicit relay (0.0.3)

On the relay, attach two independent links:

```sh
sudo astnet relay eth0,wlan0
```

On the destination use ordinary run. On the source use:

```sh
sudo astnet ping wlan0 <destination-id> --via <relay-id>
```

Relay nodes must have authenticated their adjacent next hops. The optional --via selects the first hop. Without it, ping prefers a direct neighbor, then tries up to eight authenticated next hops after a ten-second discovery window. Relay nodes can forward requests through further relays; signed replies follow temporary reverse paths. This is bounded best-effort discovery, not a persistent routing table.

### Reliable file delivery (0.0.4)

Upgrade all participating endpoints and relays to 0.0.4 before using file transfers. File manifests and their ACKs are incompatible with older development builds.

On the receiver:

```sh
sudo astnet receive-file eth0 received.bin
```

On the sender:

```sh
sudo astnet send-file wlan0 <destination-id> input.bin
```

Both commands accept comma-separated interfaces. Files must be regular files up to 64 MiB. Do not modify the source during transfer. On interruption, restart the same commands with the same source content, identities and destination filename. The receiver retains a private checkpoint directory named received.bin.astnet-part; do not remove it while a transfer is active. A verified contiguous checkpoint is reused, with at most approximately 64 KiB of recent progress needing retransmission under normal interruption. The full SHA-512 is checked before non-overwriting publication. The final file is owned by the receiver process user with mode 0600; use sudo sha512sum if receiving as root.

Text diagnostics use astnet receive and astnet send with a UTF-8 message up to 1024 bytes. Neither text nor file delivery is encrypted or access-controlled beyond authenticated identities. Run only on trusted, controlled networks and explicitly select the output path. Persistent checkpoint recovery after actual power loss and independent physical link aggregation are not yet verified.

### Local information (0.0.5)

Create a separate publisher identity and publish a file without opening a network socket:

```sh
mkdir -p astnet-information
cd astnet-information
astnet identity init publisher.key
printf 'Hello, ASTNet!\n' > message.txt
astnet object store publish message.txt publisher.key
```

The command prints a 128-character Object ID. Substitute it for OBJECT_ID in the following commands:

```sh
astnet object store list
astnet object store inspect OBJECT_ID
astnet object store verify OBJECT_ID
astnet object store export OBJECT_ID message.astobj
astnet object replica import message.astobj
astnet object replica read OBJECT_ID restored.txt
```

Create a successor with `astnet object store revise OBJECT_ID new-message.txt publisher.key`. Inspect its history with `history NEW_ID` and competing versions with `conflicts NEW_ID`. An incomplete history identifies a missing predecessor; importing that predecessor can complete verification. A valid signature establishes key authorship, not factual truth or global uniqueness. The private key is never needed for import, export or reading.

The caller-owned store directory is created with mode 0700. Its current limits are 64 KiB per payload, 4096 objects and 64 MiB of encoded object bytes per store. Outputs are mode 0600 and never overwritten. Keep publisher keys private, back up the store, and use a trusted local filesystem supporting hard links and advisory locks. The CLI works offline with an explicit user-owned key, without sudo. Import/export is manual; automatic replication is not yet implemented.

See [AST-0401](docs/standards/AST-0401.md) for the canonical format and local storage rules.

## Identity and diagnostics

Node keys are stored in /var/lib/astnet/identity.key. Back up the private key securely; never share it or copy it to another node. To display the public Node ID:

```sh
sudo astnet identity show
```

To inspect native Ethernet frames (requires tcpdump):

```sh
sudo tcpdump -eni eth0 ether proto 0x88b5
```

## Build from source

Rust 1.89 or newer is required.

```sh
cargo build --release --locked
cargo test --locked
```

CI builds Linux x86_64, i686 and aarch64. Successful main builds publish a rolling [nightly](https://github.com/astatdeglebantiy/astnet/releases/tag/nightly); versioned tags publish numbered prereleases.

[Releases](https://github.com/astatdeglebantiy/astnet/releases) · [Roadmap](ROADMAP.md) · [Codex](CODEX.md) · [Ethernet binding](docs/standards/AST-0101.md) · [Authenticated discovery](docs/standards/AST-0601.md)

License: [MPL-2.0](LICENSE).
