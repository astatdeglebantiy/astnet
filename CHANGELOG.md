# Changelog

## 0.0.2 — Discovery & Identity

- Persistent Ed25519 node identities with automatic initialization.
- Wire version 2: signed HELLO/REPLY/CONFIRM exchange with fresh challenges and bounded pending state.
- Continuous discovery using astnet run, with a bounded in-memory neighbor table and expiry after 20 seconds.
- Verified local Ethernet and Wi-Fi discovery and loss detection on physical hardware.
- CI checks, namespace exchange and cross-builds for x86_64, i686 and aarch64.
- Optional binary updater, rolling nightly channel and explicit numbered-release switching.

Breaking change: wire version 2 rejects version 1. Upgrade all participating nodes. Identity authentication is not authorization or encryption. Routing between segments is not implemented. Release checksums are not independently signed.

## 0.0.1 — First Contact

- Experimental native Ethernet discovery using EtherType 0x88B5.
- Initial Linux raw packet adapter, CI and binary releases.
- Physical Ethernet/Wi-Fi exchange verified.
