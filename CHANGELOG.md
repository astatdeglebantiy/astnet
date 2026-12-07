# Changelog

## 0.0.5 — Information

- Canonical ASTOBJ01 immutable objects signed with Ed25519 and addressed by SHA-512 of their complete encoding.
- Publisher-scoped series, explicit versions and signed predecessor links.
- Private local content-addressed storage with verified reads/imports, deduplication, atomic publication and bounded quotas (4096 objects, 64 MiB encoded bytes; 64 KiB payload per object).
- Offline CLI: publish, revise, import, export, read, inspect, list, history, verify and conflicts.
- Distinguish complete verified histories from incomplete histories and invalid links; preserve competing signed publications without automatically selecting a winner.
- CI covers malformed objects, signature tampering, version links, persistence, quota boundaries, rejected-write recovery and offline CLI round trips.
- Hardware validation reported by the project owner: publication, revision, import/export, read, missing-predecessor detection, completion after import and conflict detection.
- No new dependencies or transport wire changes.

Experimental prerelease. Local quotas are fixed; automatic network replication, global naming, publisher trust policy and conflict resolution are future work. Valid signatures do not imply truth, confidentiality or authorization. Filesystem crash/power-loss behavior has not been physically validated.

## 0.0.4 — Transport

- Signed DATA/ACK envelopes, bounded retries and relay reverse paths.
- Text diagnostics and disk-streamed files up to 64 MiB with an eight-block selective ACK window and out-of-order assembly.
- Adaptive first-hop RTT, load and loss scoring, paced transmission, retransmission deadlines and grouped backoff.
- Persistent 64 KiB checkpoint intervals, signed resume negotiation and SHA-512 verification before atomic non-overwriting file publication.
- Multiple interface support for file transfer, bounded replay state and private checkpoint directories.
- Physical 1 MiB delivery in 13.32 seconds without retries; interrupted transfer resumed at 787456 bytes, remaining 261120 bytes delivered in 5.11 seconds, SHA-512 matched (project owner report).
- Rust MSRV raised to 1.89; no new external dependencies.

Experimental prerelease. ASTFILE2 and its manifest ACK require upgrading all endpoints and relays. Authentication is not encryption or authorization. Checkpoints require a local filesystem supporting hard links, file locks and sync. Actual power-loss recovery, independent physical bandwidth aggregation, proactive adaptive redundancy and sustained weak-device benchmarks remain unverified or future work. The final output is private to the receiving process user. Release checksums are not independently signed.

## 0.0.3 — Network

- One node identity across up to eight Ethernet-compatible interfaces.
- Signed native echo requests and replies addressed by Node ID; automatic direct or multi-relay discovery, optional explicit first hop.
- Explicit relay opt-in, bounded fanout, hop budget, duplicate suppression and temporary reverse paths.
- Verified in-memory route hints with expiry and neighbor validation.
- Temporary link-down isolation and recovery without restarting other interfaces.
- Five-node isolated CI tests with no IP addresses: relay opt-in, multi-hop, cycles, cached routes, failover and recovery.
- Physical direct and single-relay echo verified on Acer, Samsung and Raspberry Pi 5, including DIR-300.
- Nightly updater no longer uses GitHub REST API; numbered releases still do.

Experimental prerelease: no reliable application transport, encryption or authorization yet. Cached remote paths can become stale; a lost ping is not automatically retried. Permanent interface replacement requires restarting the node. Physical link-failure recovery has not been tested. Release checksums are not independently signed.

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
