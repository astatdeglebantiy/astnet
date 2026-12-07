# Development roadmap

Versions are provisional; each milestone requires working code and tests.

| Version | Milestone | Acceptance criterion |
|---|---|---|
| 0.0.0 | Foundation | Cargo project, documentation, CI and release pipeline |
| 0.0.1 | First Contact | Exchange experimental Ethernet frames without IP |
| 0.0.2 | Discovery & Identity | Discover and authenticate neighbors |
| 0.0.3 | Network | Forward packets across separate segments with loop prevention |
| 0.0.4 | Transport | Bounded, reliable and resumable delivery |
| 0.0.5 | Information | Verified, versioned content objects and local storage |
| 0.0.6 | Replication | Exchange missing content and serve local copies offline |
| 0.0.7 | Services | Catalog, direct access policies and a news-service prototype |
| 0.0.8 | Interconnection | Ethernet, Wi-Fi, optional IP gateway and slow-link simulation |
| 0.0.9 | Hardening | Fuzzing, resource benchmarks and weak-device validation |
| 0.1.0 | Genesis | Documented experimental release across autonomous segments |

Security, resource limits and tests begin with the first relevant feature, not at the hardening milestone.

Initial targets: Linux x86_64, i686, aarch64. MIPS and additional architectures are experimental until tested.

Measure binary size, RSS, idle CPU, throughput, latency, overhead, dependencies and unsafe code. Add modules only when needed.

## Foundation checklist

- [x] Repository and MPL-2.0 license
- [x] Cargo project and documentation
- [x] CI and tagged release configuration
- [x] Verify first successful CI run

## First Contact

Use experimental EtherType 0x88B5 on an isolated, owner-authorized LAN. Specify the packet format, implement bounded parsing and Linux AF_PACKET access, then validate on physical hardware. Do not reflash the router initially.

- [x] Experimental wire specification and implementation
- [x] Bounded packet parsing tests
- [x] CI build and namespace exchange verified
- [x] Physical DIR-300 exchange verified (Samsung Ethernet ↔ Acer Wi-Fi, both directions, reported by project owner)

## Discovery & Identity (0.0.2)

- [x] Draft identity and authenticated discovery architecture ([AST-0601](docs/standards/AST-0601.md))
- [x] Select and pin compact Ed25519 implementation (CI passed)
- [x] Implement persistent key initialization and public ID display (CI passed)
- [x] Specify canonical wire format v2
- [x] Implement initial mutual authenticated discovery (CI passed)
- [x] Add bounded pending handshake state and replay test (CI passed)
- [x] Add bounded in-memory neighbor table and periodic automatic discovery (CI passed)
- [x] Validate CI and physical discovery/loss detection (Samsung Ethernet and Acer Wi-Fi, reported by project owner)
- [x] Publish numbered release and verify asset availability (v0.0.2)
- [ ] Verify numbered release installation

## Network (0.0.3)

- [x] Draft native network architecture ([AST-0201](docs/standards/AST-0201.md))
- [x] Implement single-process multi-interface discovery (physical Wi-Fi discovery/loss with two interfaces opened reported by owner)
- [x] Unified direct next-hop selection (physical ping verified)
- [x] Signed echo envelope and bounded duplicate suppression; direct echo responder (CI passed)
- [x] Echo originator and CLI (physical ping verified, including DIR-300)
- [x] Explicitly enabled single-relay forwarding (physical ping via DIR-300 reported by owner)
- [x] Bounded on-demand echo discovery (CI passed; automatic single-relay and direct physical ping reported by owner)
- [x] Validate multi-hop and cyclic topologies (isolated CI passed)
- [x] Independent temporary link failure handling (failover and recovery CI passed)
- [x] Bounded in-memory verified route hints (cache reuse CI passed)
- [x] Publish v0.0.3 tag and verify release assets
- [ ] Verify numbered installation and physical link recovery
- [x] Validate direct native echo request and reply on hardware
- [x] Three-node physical routing verified by project owner (DIR-300, automatic next-hop selection)
- [x] Isolated routing without any IP addresses (CI passed)

## Transport (0.0.4)

- [x] Draft bounded signed DATA/ACK codec and tests (CI passed)
- [x] Integrate transport frames with Ethernet parser and relay runtime (CI passed)
- [x] Single-block text send and hex receive diagnostics (CI passed; direct physical transfer verified by owner)
- [x] Stop-and-wait single-block delivery with fresh attempt IDs and bounded retries (CI passed)
- [x] Single-block receiver deduplication during ACK grace period (CI passed)
- [x] Ordered multi-block reassembly and atomic file publication (CI passed; physical SHA-256 match reported by owner)
- [x] Disk-streamed transfers up to 64 MiB (CI passed; 1 MiB physical SHA-256 match reported by owner)
- [x] Bounded per-transfer first-hop RTT and loss scoring, exploration and redundant fallback (CI passed)
- [ ] Route-quality integration tests with unequal paths and loss
- [x] Adaptive sliding window up to eight blocks, individual ACKs and out-of-order disk assembly (CI passed; physical 1 MiB in 24.51 s, SHA-256 match reported by owner)
- [x] In-flight-aware first-hop scheduling and adaptive pacing (CI passed; physical 1 MiB delivered in 26.49 s, two retries reported by owner)
- [x] Per-hop RTT variation and adaptive retransmission timeout, grouped congestion backoff (CI passed; physical 1 MiB in 13.20 s reported by owner)
- [ ] Verify independent-link aggregation and proactive adaptive redundancy (post-release follow-up)
- [x] Persistent checkpoint and signed resume offset, full SHA-512 verification (CI passed)
- [x] Verify interrupted transfer and checkpoint recovery (both processes restarted; resumed at 787456 bytes; SHA-512 match reported by owner)
- [x] Isolated ACK-loss retry, out-of-order assembly unit test, unequal-delay multi-interface transfer and physical file transfer
- [ ] End-to-end automated restart test, actual power-loss recovery and physical link failure during transfer
- [x] Publish v0.0.4 and verify release assets (all three architectures and SHA256SUMS available)

## Information (0.0.5)

- [x] Define canonical signed immutable objects and version links ([AST-0401](docs/standards/AST-0401.md)); codec and unit tests implemented, CI passed
- [x] Bounded content-addressed persistent object storage with atomic deduplication (CI passed)
- [x] Local publish, revise, inspect, import, export and read commands (CI passed; physical offline publish/revise/export/import/read reported by owner)
- [x] Verify predecessor chains, report missing predecessors and detect same-version conflicts; bounded inventory (CI passed; owner verified complete/incomplete history and conflict detection on hardware)
- [x] Physical history and conflict verification
- [x] Quota boundary and rejected-write recovery tests (CI passed)
- [x] Offline local object operations validated on hardware by project owner (no network required; physical link disconnection not independently verified)
- [ ] Publish v0.0.5 and verify release assets

## Replication (0.0.6)

- [x] Draft explicit opt-in inventory and missing-object exchange with bounded batches and authenticated peers ([AST-0501](docs/standards/AST-0501.md))
- [x] Implement canonical inventory/request codec, ordered snapshots and linear set difference (CI pending)
- [ ] Integrate verified object exchange with native reliable transport, without invoking subprocesses
- [ ] Reconcile missing objects and predecessors; preserve forks, enforce quotas and avoid redundant transfers
- [ ] Validate interrupted exchange, offline reads and multi-device replication

## Release tooling

- [x] Optional updater and systemd timer implemented
- [x] Updater installation and current-version check verified by project owner
- [ ] Verify actual upgrade from 0.0.1 to 0.0.2
- [ ] Signed release manifests
- [x] Remove REST API dependency from nightly updater (installation verified by project owner)

- [x] Rolling nightly publication and development install verified by project owner; stable switching remains to be tested
