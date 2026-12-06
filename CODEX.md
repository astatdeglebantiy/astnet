# ASTNet Codex (AST-0000)

Status: draft; condensed engineering baseline derived from the original project discussion.

## Principles

- Native operation must not require IP, TCP, UDP, DNS or a global central service. Existing networks may carry native packets through optional adapters.
- Prefer existing Ethernet, Wi-Fi, Linux and commodity hardware. New physical standards or drivers require demonstrated value.
- Keep entry costs, CPU, memory, storage, bandwidth and energy requirements low.
- Participation, relaying and resource sharing require informed owner consent; no unauthorized installation or propagation.
- Segments are independently administered and remain useful when disconnected.
- Nodes may be clients, routers, publishers, replicas, storage or gateways, with roles selected according to available resources.
- Distinguish node, segment, service, object and owner identity from physical location.
- Prefer verified local information; support explicit direct server requests subject to server permission.
- Replicas exchange missing objects or changes, resume interrupted transfers, and may synchronize with each other.
- Support caching, selective replication, signed publication, versioning, deduplication, and explicit conflict policies. Offline copies may be stale.
- Support intermittent links, bounded queues, fair traffic priorities, loop prevention and congestion control.
- Respect permissions for discovery, reading, direct access, writing, caching, replication and redistribution. Open data cannot be made uncopyable by policy alone.
- Use established cryptography, authenticated identities, integrity checks, key rotation and revocation. Protect private data and avoid trusting relays unnecessarily.
- Respect applicable radio regulations, equipment ownership and resource limits.
- Standards are publicly documented and independent of their implementation language or operating system.
- Prefer simple mechanisms, minimal dependencies, bounded memory and measured optimization; never trade correctness or security for fewer lines.
- Linux is the first implementation platform, not a requirement of the protocol.

## Architecture

Physical adapters → Link → Network → Transport → Information → Services.

These are logical responsibilities, not mandatory separate processes or libraries.

The standards must define wire formats, validation, compatibility, limits and security before they are considered stable.
