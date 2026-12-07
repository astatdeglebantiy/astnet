// SPDX-License-Identifier: MPL-2.0
#![forbid(unsafe_code)]

use crate::{
    file_transfer, identity,
    link::Link,
    network::{self, Envelope, NodeId, ReplayCache},
    packet::{self, BROADCAST, CONFIRM, CONFIRM_LEN, HELLO, HELLO_LEN, REPLY, REPLY_LEN},
};
use astnet::transport::{self, Segment};
use ed25519_compact::{KeyPair, PublicKey, Signature};
use std::{
    io,
    time::{Duration, Instant},
};

const TTL: Duration = Duration::from_secs(3);
const RATE: Duration = Duration::from_millis(100);
const TRANSPORT_RATE: Duration = Duration::from_millis(100);
const WINDOW: usize = 8;
const MAX_PENDING: usize = 32;
const MAX_PEERS: usize = 128;
const PEER_TTL: Duration = Duration::from_secs(20);
const DOMAIN: &[u8; 8] = b"ASTDISC2";

struct Transcript {
    initiator_mac: [u8; 6],
    responder_mac: [u8; 6],
    initiator: [u8; 32],
    responder: [u8; 32],
    challenge: [u8; 16],
    response: [u8; 16],
}

impl Transcript {
    fn bytes(&self, kind: u8) -> [u8; 117] {
        let mut out = [0; 117];
        out[..8].copy_from_slice(DOMAIN);
        out[8] = kind;
        out[9..15].copy_from_slice(&self.initiator_mac);
        out[15..21].copy_from_slice(&self.responder_mac);
        out[21..53].copy_from_slice(&self.initiator);
        out[53..85].copy_from_slice(&self.responder);
        out[85..101].copy_from_slice(&self.challenge);
        out[101..117].copy_from_slice(&self.response);
        out
    }

    fn verify(&self, kind: u8, signature: &[u8]) -> bool {
        let key = if kind == REPLY {
            &self.responder
        } else {
            &self.initiator
        };
        let Ok(pk) = PublicKey::from_slice(key) else {
            return false;
        };
        let Ok(sig) = Signature::from_slice(signature) else {
            return false;
        };
        pk.verify(self.bytes(kind), &sig).is_ok()
    }

    fn reply(&self, key: &KeyPair) -> [u8; REPLY_LEN] {
        let mut out = [0; REPLY_LEN];
        out[..32].copy_from_slice(&self.responder);
        out[32..48].copy_from_slice(&self.challenge);
        out[48..64].copy_from_slice(&self.response);
        out[64..].copy_from_slice(&key.sk.sign(self.bytes(REPLY), None)[..]);
        out
    }

    fn confirm(&self, key: &KeyPair) -> [u8; CONFIRM_LEN] {
        let mut out = [0; CONFIRM_LEN];
        out[..16].copy_from_slice(&self.response);
        out[16..].copy_from_slice(&key.sk.sign(self.bytes(CONFIRM), None)[..]);
        out
    }
}

struct Pending {
    transcript: Transcript,
    expires: Instant,
}

fn take_confirm(
    pending: &mut Vec<Pending>,
    src: [u8; 6],
    payload: &[u8],
    now: Instant,
) -> Option<[u8; 32]> {
    pending.retain(|p| p.expires > now);
    let index = pending.iter().position(|p| {
        p.transcript.initiator_mac == src && p.transcript.response == payload[..16]
    })?;
    let entry = pending.swap_remove(index);
    if !entry.transcript.verify(CONFIRM, &payload[16..]) {
        return None;
    }
    Some(entry.transcript.initiator)
}

struct Peer {
    id: [u8; 32],
    mac: [u8; 6],
    seen: Instant,
}

fn expire(peers: &mut Vec<Peer>, now: Instant, interface: &str) {
    peers.retain(|p| {
        if now.duration_since(p.seen) >= PEER_TTL {
            println!("Lost {} on {interface}", identity::hex(&p.id));
            false
        } else {
            true
        }
    });
}

fn observe(peers: &mut Vec<Peer>, id: [u8; 32], mac: [u8; 6], now: Instant, interface: &str) {
    if let Some(peer) = peers.iter_mut().find(|p| p.id == id) {
        if peer.mac != mac {
            println!(
                "Moved {} via {:02x?} on {interface}",
                identity::hex(&id),
                mac
            );
        }
        peer.mac = mac;
        peer.seen = now;
    } else if peers.len() < MAX_PEERS {
        peers.push(Peer { id, mac, seen: now });
        println!(
            "Authenticated {} via {:02x?} on {interface}",
            identity::hex(&id),
            mac
        );
    }
}

fn hello(link: &Link, id: [u8; 32], challenge: [u8; 16]) -> io::Result<()> {
    let mut payload = [0; HELLO_LEN];
    payload[..32].copy_from_slice(&id);
    payload[32..].copy_from_slice(&challenge);
    link.send(
        BROADCAST,
        &packet::encode(BROADCAST, link.mac, HELLO, &payload),
    )
}

struct Probe {
    target: NodeId,
    nonce: [u8; 16],
    sent: Instant,
}

impl Probe {
    fn matches(&self, envelope: &Envelope) -> bool {
        envelope.source == self.target && envelope.nonce == self.nonce && self.sent.elapsed() < TTL
    }
}

struct State {
    challenge: [u8; 16],
    pending: Vec<Pending>,
    found: Vec<[u8; 32]>,
    peers: Vec<Peer>,
    last_hello: Option<Instant>,
    last_reply: Option<Instant>,
    challenge_until: Instant,
    next_hello: Instant,
    last_network: [Option<Instant>; 2],
    echo: Option<(Envelope, u8, [u8; 6])>,
    retry_at: Option<Instant>,
    segment: Option<(Segment, [u8; 6])>,
    last_transport: [Option<Instant>; 2],
    transport_count: [u8; 2],
}

impl State {
    fn new() -> Self {
        let now = Instant::now();
        Self {
            challenge: [0; 16],
            pending: Vec::with_capacity(MAX_PENDING),
            found: Vec::with_capacity(MAX_PENDING),
            peers: Vec::with_capacity(MAX_PEERS),
            last_hello: None,
            last_reply: None,
            challenge_until: now,
            next_hello: now,
            last_network: [None; 2],
            echo: None,
            retry_at: None,
            segment: None,
            last_transport: [None; 2],
            transport_count: [0; 2],
        }
    }

    fn step(
        &mut self,
        mode: &str,
        link: &Link,
        key: &KeyPair,
        cache: &mut ReplayCache,
    ) -> io::Result<()> {
        let interface = &link.name;
        let id = *key.pk;
        let now = Instant::now();
        expire(&mut self.peers, now, interface);
        self.pending.retain(|p| p.expires > now);
        if mode != "listen" && now >= self.next_hello {
            self.challenge = identity::random()?;
            let jitter = u64::from(identity::random::<1>()?[0]) * 4;
            self.next_hello = now + Duration::from_millis(4000 + jitter);
            self.found.clear();
            self.challenge_until = now + TTL;
            hello(link, id, self.challenge)?;
        }
        let mut buf = [0; 1514];
        let poll_ms = if matches!(mode, "relay" | "send-file" | "receive-file") {
            5
        } else {
            20
        };
        let Some(n) = link.receive(&mut buf, Some(Duration::from_millis(poll_ms)))? else {
            return Ok(());
        };
        let Some(p) = packet::decode(&buf[..n]) else {
            return Ok(());
        };
        if p.src == link.mac || (p.dst != link.mac && p.dst != BROADCAST) {
            return Ok(());
        }
        let now = Instant::now();
        match (mode, p.kind) {
            (_, HELLO) if p.dst == BROADCAST && mode != "discover" => {
                if p.payload[..32] == id
                    || self.pending.len() >= MAX_PENDING
                    || self
                        .last_hello
                        .is_some_and(|t| now.duration_since(t) < RATE)
                {
                    return Ok(());
                }
                self.last_hello = Some(now);
                let transcript = Transcript {
                    initiator_mac: p.src,
                    responder_mac: link.mac,
                    initiator: p.payload[..32].try_into().unwrap(),
                    responder: id,
                    challenge: p.payload[32..].try_into().unwrap(),
                    response: identity::random()?,
                };
                let reply = transcript.reply(key);
                link.send(p.src, &packet::encode(p.src, link.mac, REPLY, &reply))?;
                self.pending.push(Pending {
                    transcript,
                    expires: now + TTL,
                });
            }
            (_, CONFIRM) if p.dst == link.mac && mode != "discover" => {
                if let Some(peer) = take_confirm(&mut self.pending, p.src, p.payload, now) {
                    observe(&mut self.peers, peer, p.src, now, interface);
                }
            }
            (_, REPLY) if p.dst == link.mac && mode != "listen" => {
                if now >= self.challenge_until
                    || p.payload[32..48] != self.challenge
                    || p.payload[..32] == id
                    || self.found.len() >= MAX_PENDING
                    || self
                        .last_reply
                        .is_some_and(|t| now.duration_since(t) < RATE)
                {
                    return Ok(());
                }
                self.last_reply = Some(now);
                let transcript = Transcript {
                    initiator_mac: link.mac,
                    responder_mac: p.src,
                    initiator: id,
                    responder: p.payload[..32].try_into().unwrap(),
                    challenge: self.challenge,
                    response: p.payload[48..64].try_into().unwrap(),
                };
                if self.found.contains(&transcript.responder)
                    || !transcript.verify(REPLY, &p.payload[64..])
                {
                    return Ok(());
                }
                let confirm = transcript.confirm(key);
                link.send(p.src, &packet::encode(p.src, link.mac, CONFIRM, &confirm))?;
                observe(&mut self.peers, transcript.responder, p.src, now, interface);
                self.found.push(transcript.responder);
            }
            (_, network::ECHO_REQUEST | network::ECHO_REPLY)
                if p.dst == link.mac && !matches!(mode, "listen" | "discover") =>
            {
                let bucket = usize::from(p.kind == network::ECHO_REPLY);
                if !self.peers.iter().any(|peer| peer.mac == p.src)
                    || self.last_network[bucket].is_some_and(|t| now.duration_since(t) < RATE)
                {
                    return Ok(());
                }
                self.last_network[bucket] = Some(now);
                let Some(envelope) = Envelope::decode(p.payload, p.kind) else {
                    return Ok(());
                };
                if envelope.source == id || !cache.admit(&envelope, p.kind, now) {
                    return Ok(());
                }
                self.echo = Some((envelope, p.kind, p.src));
            }
            (_, transport::DATA | transport::ACK)
                if p.dst == link.mac
                    && matches!(
                        mode,
                        "relay" | "send" | "receive" | "send-file" | "receive-file"
                    ) =>
            {
                let bucket = usize::from(p.kind == transport::ACK);
                if !self.peers.iter().any(|peer| peer.mac == p.src) {
                    return Ok(());
                }
                if self.last_transport[bucket]
                    .is_none_or(|t| now.duration_since(t) >= TRANSPORT_RATE)
                {
                    self.last_transport[bucket] = Some(now);
                    self.transport_count[bucket] = 0;
                }
                if self.transport_count[bucket] >= 16 {
                    return Ok(());
                }
                self.transport_count[bucket] += 1;
                if let Some(segment) = Segment::decode(p.kind, p.payload) {
                    if segment.source != id {
                        self.segment = Some((segment, p.src));
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }
}

fn link_failure(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(libc::ENETDOWN | libc::ENODEV | libc::ENXIO | libc::ENETUNREACH | libc::ENOLINK)
    )
}

fn handle_link_error(state: &mut State, link: &Link, error: io::Error) -> io::Result<()> {
    if !link_failure(&error) {
        return Err(error);
    }
    if state.retry_at.is_none() {
        eprintln!("Link unavailable on {}: {error}", link.name);
        for peer in &state.peers {
            println!("Lost {} on {}", identity::hex(&peer.id), link.name);
        }
    }
    *state = State::new();
    state.retry_at = Some(Instant::now() + Duration::from_secs(1));
    Ok(())
}

fn transmit(
    state: &mut State,
    link: &Link,
    mac: [u8; 6],
    kind: u8,
    envelope: &Envelope,
) -> io::Result<bool> {
    match send_echo(link, mac, kind, envelope) {
        Ok(()) => Ok(true),
        Err(error) => {
            handle_link_error(state, link, error)?;
            Ok(false)
        }
    }
}

fn direct_route(states: &[State], target: NodeId, now: Instant) -> Option<(usize, [u8; 6])> {
    states.iter().enumerate().find_map(|(index, state)| {
        state
            .peers
            .iter()
            .find(|peer| peer.id == target && now.duration_since(peer.seen) < PEER_TTL)
            .map(|peer| (index, peer.mac))
    })
}

fn next_hops(
    states: &[State],
    target: NodeId,
    ingress: Option<(usize, [u8; 6])>,
    now: Instant,
) -> Vec<(usize, [u8; 6])> {
    let mut candidates = Vec::new();
    let mut identities = Vec::new();
    if let Some((index, mac)) = ingress {
        identities.extend(
            states[index]
                .peers
                .iter()
                .filter(|p| p.mac == mac)
                .map(|p| p.id),
        );
    }
    for (index, state) in states.iter().enumerate() {
        for peer in &state.peers {
            let locator = (index, peer.mac);
            if Some(locator) == ingress || now.duration_since(peer.seen) >= PEER_TTL {
                continue;
            }
            if peer.id == target {
                return vec![locator];
            }
            if candidates.len() < 8 && !identities.contains(&peer.id) {
                candidates.push(locator);
                identities.push(peer.id);
            }
        }
    }
    candidates
}

fn transport_candidates(
    states: &[State],
    target: NodeId,
    now: Instant,
) -> Vec<(crate::path_quality::Hop, bool)> {
    let mut candidates = Vec::with_capacity(8);
    for direct in [true, false] {
        for (index, state) in states.iter().enumerate() {
            for peer in &state.peers {
                if (peer.id == target) == direct
                    && now.duration_since(peer.seen) < PEER_TTL
                    && candidates.len() < 8
                {
                    candidates.push(((index, peer.mac), direct));
                }
            }
        }
    }
    candidates
}

const ROUTE_TTL: Duration = Duration::from_secs(30);
const MAX_ROUTES: usize = 128;

struct Route {
    target: NodeId,
    neighbor: NodeId,
    index: usize,
    mac: [u8; 6],
    expires: Instant,
}

impl Route {
    fn valid(&self, states: &[State], now: Instant) -> bool {
        self.expires > now
            && states[self.index].peers.iter().any(|peer| {
                peer.id == self.neighbor
                    && peer.mac == self.mac
                    && now.duration_since(peer.seen) < PEER_TTL
            })
    }
}

fn remember_route(routes: &mut Vec<Route>, route: Route) {
    routes.retain(|old| old.target != route.target);
    if routes.len() == MAX_ROUTES {
        routes.remove(0);
    }
    routes.push(route);
}

struct Reverse {
    source: NodeId,
    destination: NodeId,
    nonce: [u8; 16],
    index: usize,
    mac: [u8; 6],
    expires: Instant,
    cached: bool,
}

fn send_echo(link: &Link, mac: [u8; 6], kind: u8, envelope: &Envelope) -> io::Result<()> {
    link.send(
        mac,
        &packet::encode(mac, link.mac, kind, &envelope.encode()),
    )
}

struct Transit {
    source: NodeId,
    destination: NodeId,
    transfer: [u8; 16],
    attempt: [u8; 16],
    sequence: u32,
    ingress: (usize, [u8; 6]),
    expires: Instant,
}

impl Transit {
    fn matches(&self, segment: &Segment) -> bool {
        self.source == segment.destination
            && self.destination == segment.source
            && self.transfer == segment.transfer
            && self.attempt == segment.attempt
            && self.sequence == segment.sequence
    }
}

fn transmit_segment(
    state: &mut State,
    link: &Link,
    mac: [u8; 6],
    segment: &Segment,
) -> io::Result<bool> {
    let payload = segment.encode();
    let frame = packet::encode(mac, link.mac, segment.kind, &payload);
    match link.send(mac, &frame) {
        Ok(()) => Ok(true),
        Err(error) if error.raw_os_error() == Some(libc::ENOBUFS) => {
            eprintln!("Transport packet dropped on {}: {error}", link.name);
            Ok(false)
        }
        Err(error) => {
            handle_link_error(state, link, error)?;
            Ok(false)
        }
    }
}

struct Flight {
    segment: Segment,
    sent: Instant,
    timeout: Duration,
    hop: Option<crate::path_quality::Hop>,
    attempts: usize,
    acknowledged: bool,
}

pub fn run(
    mode: &str,
    links: &[Link],
    key: &KeyPair,
    target: Option<NodeId>,
    via: Option<NodeId>,
    data: Option<&[u8]>,
) -> io::Result<()> {
    if target == Some(*key.pk) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "cannot ping local Node ID",
        ));
    }
    if mode == "receive-file" {
        let path = std::str::from_utf8(data.unwrap_or_default()).map_err(io::Error::other)?;
        file_transfer::check_output(std::path::Path::new(path))?;
    }
    let mut states: Vec<_> = links.iter().map(|_| State::new()).collect();
    let deadline = Instant::now() + TTL;
    let discovery_deadline = Instant::now() + Duration::from_secs(10);
    let mut cache = ReplayCache::new();
    let mut probe: Option<Probe> = None;
    let mut reverse: Vec<Reverse> = Vec::with_capacity(128);
    let mut routes: Vec<Route> = Vec::with_capacity(MAX_ROUTES);
    let mut transit: Vec<Transit> = Vec::with_capacity(128);
    let mut flights: Vec<Flight> = Vec::with_capacity(WINDOW);
    let mut paths = crate::path_quality::Paths::default();
    let mut acknowledged_bytes = 0u64;
    let mut retries = 0u64;
    let mut path_changes = 0u64;
    let mut selected_at = None;
    let started = Instant::now();
    let mut last_progress = started;
    let mut last_bytes = 0u64;
    let mut sequence = 0usize;
    let mut window = 1usize;
    let mut successes = 0usize;
    let mut pace_ms = 20u64;
    let mut pace_acks = 0usize;
    let mut recovery_until = started;
    let mut last_loss = None;
    let mut transfer = None;
    let mut send_after = Instant::now();
    let mut assembly: Option<file_transfer::Assembly> = None;
    let mut file_idle = None;
    let mut source = if mode == "send-file" {
        let path = std::str::from_utf8(data.unwrap_or_default()).map_err(io::Error::other)?;
        Some(file_transfer::Source::open(std::path::Path::new(path))?)
    } else {
        None
    };
    let block_count = source.as_ref().map_or(1, file_transfer::Source::count);
    let total_bytes = source.as_ref().map_or(
        data.unwrap_or_default().len() as u64,
        file_transfer::Source::size,
    );
    let mut received: Option<Segment> = None;
    let mut receive_until = None;
    let mut seen_segments = Vec::with_capacity(4096);
    loop {
        if mode == "discover" && Instant::now() >= deadline {
            break;
        }
        let now = Instant::now();
        if receive_until.is_some_and(|until| now >= until) {
            return Ok(());
        }
        if file_idle.is_some_and(|until| now >= until) {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "file receive timeout",
            ));
        }
        for entry in &reverse {
            if entry.cached && entry.expires <= now {
                routes.retain(|route| route.target != entry.destination);
            }
        }
        reverse.retain(|entry| entry.expires > now);
        transit.retain(|entry| entry.expires > now);
        seen_segments.retain(|(_, expires)| *expires > now);
        routes.retain(|route| route.valid(&states, now));
        for index in 0..links.len() {
            let link = &links[index];
            if states[index].retry_at.is_some_and(|at| Instant::now() < at) {
                continue;
            }
            if let Err(error) = states[index].step(mode, link, key, &mut cache) {
                handle_link_error(&mut states[index], link, error)?;
                reverse.retain(|entry| entry.index != index);
                routes.retain(|route| route.index != index);
                continue;
            }
            if states[index].retry_at.take().is_some() {
                eprintln!("Link available on {}", link.name);
            }
            if let Some((mut segment, mac)) = states[index].segment.take() {
                let stamp = (segment.source, segment.attempt, segment.kind);
                if seen_segments.len() < 4096 && !seen_segments.iter().any(|(id, _)| *id == stamp) {
                    seen_segments.push((stamp, Instant::now() + Duration::from_secs(10)));
                    if segment.destination == *key.pk {
                        if mode == "receive-file" && segment.kind == transport::DATA {
                            if let Some(file) = &mut assembly {
                                if !file.accept(&segment)? {
                                    continue;
                                }
                            } else {
                                let path = std::str::from_utf8(data.unwrap_or_default())
                                    .map_err(io::Error::other)?;
                                assembly = file_transfer::Assembly::begin(
                                    std::path::Path::new(path),
                                    &segment,
                                )?;
                            }
                            let Some(file) = &mut assembly else {
                                continue;
                            };
                            if file.complete() {
                                if receive_until.is_none() {
                                    file.publish()?;
                                    println!("Received file: {} bytes", file.size());
                                    receive_until = Some(Instant::now() + Duration::from_secs(12));
                                    file_idle = None;
                                }
                            } else {
                                file_idle = Some(Instant::now() + Duration::from_secs(15));
                            }
                            let resume = file.resume_sequence().to_be_bytes();
                            let payload: &[u8] = if segment.sequence == 0 { &resume } else { b"" };
                            let ack = Segment::new(
                                key,
                                segment.source,
                                segment.transfer,
                                segment.attempt,
                                segment.sequence,
                                transport::ACK,
                                payload,
                            )
                            .ok_or_else(|| io::Error::other("invalid ACK"))?;
                            transmit_segment(&mut states[index], link, mac, &ack)?;
                            continue;
                        }
                        if mode == "receive"
                            && segment.kind == transport::DATA
                            && segment.sequence == 0
                            && !segment.data.starts_with(b"ASTFILE1")
                            && !segment.data.starts_with(b"ASTFILE2")
                        {
                            if let Some(first) = &received {
                                if !segment.same_block(first) {
                                    continue;
                                }
                            } else {
                                println!("Received DATA: {}", identity::hex(&segment.data));
                                receive_until = Some(Instant::now() + Duration::from_secs(12));
                            }
                            let ack = Segment::new(
                                key,
                                segment.source,
                                segment.transfer,
                                segment.attempt,
                                segment.sequence,
                                transport::ACK,
                                b"",
                            )
                            .ok_or_else(|| io::Error::other("invalid ACK"))?;
                            transmit_segment(&mut states[index], link, mac, &ack)?;
                            if received.is_none() {
                                received = Some(segment);
                            }
                            continue;
                        }
                        if matches!(mode, "send" | "send-file") {
                            if let Some(flight) = flights.iter_mut().find(|flight| {
                                !flight.acknowledged && segment.acknowledges(&flight.segment)
                            }) {
                                if mode == "send-file" && flight.segment.sequence == 0 {
                                    let Ok(offset) = <[u8; 4]>::try_from(segment.data.as_slice())
                                    else {
                                        continue;
                                    };
                                    let next = u32::from_be_bytes(offset) as usize;
                                    if next == 0 || next > block_count {
                                        continue;
                                    }
                                    sequence = next;
                                    acknowledged_bytes =
                                        ((next - 1) as u64 * 1024).min(total_bytes);
                                    if next > 1 {
                                        eprintln!("Resuming at {acknowledged_bytes} bytes");
                                    }
                                } else if !segment.data.is_empty() {
                                    continue;
                                }
                                if flight.hop == Some((index, mac)) {
                                    paths.success(
                                        (index, mac),
                                        flight.sent.elapsed(),
                                        flight.segment.data.len(),
                                    );
                                }
                                flight.acknowledged = true;
                                if mode == "send" || flight.segment.sequence != 0 {
                                    acknowledged_bytes += flight.segment.data.len() as u64;
                                }
                                if Instant::now() >= recovery_until {
                                    successes += 1;
                                }
                                if mode == "send-file"
                                    && flight.attempts == 1
                                    && Instant::now() >= recovery_until
                                {
                                    pace_acks += 1;
                                    if pace_acks >= 32 {
                                        pace_ms = pace_ms.saturating_sub(1).max(8);
                                        pace_acks = 0;
                                    }
                                }
                                if successes >= window && Instant::now() >= recovery_until {
                                    window = (window + 1).min(WINDOW);
                                    successes = 0;
                                }
                                while flights.first().is_some_and(|f| f.acknowledged) {
                                    flights.remove(0);
                                }
                                if sequence == block_count && flights.is_empty() {
                                    if mode == "send-file" {
                                        paths.report();
                                        let elapsed = started.elapsed().as_secs_f64();
                                        let rate = total_bytes as f64 / elapsed.max(0.001) / 1024.0;
                                        eprintln!(
                                            "Transfer: {elapsed:.2}s | {rate:.1} KiB/s | retries {retries} | path changes {path_changes}"
                                        );
                                    }
                                    println!("Delivered {} bytes (authenticated ACK)", total_bytes);
                                    return Ok(());
                                }
                            }
                        }
                    } else if mode == "relay" && segment.advance() {
                        if segment.kind == transport::DATA && transit.len() < 128 {
                            let hops = next_hops(
                                &states,
                                segment.destination,
                                Some((index, mac)),
                                Instant::now(),
                            );
                            let mut forwarded = false;
                            for (out, next) in hops {
                                forwarded |= transmit_segment(
                                    &mut states[out],
                                    &links[out],
                                    next,
                                    &segment,
                                )?;
                            }
                            if forwarded {
                                transit.push(Transit {
                                    source: segment.source,
                                    destination: segment.destination,
                                    transfer: segment.transfer,
                                    attempt: segment.attempt,
                                    sequence: segment.sequence,
                                    ingress: (index, mac),
                                    expires: Instant::now() + TTL,
                                });
                            }
                        } else if segment.kind == transport::ACK {
                            if let Some(i) = transit.iter().position(|t| t.matches(&segment)) {
                                let entry = transit.swap_remove(i);
                                let (out, next) = entry.ingress;
                                if (out, next) != (index, mac)
                                    && states[out].peers.iter().any(|peer| peer.mac == next)
                                {
                                    transmit_segment(
                                        &mut states[out],
                                        &links[out],
                                        next,
                                        &segment,
                                    )?;
                                }
                            }
                        }
                    }
                }
            }
            let Some((mut envelope, kind, mac)) = states[index].echo.take() else {
                continue;
            };
            if envelope.destination == *key.pk {
                if kind == network::ECHO_REQUEST {
                    let reply =
                        Envelope::new(key, envelope.source, envelope.nonce, network::ECHO_REPLY);
                    transmit(&mut states[index], link, mac, network::ECHO_REPLY, &reply)?;
                } else if probe.as_ref().is_some_and(|p| p.matches(&envelope)) {
                    println!(
                        "Reply from {} on {}: {:.3} ms (authenticated)",
                        identity::hex(&envelope.source),
                        link.name,
                        probe.as_ref().unwrap().sent.elapsed().as_secs_f64() * 1000.0
                    );
                    return Ok(());
                }
                continue;
            }
            if mode != "relay" || !envelope.advance() {
                continue;
            }
            if kind == network::ECHO_REQUEST {
                if reverse.len() >= 128 {
                    continue;
                }
                let now = Instant::now();
                let ingress = Some((index, mac));
                let hint = routes.iter().find(|route| {
                    route.target == envelope.destination
                        && route.valid(&states, now)
                        && Some((route.index, route.mac)) != ingress
                });
                let mut cached = false;
                let hops = if let Some(hint) = hint {
                    if direct_route(&states, envelope.destination, now).is_none() {
                        cached = true;
                        vec![(hint.index, hint.mac)]
                    } else {
                        next_hops(&states, envelope.destination, ingress, now)
                    }
                } else {
                    next_hops(&states, envelope.destination, ingress, now)
                };
                if cached {
                    println!("Cached route to {}", identity::hex(&envelope.destination));
                }
                if hops.is_empty() {
                    continue;
                }
                let mut forwarded = false;
                for (out, next) in hops {
                    forwarded |= transmit(&mut states[out], &links[out], next, kind, &envelope)?;
                }
                if !forwarded {
                    routes.retain(|route| route.target != envelope.destination);
                    continue;
                }
                reverse.push(Reverse {
                    source: envelope.source,
                    destination: envelope.destination,
                    nonce: envelope.nonce,
                    index,
                    mac,
                    expires: Instant::now() + TTL,
                    cached,
                });
            } else if let Some(entry) = reverse.iter().position(|entry| {
                entry.source == envelope.destination
                    && entry.destination == envelope.source
                    && entry.nonce == envelope.nonce
            }) {
                let entry = reverse.swap_remove(entry);
                if let Some(peer) = states[index].peers.iter().find(|peer| peer.mac == mac) {
                    remember_route(
                        &mut routes,
                        Route {
                            target: envelope.source,
                            neighbor: peer.id,
                            index,
                            mac,
                            expires: Instant::now() + ROUTE_TTL,
                        },
                    );
                }
                if (entry.index, entry.mac) != (index, mac)
                    && states[entry.index]
                        .peers
                        .iter()
                        .any(|peer| peer.mac == entry.mac)
                {
                    transmit(
                        &mut states[entry.index],
                        &links[entry.index],
                        entry.mac,
                        kind,
                        &envelope,
                    )?;
                }
            }
        }
        if states.iter().all(|state| state.retry_at.is_some()) {
            std::thread::sleep(Duration::from_millis(20));
        }
        if matches!(mode, "send" | "send-file") {
            let now = Instant::now();
            if mode == "send-file" && now.duration_since(last_progress).as_secs() >= 1 {
                let rate = (acknowledged_bytes - last_bytes) as f64
                    / now.duration_since(last_progress).as_secs_f64()
                    / 1024.0;
                eprintln!(
                    "Progress: {acknowledged_bytes}/{total_bytes} bytes | {rate:.1} KiB/s | window {window} | pace {pace_ms}ms | retries {retries} | path changes {path_changes}"
                );
                last_progress = now;
                last_bytes = acknowledged_bytes;
            }
            if now < send_after {
                continue;
            }
            let Some(target) = target else {
                return Err(io::Error::other("missing destination"));
            };
            let retry = flights.iter().position(|flight| {
                let timeout = if sequence == block_count {
                    TTL
                } else {
                    flight.timeout
                };
                !flight.acknowledged && now.duration_since(flight.sent) >= timeout
            });
            let (number, attempts, payload) = if let Some(i) = retry {
                let flight = &flights[i];
                if flight.attempts >= 3 {
                    return Err(io::Error::new(io::ErrorKind::TimedOut, "DATA ACK timeout"));
                }
                if let Some(hop) = flight.hop {
                    paths.failure(hop);
                }
                if last_loss.is_none_or(|at| now.duration_since(at) >= Duration::from_secs(1)) {
                    window = (window / 2).max(1);
                    pace_ms = (pace_ms * 2).min(120);
                    successes = 0;
                    last_loss = Some(now);
                }
                pace_acks = 0;
                recovery_until = now + Duration::from_secs(1);
                retries += 1;
                println!("Retry DATA (attempt {})", flight.attempts + 1);
                (
                    flight.segment.sequence as usize,
                    flight.attempts,
                    flight.segment.data.clone(),
                )
            } else {
                if sequence >= block_count
                    || flights.len() >= window
                    || (sequence == 1 && !flights.is_empty())
                {
                    continue;
                }
                let payload = if let Some(file) = &mut source {
                    file.block(sequence)?
                } else {
                    data.unwrap_or_default().to_vec()
                };
                (sequence, 0, payload)
            };
            let mut candidates = transport_candidates(&states, target, now);
            if now < discovery_deadline
                && number == 0
                && attempts == 0
                && !candidates.iter().any(|(_, direct)| *direct)
            {
                candidates.clear();
            }
            let occupied: Vec<_> = candidates
                .iter()
                .map(|(hop, _)| {
                    let count = flights
                        .iter()
                        .filter(|f| !f.acknowledged && f.hop == Some(*hop))
                        .count();
                    (*hop, count)
                })
                .collect();
            let hop = paths.choose(&candidates, number, attempts == 0, &occupied);
            let hops = if attempts >= 2
                || (number == 0 && hop.is_some() && !candidates.iter().any(|(_, direct)| *direct))
            {
                candidates.iter().map(|(hop, _)| *hop).collect()
            } else {
                hop.into_iter().collect::<Vec<_>>()
            };
            if hops.is_empty() {
                if now >= discovery_deadline {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "no authenticated next hop",
                    ));
                }
                continue;
            }
            let transfer_id = match transfer {
                Some(id) => id,
                None => {
                    let id = identity::random()?;
                    transfer = Some(id);
                    id
                }
            };
            let segment = Segment::new(
                key,
                target,
                transfer_id,
                identity::random()?,
                number as u32,
                transport::DATA,
                &payload,
            )
            .ok_or_else(|| io::Error::other("invalid DATA"))?;
            let selected = if hops.len() == 1 { Some(hops[0]) } else { None };
            if selected != selected_at {
                path_changes += 1;
                if mode == "send" {
                    if let Some((out, next)) = selected {
                        eprintln!("Transport path: {} via {:02x?}", links[out].name, next);
                    }
                }
                selected_at = selected;
            }
            let sent = Instant::now();
            for (out, next) in hops {
                transmit_segment(&mut states[out], &links[out], next, &segment)?;
            }
            let timeout = if mode == "send-file" && attempts == 0 {
                paths.timeout(selected)
            } else {
                TTL
            };
            let flight = Flight {
                segment,
                sent,
                timeout,
                hop: selected,
                attempts: attempts + 1,
                acknowledged: false,
            };
            if let Some(i) = retry {
                flights[i] = flight;
            } else {
                flights.push(flight);
                sequence += 1;
            }
            send_after = Instant::now() + Duration::from_millis(pace_ms);
            continue;
        }
        if let Some(target) = target {
            if let Some(request) = &probe {
                if request.sent.elapsed() >= TTL {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "echo reply timeout",
                    ));
                }
            } else {
                let now = Instant::now();
                let mut hops = Vec::new();
                if let Some(route) = direct_route(&states, via.unwrap_or(target), now) {
                    hops.push(route);
                } else if via.is_none() && now >= discovery_deadline {
                    hops = next_hops(&states, target, None, now);
                }
                if hops.is_empty() {
                    if now >= discovery_deadline {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "no authenticated next hop",
                        ));
                    }
                    continue;
                }
                let nonce = identity::random()?;
                let envelope = Envelope::new(key, target, nonce, network::ECHO_REQUEST);
                let sent = Instant::now();
                let mut sent_any = false;
                for (index, mac) in hops {
                    sent_any |= transmit(
                        &mut states[index],
                        &links[index],
                        mac,
                        network::ECHO_REQUEST,
                        &envelope,
                    )?;
                }
                if !sent_any {
                    continue;
                }
                probe = Some(Probe {
                    target,
                    nonce,
                    sent,
                });
            }
        }
    }
    if states.iter().any(|state| !state.found.is_empty()) {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "no authenticated ASTNet reply",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_compact::Seed;

    #[test]
    fn bounded_next_hops() {
        let now = Instant::now();
        let mut states = [State::new(), State::new()];
        observe(&mut states[0].peers, [1; 32], [2; 6], now, "test");
        observe(&mut states[1].peers, [2; 32], [4; 6], now, "test");
        assert_eq!(
            next_hops(&states, [3; 32], Some((0, [2; 6])), now),
            vec![(1, [4; 6])]
        );
        assert_eq!(next_hops(&states, [2; 32], None, now), vec![(1, [4; 6])]);
        assert!(next_hops(&states, [3; 32], None, now + PEER_TTL).is_empty());
    }

    #[test]
    fn direct_route_selection() {
        let now = Instant::now();
        let mut states = [State::new(), State::new()];
        observe(&mut states[1].peers, [1; 32], [2; 6], now, "test");
        assert_eq!(direct_route(&states, [1; 32], now), Some((1, [2; 6])));
        assert_eq!(direct_route(&states, [3; 32], now), None);
        assert_eq!(direct_route(&states, [1; 32], now + PEER_TTL), None);
    }

    #[test]
    fn peer_lifetime_and_capacity() {
        let now = Instant::now();
        let mut peers = Vec::new();
        observe(&mut peers, [1; 32], [2; 6], now, "test");
        observe(&mut peers, [1; 32], [4; 6], now + TTL, "test");
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].mac, [4; 6]);
        expire(&mut peers, now + PEER_TTL, "test");
        assert_eq!(peers.len(), 1);
        expire(&mut peers, now + PEER_TTL + TTL, "test");
        assert!(peers.is_empty());
        for i in 0..=MAX_PEERS {
            observe(&mut peers, [i as u8; 32], [2; 6], now, "test");
        }
        assert_eq!(peers.len(), MAX_PEERS);
    }

    #[test]
    fn signatures_and_replay() {
        let a = KeyPair::from_seed(Seed::new([1; 32]));
        let b = KeyPair::from_seed(Seed::new([2; 32]));
        let mut t = Transcript {
            initiator_mac: [2; 6],
            responder_mac: [4; 6],
            initiator: *a.pk,
            responder: *b.pk,
            challenge: [3; 16],
            response: [4; 16],
        };
        let reply = t.reply(&b);
        assert!(t.verify(REPLY, &reply[64..]));
        let confirm = t.confirm(&a);
        assert!(t.verify(CONFIRM, &confirm[16..]));
        assert!(!t.verify(REPLY, &confirm[16..]));
        t.challenge[0] ^= 1;
        assert!(!t.verify(REPLY, &reply[64..]));
        assert!(!t.verify(CONFIRM, &confirm[16..]));
        t.challenge[0] ^= 1;
        let now = Instant::now();
        let mut pending = vec![Pending {
            transcript: t,
            expires: now + TTL,
        }];
        assert!(take_confirm(&mut pending, [4; 6], &confirm, now).is_none());
        assert_eq!(
            take_confirm(&mut pending, [2; 6], &confirm, now),
            Some(*a.pk)
        );
        assert!(take_confirm(&mut pending, [2; 6], &confirm, now).is_none());
    }
}
