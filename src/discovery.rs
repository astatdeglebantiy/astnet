// SPDX-License-Identifier: MPL-2.0
#![forbid(unsafe_code)]

use crate::{
    identity,
    link::Link,
    network::{self, Envelope, ReplayCache},
    packet::{self, BROADCAST, CONFIRM, CONFIRM_LEN, HELLO, HELLO_LEN, REPLY, REPLY_LEN},
};
use ed25519_compact::{KeyPair, PublicKey, Signature};
use std::{
    io,
    time::{Duration, Instant},
};

const TTL: Duration = Duration::from_secs(3);
const RATE: Duration = Duration::from_millis(100);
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

struct State {
    challenge: [u8; 16],
    pending: Vec<Pending>,
    found: Vec<[u8; 32]>,
    peers: Vec<Peer>,
    last_hello: Option<Instant>,
    last_reply: Option<Instant>,
    challenge_until: Instant,
    next_hello: Instant,
    last_network: Option<Instant>,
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
            last_network: None,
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
        let Some(n) = link.receive(&mut buf, Some(Duration::from_millis(20)))? else {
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
            ("listen" | "run", HELLO) if p.dst == BROADCAST => {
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
            ("listen" | "run", CONFIRM) if p.dst == link.mac => {
                if let Some(peer) = take_confirm(&mut self.pending, p.src, p.payload, now) {
                    observe(&mut self.peers, peer, p.src, now, interface);
                }
            }
            ("discover" | "run", REPLY) if p.dst == link.mac => {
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
            ("run", network::ECHO_REQUEST | network::ECHO_REPLY) if p.dst == link.mac => {
                if !self.peers.iter().any(|peer| peer.mac == p.src)
                    || self
                        .last_network
                        .is_some_and(|t| now.duration_since(t) < RATE)
                {
                    return Ok(());
                }
                self.last_network = Some(now);
                let Some(envelope) = Envelope::decode(p.payload, p.kind) else {
                    return Ok(());
                };
                if envelope.destination != id
                    || envelope.remaining != envelope.limit
                    || !self.peers.iter().any(|peer| {
                        peer.id == envelope.source && peer.mac == p.src
                    })
                    || !cache.admit(&envelope, p.kind, now)
                {
                    return Ok(());
                }
                if p.kind == network::ECHO_REQUEST {
                    let reply = Envelope::new(
                        key,
                        envelope.source,
                        envelope.nonce,
                        network::ECHO_REPLY,
                    );
                    link.send(
                        p.src,
                        &packet::encode(p.src, link.mac, network::ECHO_REPLY, &reply.encode()),
                    )?;
                }
            }
            _ => {}
        }
        Ok(())
    }
}

pub fn run(mode: &str, links: &[Link], key: &KeyPair) -> io::Result<()> {
    let mut states: Vec<_> = links.iter().map(|_| State::new()).collect();
    let deadline = Instant::now() + TTL;
    let mut cache = ReplayCache::new();
    loop {
        if mode == "discover" && Instant::now() >= deadline {
            break;
        }
        for (link, state) in links.iter().zip(&mut states) {
            state.step(mode, link, key, &mut cache)?;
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
