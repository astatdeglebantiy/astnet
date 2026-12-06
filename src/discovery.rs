// SPDX-License-Identifier: MPL-2.0
#![forbid(unsafe_code)]

use crate::{
    identity,
    link::Link,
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

fn expire(peers: &mut Vec<Peer>, now: Instant) {
    peers.retain(|p| {
        if now.duration_since(p.seen) >= PEER_TTL {
            println!("Lost {}", identity::hex(&p.id));
            false
        } else {
            true
        }
    });
}

fn observe(peers: &mut Vec<Peer>, id: [u8; 32], mac: [u8; 6], now: Instant) {
    if let Some(peer) = peers.iter_mut().find(|p| p.id == id) {
        if peer.mac != mac {
            println!("Moved {} via {:02x?}", identity::hex(&id), mac);
        }
        peer.mac = mac;
        peer.seen = now;
    } else if peers.len() < MAX_PEERS {
        peers.push(Peer { id, mac, seen: now });
        println!("Authenticated {} via {:02x?}", identity::hex(&id), mac);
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

pub fn run(mode: &str, link: &Link, key: &KeyPair) -> io::Result<()> {
    let mut buf = [0; 1514];
    let mut challenge = [0; 16];
    let id = *key.pk;
    let mut pending = Vec::with_capacity(MAX_PENDING);
    let mut found = Vec::with_capacity(MAX_PENDING);
    let mut peers = Vec::with_capacity(MAX_PEERS);
    let mut last_hello: Option<Instant> = None;
    let mut last_reply: Option<Instant> = None;
    let mut challenge_until = Instant::now();
    let mut next_hello = Instant::now();
    let deadline = Instant::now() + TTL;
    loop {
        let now = Instant::now();
        if mode == "discover" && now >= deadline {
            break;
        }
        if mode != "listen" && now >= next_hello {
            challenge = identity::random()?;
            hello(link, id, challenge)?;
            challenge_until = now + TTL;
            let jitter = u64::from(identity::random::<1>()?[0]) * 4;
            next_hello = now + Duration::from_millis(4000 + jitter);
            found.clear();
        }
        expire(&mut peers, now);
        pending.retain(|p: &Pending| p.expires > now);
        let timeout = Duration::from_millis(200);
        let Some(n) = link.receive(&mut buf, Some(timeout))? else {
            continue;
        };
        let Some(p) = packet::decode(&buf[..n]) else {
            continue;
        };
        if p.src == link.mac || (p.dst != link.mac && p.dst != BROADCAST) {
            continue;
        }
        let now = Instant::now();
        match (mode, p.kind) {
            ("listen" | "run", HELLO) if p.dst == BROADCAST => {
                if p.payload[..32] == id
                    || pending.len() >= MAX_PENDING
                    || last_hello.is_some_and(|t| now.duration_since(t) < RATE)
                {
                    continue;
                }
                last_hello = Some(now);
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
                pending.push(Pending {
                    transcript,
                    expires: now + TTL,
                });
            }
            ("listen" | "run", CONFIRM) if p.dst == link.mac => {
                if let Some(peer) = take_confirm(&mut pending, p.src, p.payload, now) {
                    observe(&mut peers, peer, p.src, now);
                }
            }
            ("discover" | "run", REPLY) if p.dst == link.mac => {
                if now >= challenge_until
                    || p.payload[32..48] != challenge
                    || p.payload[..32] == id
                    || found.len() >= MAX_PENDING
                    || last_reply.is_some_and(|t| now.duration_since(t) < RATE)
                {
                    continue;
                }
                last_reply = Some(now);
                let transcript = Transcript {
                    initiator_mac: link.mac,
                    responder_mac: p.src,
                    initiator: id,
                    responder: p.payload[..32].try_into().unwrap(),
                    challenge,
                    response: p.payload[48..64].try_into().unwrap(),
                };
                if found.contains(&transcript.responder)
                    || !transcript.verify(REPLY, &p.payload[64..])
                {
                    continue;
                }
                let confirm = transcript.confirm(key);
                link.send(p.src, &packet::encode(p.src, link.mac, CONFIRM, &confirm))?;
                observe(&mut peers, transcript.responder, p.src, now);
                found.push(transcript.responder);
            }
            _ => {}
        }
    }
    if found.is_empty() {
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "no authenticated ASTNet reply",
        ))
    } else {
        Ok(())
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
        observe(&mut peers, [1; 32], [2; 6], now);
        observe(&mut peers, [1; 32], [4; 6], now + TTL);
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].mac, [4; 6]);
        expire(&mut peers, now + PEER_TTL);
        assert_eq!(peers.len(), 1);
        expire(&mut peers, now + PEER_TTL + TTL);
        assert!(peers.is_empty());
        for i in 0..=MAX_PEERS {
            observe(&mut peers, [i as u8; 32], [2; 6], now);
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
