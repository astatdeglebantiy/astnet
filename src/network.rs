// SPDX-License-Identifier: MPL-2.0
#![forbid(unsafe_code)]

use ed25519_compact::{KeyPair, PublicKey, Signature};
use std::{
    io,
    time::{Duration, Instant},
};

pub const ECHO_REQUEST: u8 = 4;
pub const ECHO_REPLY: u8 = 5;
pub const LEN: usize = 146;
pub const MAX_HOPS: u8 = 8;
const DOMAIN: &[u8; 8] = b"ASTNET02";
const CACHE_LIMIT: usize = 256;
const CACHE_TTL: Duration = Duration::from_secs(60);

pub type NodeId = [u8; 32];

pub fn parse_id(text: &str) -> io::Result<NodeId> {
    let invalid = || io::Error::new(io::ErrorKind::InvalidInput, "expected 64 hex digits");
    if text.len() != 64 || !text.is_ascii() {
        return Err(invalid());
    }
    let mut id = [0; 32];
    for (i, byte) in id.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).map_err(|_| invalid())?;
    }
    if id == [0; 32] {
        return Err(invalid());
    }
    Ok(id)
}

pub struct Envelope {
    pub source: NodeId,
    pub destination: NodeId,
    pub nonce: [u8; 16],
    pub limit: u8,
    pub remaining: u8,
    pub signature: [u8; 64],
}

impl Envelope {
    fn transcript(&self, kind: u8) -> [u8; 90] {
        let mut out = [0; 90];
        out[..8].copy_from_slice(DOMAIN);
        out[8] = kind;
        out[9] = self.limit;
        out[10..42].copy_from_slice(&self.source);
        out[42..74].copy_from_slice(&self.destination);
        out[74..].copy_from_slice(&self.nonce);
        out
    }

    pub fn new(key: &KeyPair, destination: NodeId, nonce: [u8; 16], kind: u8) -> Self {
        let mut packet = Self {
            source: *key.pk,
            destination,
            nonce,
            limit: MAX_HOPS,
            remaining: MAX_HOPS,
            signature: [0; 64],
        };
        packet.signature = *key.sk.sign(packet.transcript(kind), None);
        packet
    }

    pub fn encode(&self) -> [u8; LEN] {
        let mut out = [0; LEN];
        out[0] = self.limit;
        out[1] = self.remaining;
        out[2..34].copy_from_slice(&self.source);
        out[34..66].copy_from_slice(&self.destination);
        out[66..82].copy_from_slice(&self.nonce);
        out[82..].copy_from_slice(&self.signature);
        out
    }

    pub fn decode(payload: &[u8], kind: u8) -> Option<Self> {
        if payload.len() != LEN || !matches!(kind, ECHO_REQUEST | ECHO_REPLY) {
            return None;
        }
        let packet = Self {
            limit: payload[0],
            remaining: payload[1],
            source: payload[2..34].try_into().ok()?,
            destination: payload[34..66].try_into().ok()?,
            nonce: payload[66..82].try_into().ok()?,
            signature: payload[82..].try_into().ok()?,
        };
        if packet.limit == 0
            || packet.limit > MAX_HOPS
            || packet.remaining == 0
            || packet.remaining > packet.limit
            || packet.source == packet.destination
        {
            return None;
        }
        let pk = PublicKey::from_slice(&packet.source).ok()?;
        let sig = Signature::from_slice(&packet.signature).ok()?;
        pk.verify(packet.transcript(kind), &sig).ok()?;
        Some(packet)
    }

    #[cfg(test)]
    fn advance(&mut self) -> bool {
        if self.remaining <= 1 {
            return false;
        }
        self.remaining -= 1;
        true
    }
}

struct Seen {
    source: NodeId,
    nonce: [u8; 16],
    kind: u8,
    expires: Instant,
}

pub struct ReplayCache {
    entries: Vec<Seen>,
}

impl ReplayCache {
    pub fn new() -> Self {
        Self {
            entries: Vec::with_capacity(CACHE_LIMIT),
        }
    }

    pub fn admit(&mut self, packet: &Envelope, kind: u8, now: Instant) -> bool {
        self.entries.retain(|entry| entry.expires > now);
        if self.entries.len() >= CACHE_LIMIT
            || self.entries.iter().any(|entry| {
                entry.source == packet.source && entry.nonce == packet.nonce && entry.kind == kind
            })
        {
            return false;
        }
        self.entries.push(Seen {
            source: packet.source,
            nonce: packet.nonce,
            kind,
            expires: now + CACHE_TTL,
        });
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_compact::Seed;

    #[test]
    fn node_id_parsing() {
        assert_eq!(parse_id(&"ab".repeat(32)).unwrap(), [0xab; 32]);
        assert!(parse_id(&"00".repeat(32)).is_err());
        assert!(parse_id(&"gg".repeat(32)).is_err());
        assert!(parse_id(&"é".repeat(32)).is_err());
        assert!(parse_id("ab").is_err());
    }

    #[test]
    fn signed_echo_and_replay() {
        let a = KeyPair::from_seed(Seed::new([1; 32]));
        let b = KeyPair::from_seed(Seed::new([2; 32]));
        let mut p = Envelope::new(&a, *b.pk, [3; 16], ECHO_REQUEST);
        assert!(Envelope::decode(&p.encode(), ECHO_REQUEST).is_some());
        assert!(Envelope::decode(&p.encode(), ECHO_REPLY).is_none());
        for index in [0, 2, 34, 66, 82] {
            let mut bad = p.encode();
            bad[index] ^= 1;
            assert!(Envelope::decode(&bad, ECHO_REQUEST).is_none());
        }
        let now = Instant::now();
        let mut cache = ReplayCache::new();
        assert!(cache.admit(&p, ECHO_REQUEST, now));
        assert!(!cache.admit(&p, ECHO_REQUEST, now));
        for _ in 1..MAX_HOPS {
            assert!(p.advance());
            assert!(Envelope::decode(&p.encode(), ECHO_REQUEST).is_some());
        }
        assert!(!p.advance());
        assert!(cache.admit(&p, ECHO_REQUEST, now + CACHE_TTL));
    }

    #[test]
    fn cache_capacity() {
        let a = KeyPair::from_seed(Seed::new([1; 32]));
        let mut p = Envelope::new(&a, [2; 32], [0; 16], ECHO_REQUEST);
        let now = Instant::now();
        let mut cache = ReplayCache::new();
        for i in 0..CACHE_LIMIT {
            p.nonce[..8].copy_from_slice(&(i as u64).to_be_bytes());
            assert!(cache.admit(&p, ECHO_REQUEST, now));
        }
        p.nonce = [255; 16];
        assert!(!cache.admit(&p, ECHO_REQUEST, now));
    }
}
