// SPDX-License-Identifier: MPL-2.0

use ed25519_compact::{KeyPair, PublicKey, Signature};

pub const DATA: u8 = 6;
pub const ACK: u8 = 7;
pub const MAX_DATA: usize = 1024;
pub const HEADER: usize = 168;
pub const MAX_HOPS: u8 = 8;
const DOMAIN: &[u8; 8] = b"ASTTRN01";

pub type NodeId = [u8; 32];

#[derive(Debug, PartialEq, Eq)]
pub struct Segment {
    pub source: NodeId,
    pub destination: NodeId,
    pub transfer: [u8; 16],
    pub attempt: [u8; 16],
    pub sequence: u32,
    pub limit: u8,
    pub remaining: u8,
    pub kind: u8,
    pub data: Vec<u8>,
    signature: [u8; 64],
}

impl Segment {
    pub fn new(
        key: &KeyPair,
        destination: NodeId,
        transfer: [u8; 16],
        attempt: [u8; 16],
        sequence: u32,
        kind: u8,
        data: &[u8],
    ) -> Option<Self> {
        if data.len() > MAX_DATA {
            return None;
        }
        let mut segment = Self {
            source: *key.pk,
            destination,
            transfer,
            attempt,
            sequence,
            limit: MAX_HOPS,
            remaining: MAX_HOPS,
            kind,
            data: data.to_vec(),
            signature: [0; 64],
        };
        if !segment.valid() {
            return None;
        }
        segment.signature = *key.sk.sign(segment.transcript(), None);
        Some(segment)
    }

    fn valid(&self) -> bool {
        self.source != self.destination
            && self.destination != [0; 32]
            && self.transfer != [0; 16]
            && self.attempt != [0; 16]
            && self.remaining > 0
            && self.remaining <= self.limit
            && self.limit <= MAX_HOPS
            && match self.kind {
                DATA => !self.data.is_empty() && self.data.len() <= MAX_DATA,
                ACK => self.data.is_empty() || (self.sequence == 0 && self.data.len() == 4),
                _ => false,
            }
    }

    fn transcript(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(112 + self.data.len());
        bytes.extend_from_slice(DOMAIN);
        bytes.push(self.kind);
        bytes.push(self.limit);
        bytes.extend_from_slice(&self.source);
        bytes.extend_from_slice(&self.destination);
        bytes.extend_from_slice(&self.transfer);
        bytes.extend_from_slice(&self.attempt);
        bytes.extend_from_slice(&self.sequence.to_be_bytes());
        bytes.extend_from_slice(&(self.data.len() as u16).to_be_bytes());
        bytes.extend_from_slice(&self.data);
        bytes
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(HEADER + self.data.len());
        bytes.push(self.limit);
        bytes.push(self.remaining);
        bytes.extend_from_slice(&self.source);
        bytes.extend_from_slice(&self.destination);
        bytes.extend_from_slice(&self.transfer);
        bytes.extend_from_slice(&self.attempt);
        bytes.extend_from_slice(&self.sequence.to_be_bytes());
        bytes.extend_from_slice(&(self.data.len() as u16).to_be_bytes());
        bytes.extend_from_slice(&self.signature);
        bytes.extend_from_slice(&self.data);
        bytes
    }

    pub fn decode(kind: u8, bytes: &[u8]) -> Option<Self> {
        if bytes.len() < HEADER || bytes.len() > HEADER + MAX_DATA {
            return None;
        }
        let len = u16::from_be_bytes(bytes[102..104].try_into().ok()?) as usize;
        if bytes.len() != HEADER + len {
            return None;
        }
        let segment = Self {
            limit: bytes[0],
            remaining: bytes[1],
            source: bytes[2..34].try_into().ok()?,
            destination: bytes[34..66].try_into().ok()?,
            transfer: bytes[66..82].try_into().ok()?,
            attempt: bytes[82..98].try_into().ok()?,
            sequence: u32::from_be_bytes(bytes[98..102].try_into().ok()?),
            kind,
            signature: bytes[104..168].try_into().ok()?,
            data: bytes[HEADER..].to_vec(),
        };
        if !segment.valid() {
            return None;
        }
        let pk = PublicKey::from_slice(&segment.source).ok()?;
        let sig = Signature::from_slice(&segment.signature).ok()?;
        pk.verify(segment.transcript(), &sig).ok()?;
        Some(segment)
    }

    pub fn advance(&mut self) -> bool {
        if self.remaining <= 1 {
            return false;
        }
        self.remaining -= 1;
        true
    }

    pub fn same_block(&self, other: &Self) -> bool {
        self.kind == DATA
            && other.kind == DATA
            && self.source == other.source
            && self.destination == other.destination
            && self.transfer == other.transfer
            && self.sequence == other.sequence
            && self.data == other.data
    }

    pub fn acknowledges(&self, request: &Self) -> bool {
        self.kind == ACK
            && request.kind == DATA
            && self.source == request.destination
            && self.destination == request.source
            && self.transfer == request.transfer
            && self.attempt == request.attempt
            && self.sequence == request.sequence
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_compact::Seed;

    #[test]
    fn data_and_ack() {
        let a = KeyPair::from_seed(Seed::new([1; 32]));
        let b = KeyPair::from_seed(Seed::new([2; 32]));
        let transfer = [3; 16];
        let attempt = [4; 16];
        let mut data = Segment::new(&a, *b.pk, transfer, attempt, 0, DATA, b"hello").unwrap();
        let decoded = Segment::decode(DATA, &data.encode()).unwrap();
        assert_eq!(decoded, data);
        let ack = Segment::new(&b, *a.pk, transfer, attempt, 0, ACK, b"").unwrap();
        assert!(ack.acknowledges(&data));
        let wrong = Segment::new(&b, *a.pk, transfer, [5; 16], 0, ACK, b"").unwrap();
        assert!(!wrong.acknowledges(&data));
        let retry = Segment::new(&a, *b.pk, transfer, [5; 16], 0, DATA, b"hello").unwrap();
        assert!(retry.same_block(&data));
        assert!(wrong.acknowledges(&retry));
        let changed = Segment::new(&a, *b.pk, transfer, [5; 16], 0, DATA, b"other").unwrap();
        assert!(!changed.same_block(&data));
        assert!(data.advance());
        assert!(Segment::decode(DATA, &data.encode()).is_some());
        assert!(Segment::decode(ACK, &data.encode()).is_none());
        let mut bad = data.encode();
        bad[HEADER] ^= 1;
        assert!(Segment::decode(DATA, &bad).is_none());
    }

    #[test]
    fn bounded_payload() {
        let a = KeyPair::from_seed(Seed::new([1; 32]));
        let b = KeyPair::from_seed(Seed::new([2; 32]));
        let transfer = [3; 16];
        let attempt = [4; 16];
        assert!(Segment::new(&a, *b.pk, transfer, attempt, 0, DATA, b"").is_none());
        let bytes = [0; MAX_DATA + 1];
        assert!(Segment::new(&a, *b.pk, transfer, attempt, 0, DATA, &bytes).is_none());
        assert!(Segment::new(&a, *b.pk, transfer, attempt, 0, ACK, b"x").is_none());
        let data = Segment::new(&a, *b.pk, transfer, attempt, 0, DATA, b"x").unwrap();
        let encoded = data.encode();
        for len in 0..encoded.len() {
            assert!(Segment::decode(DATA, &encoded[..len]).is_none());
        }
    }
}
