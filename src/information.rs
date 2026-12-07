// SPDX-License-Identifier: MPL-2.0

use ed25519_compact::{KeyPair, PublicKey, Signature, sha512::Hash};

pub const MAX_PAYLOAD: usize = 64 * 1024;
pub const HEADER: usize = 196;
const MAGIC: &[u8; 8] = b"ASTOBJ01";

pub type ObjectId = [u8; 64];

#[derive(Debug, PartialEq, Eq)]
pub struct Object {
    publisher: [u8; 32],
    series: [u8; 16],
    version: u64,
    previous: ObjectId,
    payload: Vec<u8>,
    signature: [u8; 64],
}

impl Object {
    pub fn new(
        key: &KeyPair,
        series: [u8; 16],
        version: u64,
        previous: ObjectId,
        payload: &[u8],
    ) -> Option<Self> {
        if payload.len() > MAX_PAYLOAD {
            return None;
        }
        let mut object = Self {
            publisher: *key.pk,
            series,
            version,
            previous,
            payload: payload.to_vec(),
            signature: [0; 64],
        };
        if !object.valid() {
            return None;
        }
        object.signature = *key.sk.sign(object.transcript(), None);
        Some(object)
    }

    fn valid(&self) -> bool {
        self.publisher != [0; 32]
            && self.series != [0; 16]
            && self.version > 0
            && (self.version == 1) == (self.previous == [0; 64])
            && self.payload.len() <= MAX_PAYLOAD
    }

    fn transcript(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(HEADER - 64 + self.payload.len());
        bytes.extend_from_slice(MAGIC);
        bytes.extend_from_slice(&self.publisher);
        bytes.extend_from_slice(&self.series);
        bytes.extend_from_slice(&self.version.to_be_bytes());
        bytes.extend_from_slice(&self.previous);
        bytes.extend_from_slice(&(self.payload.len() as u32).to_be_bytes());
        bytes.extend_from_slice(&self.payload);
        bytes
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = self.transcript();
        bytes.extend_from_slice(&self.signature);
        bytes
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < HEADER || bytes.len() > HEADER + MAX_PAYLOAD || &bytes[..8] != MAGIC {
            return None;
        }
        let len = u32::from_be_bytes(bytes[128..132].try_into().ok()?) as usize;
        if len != bytes.len() - HEADER {
            return None;
        }
        let end = 132 + len;
        let object = Self {
            publisher: bytes[8..40].try_into().ok()?,
            series: bytes[40..56].try_into().ok()?,
            version: u64::from_be_bytes(bytes[56..64].try_into().ok()?),
            previous: bytes[64..128].try_into().ok()?,
            payload: bytes[132..end].to_vec(),
            signature: bytes[end..].try_into().ok()?,
        };
        if !object.valid() {
            return None;
        }
        let pk = PublicKey::from_slice(&object.publisher).ok()?;
        let sig = Signature::from_slice(&object.signature).ok()?;
        pk.verify(&bytes[..end], &sig).ok()?;
        Some(object)
    }

    pub fn id(&self) -> ObjectId {
        let mut hash = Hash::new();
        hash.update(&self.encode());
        hash.finalize()
    }

    pub fn publisher(&self) -> [u8; 32] {
        self.publisher
    }

    pub fn series(&self) -> [u8; 16] {
        self.series
    }

    pub fn version(&self) -> u64 {
        self.version
    }

    pub fn previous(&self) -> ObjectId {
        self.previous
    }

    pub fn payload(&self) -> &[u8] {
        &self.payload
    }

    pub fn follows(&self, parent: &Self) -> bool {
        self.publisher == parent.publisher
            && self.series == parent.series
            && parent.version.checked_add(1) == Some(self.version)
            && self.previous == parent.id()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_compact::Seed;

    #[test]
    fn canonical_and_tamper_resistant() {
        let key = KeyPair::from_seed(Seed::new([1; 32]));
        let object = Object::new(&key, [2; 16], 1, [0; 64], b"hello").unwrap();
        let bytes = object.encode();
        assert_eq!(Object::decode(&bytes).unwrap(), object);
        assert_eq!(Object::decode(&bytes).unwrap().id(), object.id());
        for i in 0..bytes.len() {
            let mut bad = bytes.clone();
            bad[i] ^= 1;
            assert!(Object::decode(&bad).is_none());
            assert!(Object::decode(&bytes[..i]).is_none());
        }
        let mut trailing = bytes;
        trailing.push(0);
        assert!(Object::decode(&trailing).is_none());
    }

    #[test]
    fn versions_and_limits() {
        let key = KeyPair::from_seed(Seed::new([1; 32]));
        let other = KeyPair::from_seed(Seed::new([2; 32]));
        let root = Object::new(&key, [3; 16], 1, [0; 64], b"").unwrap();
        let next = Object::new(&key, [3; 16], 2, root.id(), b"next").unwrap();
        assert!(next.follows(&root));
        assert!(!root.follows(&next));
        let foreign = Object::new(&other, [3; 16], 2, root.id(), b"next").unwrap();
        assert!(!foreign.follows(&root));
        assert!(Object::new(&key, [0; 16], 1, [0; 64], b"").is_none());
        assert!(Object::new(&key, [3; 16], 0, [0; 64], b"").is_none());
        assert!(Object::new(&key, [3; 16], 2, [0; 64], b"").is_none());
        assert!(Object::new(&key, [3; 16], 1, root.id(), b"").is_none());
        let oversized = vec![0; MAX_PAYLOAD + 1];
        assert!(Object::new(&key, [3; 16], 1, [0; 64], &oversized).is_none());
    }
}
