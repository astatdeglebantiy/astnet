// SPDX-License-Identifier: MPL-2.0

use crate::{information::ObjectId, store::MAX_OBJECTS};

const MAGIC: &[u8; 8] = b"ASTREP01";
pub const MAX_IDS: usize = 15;
const HEADER: usize = 30;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Inventory = 1,
    Request = 2,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Batch {
    kind: Kind,
    session: [u8; 16],
    offset: u16,
    total: u16,
    ids: Vec<ObjectId>,
}

impl Batch {
    pub fn new(
        kind: Kind,
        session: [u8; 16],
        offset: u16,
        total: u16,
        ids: &[ObjectId],
    ) -> Option<Self> {
        if ids.len() > MAX_IDS {
            return None;
        }
        let batch = Self {
            kind,
            session,
            offset,
            total,
            ids: ids.to_vec(),
        };
        batch.valid().then_some(batch)
    }

    fn valid(&self) -> bool {
        let offset = self.offset as usize;
        let total = self.total as usize;
        self.session != [0; 16]
            && total <= MAX_OBJECTS
            && offset <= total
            && offset.is_multiple_of(MAX_IDS)
            && (total == 0 || offset < total)
            && self.ids.len() == (total - offset).min(MAX_IDS)
            && self.ids.iter().all(|id| *id != [0; 64])
            && self.ids.windows(2).all(|pair| pair[0] < pair[1])
    }

    pub fn kind(&self) -> Kind {
        self.kind
    }

    pub fn session(&self) -> [u8; 16] {
        self.session
    }

    pub fn offset(&self) -> u16 {
        self.offset
    }

    pub fn total(&self) -> u16 {
        self.total
    }

    pub fn ids(&self) -> &[ObjectId] {
        &self.ids
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(HEADER + self.ids.len() * 64);
        bytes.extend_from_slice(MAGIC);
        bytes.push(self.kind as u8);
        bytes.extend_from_slice(&self.session);
        bytes.extend_from_slice(&self.offset.to_be_bytes());
        bytes.extend_from_slice(&self.total.to_be_bytes());
        bytes.push(self.ids.len() as u8);
        for id in &self.ids {
            bytes.extend_from_slice(id);
        }
        bytes
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < HEADER || &bytes[..8] != MAGIC {
            return None;
        }
        let count = bytes[29] as usize;
        if count > MAX_IDS || bytes.len() != HEADER + count * 64 {
            return None;
        }
        let kind = match bytes[8] {
            1 => Kind::Inventory,
            2 => Kind::Request,
            _ => return None,
        };
        let ids: Vec<ObjectId> = bytes[HEADER..]
            .chunks_exact(64)
            .map(|chunk| chunk.try_into().expect("fixed-size object ID"))
            .collect();
        Self::new(
            kind,
            bytes[9..25].try_into().ok()?,
            u16::from_be_bytes(bytes[25..27].try_into().ok()?),
            u16::from_be_bytes(bytes[27..29].try_into().ok()?),
            &ids,
        )
    }
}

/// Collect one ordered, session-bound inventory or request snapshot.
pub struct Snapshot {
    kind: Kind,
    session: [u8; 16],
    total: usize,
    ids: Vec<ObjectId>,
    complete: bool,
}

impl Snapshot {
    pub fn new(first: &Batch) -> Option<Self> {
        if first.offset != 0 {
            return None;
        }
        Some(Self {
            kind: first.kind,
            session: first.session,
            total: first.total as usize,
            ids: first.ids.clone(),
            complete: first.ids.len() == first.total as usize,
        })
    }

    pub fn append(&mut self, batch: &Batch) -> bool {
        if self.complete
            || batch.kind != self.kind
            || batch.session != self.session
            || batch.total as usize != self.total
            || batch.offset as usize != self.ids.len()
            || self
                .ids
                .last()
                .zip(batch.ids.first())
                .is_some_and(|(a, b)| a >= b)
        {
            return false;
        }
        self.ids.extend_from_slice(&batch.ids);
        self.complete = self.ids.len() == self.total;
        true
    }

    pub fn ids(&self) -> Option<&[ObjectId]> {
        self.complete.then_some(self.ids.as_slice())
    }
}

/// Both inputs must be complete, strictly sorted and unique.
pub fn missing(local: &[ObjectId], remote: &[ObjectId]) -> Option<Vec<ObjectId>> {
    if [local, remote].iter().any(|ids| {
        ids.len() > MAX_OBJECTS
            || ids.iter().any(|id| *id == [0; 64])
            || ids.windows(2).any(|pair| pair[0] >= pair[1])
    }) {
        return None;
    }
    let mut result = Vec::new();
    let mut cursor = 0;
    for id in remote {
        while cursor < local.len() && local[cursor] < *id {
            cursor += 1;
        }
        if local.get(cursor) != Some(id) {
            result.push(*id);
        }
    }
    Some(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codec_and_limits() {
        let ids = [[1; 64], [2; 64]];
        let batch = Batch::new(Kind::Inventory, [1; 16], 0, 2, &ids).unwrap();
        let bytes = batch.encode();
        assert_eq!(Batch::decode(&bytes).unwrap(), batch);
        for len in 0..bytes.len() {
            assert!(Batch::decode(&bytes[..len]).is_none());
        }
        let mut bad = bytes;
        bad.push(0);
        assert!(Batch::decode(&bad).is_none());
        assert!(Batch::new(Kind::Request, [0; 16], 0, 2, &ids).is_none());
        assert!(Batch::new(Kind::Request, [1; 16], 0, 2, &[[1; 64]; 2]).is_none());
        assert!(Batch::new(Kind::Request, [1; 16], 0, 1, &[[0; 64]]).is_none());
        assert!(Batch::new(Kind::Request, [1; 16], 0, 4097, &ids).is_none());
        let empty = Batch::new(Kind::Inventory, [1; 16], 0, 0, &[]).unwrap();
        assert!(Snapshot::new(&empty).unwrap().ids().unwrap().is_empty());
        let full: Vec<_> = (1..=15).map(|i| [i; 64]).collect();
        let batch = Batch::new(Kind::Inventory, [1; 16], 0, 15, &full).unwrap();
        assert_eq!(batch.encode().len(), 990);
        assert!(batch.encode().len() <= crate::transport::MAX_DATA);
    }

    #[test]
    fn ordered_snapshots_and_difference() {
        let first: Vec<_> = (1..=15).map(|i| [i; 64]).collect();
        let a = Batch::new(Kind::Inventory, [1; 16], 0, 16, &first).unwrap();
        let b = Batch::new(Kind::Inventory, [1; 16], 15, 16, &[[16; 64]]).unwrap();
        let wrong = Batch::new(Kind::Inventory, [2; 16], 15, 16, &[[16; 64]]).unwrap();
        let unordered = Batch::new(Kind::Inventory, [1; 16], 15, 16, &[[1; 64]]).unwrap();
        let mut snapshot = Snapshot::new(&a).unwrap();
        assert!(snapshot.ids().is_none());
        assert!(!snapshot.append(&wrong));
        assert!(!snapshot.append(&unordered));
        assert!(snapshot.append(&b));
        assert!(!snapshot.append(&b));
        let ids = snapshot.ids().unwrap();
        assert_eq!(ids.len(), 16);
        assert_eq!(missing(&first, ids).unwrap(), vec![[16; 64]]);
        assert!(missing(ids, ids).unwrap().is_empty());
        assert!(missing(&[[2; 64], [1; 64]], ids).is_none());
    }
}
