// SPDX-License-Identifier: MPL-2.0

use astnet::transport::{DATA, MAX_DATA, Segment};
use std::{fs, io, io::Write, path::Path};

pub const MAX_FILE: usize = 32 * 1024;

pub fn read(path: &Path) -> io::Result<Vec<u8>> {
    use std::io::Read;
    let file = fs::File::open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::other("regular file required"));
    }
    let mut bytes = Vec::new();
    file.take((MAX_FILE + 1) as u64).read_to_end(&mut bytes)?;
    if bytes.len() > MAX_FILE {
        return Err(io::Error::other("file exceeds 32 KiB limit"));
    }
    Ok(bytes)
}

pub fn blocks(bytes: &[u8]) -> Vec<Vec<u8>> {
    let mut manifest = b"ASTFILE1".to_vec();
    manifest.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    let mut blocks = vec![manifest];
    blocks.extend(bytes.chunks(MAX_DATA).map(<[u8]>::to_vec));
    blocks
}

#[derive(Default)]
pub struct Assembly {
    manifest: Option<Segment>,
    bytes: Vec<u8>,
    size: usize,
}

impl Assembly {
    pub fn complete(&self) -> bool {
        self.manifest.is_some() && self.bytes.len() == self.size
    }

    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn accept(&mut self, segment: &Segment) -> bool {
        if segment.kind != DATA {
            return false;
        }
        if let Some(first) = &self.manifest {
            if segment.source != first.source || segment.transfer != first.transfer {
                return false;
            }
            if segment.sequence == 0 {
                return segment.same_block(first);
            }
            let Some(offset) = (segment.sequence as usize - 1).checked_mul(MAX_DATA) else {
                return false;
            };
            if offset >= self.size || offset > self.bytes.len() {
                return false;
            }
            let len = (self.size - offset).min(MAX_DATA);
            if segment.data.len() != len {
                return false;
            }
            if offset < self.bytes.len() {
                return self.bytes.get(offset..offset + len) == Some(segment.data.as_slice());
            }
            self.bytes.extend_from_slice(&segment.data);
            true
        } else {
            if segment.sequence != 0
                || segment.data.len() != 12
                || &segment.data[..8] != b"ASTFILE1"
            {
                return false;
            }
            let size = u32::from_be_bytes(segment.data[8..12].try_into().unwrap()) as usize;
            if size > MAX_FILE {
                return false;
            }
            self.size = size;
            self.manifest = Segment::decode(DATA, &segment.encode());
            self.manifest.is_some()
        }
    }
}

pub fn publish(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
    let parent = parent.unwrap_or_else(|| Path::new("."));
    let nonce = crate::identity::hex(&crate::identity::random::<16>()?);
    let temporary = parent.join(format!(".astnet-{nonce}.part"));
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temporary)?;
    let result = (|| {
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::hard_link(&temporary, path)?;
        Ok(())
    })();
    let _ = fs::remove_file(&temporary);
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_compact::{KeyPair, Seed};

    #[test]
    fn ordered_and_duplicate_blocks() {
        let a = KeyPair::from_seed(Seed::new([1; 32]));
        let b = KeyPair::from_seed(Seed::new([2; 32]));
        let data = vec![42; MAX_DATA + 3];
        let blocks = blocks(&data);
        let segment = |i: usize| {
            Segment::new(&a, *b.pk, [3; 16], [4; 16], i as u32, DATA, &blocks[i]).unwrap()
        };
        let mut assembly = Assembly::default();
        assert!(!assembly.accept(&segment(1)));
        assert!(assembly.accept(&segment(0)));
        assert!(!assembly.accept(&segment(2)));
        assert!(assembly.accept(&segment(1)));
        assert!(assembly.accept(&segment(1)));
        assert!(!assembly.complete());
        assert!(assembly.accept(&segment(2)));
        assert!(assembly.complete());
        assert_eq!(assembly.bytes(), data);
    }
}
