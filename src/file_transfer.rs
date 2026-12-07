// SPDX-License-Identifier: MPL-2.0

use astnet::transport::{DATA, MAX_DATA, Segment};
use std::{
    fs,
    io::{self, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
};

pub const MAX_FILE: u64 = 64 * 1024 * 1024;

pub struct Source {
    file: fs::File,
    size: u64,
}

impl Source {
    pub fn open(path: &Path) -> io::Result<Self> {
        let file = fs::File::open(path)?;
        let metadata = file.metadata()?;
        if !metadata.is_file() || metadata.len() > MAX_FILE {
            return Err(io::Error::other("regular file up to 64 MiB required"));
        }
        Ok(Self {
            file,
            size: metadata.len(),
        })
    }

    pub fn size(&self) -> u64 {
        self.size
    }

    pub fn count(&self) -> usize {
        1 + self.size.div_ceil(MAX_DATA as u64) as usize
    }

    pub fn block(&mut self, sequence: usize) -> io::Result<Vec<u8>> {
        if sequence == 0 {
            let mut manifest = b"ASTFILE1".to_vec();
            manifest.extend_from_slice(&(self.size as u32).to_be_bytes());
            return Ok(manifest);
        }
        if sequence >= self.count() {
            return Err(io::Error::other("invalid file sequence"));
        }
        let offset = (sequence as u64 - 1) * MAX_DATA as u64;
        let len = (self.size - offset).min(MAX_DATA as u64) as usize;
        let mut bytes = vec![0; len];
        self.file.seek(SeekFrom::Start(offset))?;
        self.file.read_exact(&mut bytes)?;
        Ok(bytes)
    }
}

pub fn check_output(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("output already exists: {}", path.display()),
        )),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
            let parent = parent.unwrap_or_else(|| Path::new("."));
            if !fs::metadata(parent)?.is_dir() {
                return Err(io::Error::other("output parent is not a directory"));
            }
            Ok(())
        }
        Err(error) => Err(error),
    }
}

pub struct Assembly {
    manifest: Segment,
    file: fs::File,
    temporary: PathBuf,
    output: PathBuf,
    size: u64,
    written: u64,
    pending: u8,
}

impl Assembly {
    pub fn begin(path: &Path, segment: &Segment) -> io::Result<Option<Self>> {
        if segment.kind != DATA
            || segment.sequence != 0
            || segment.data.len() != 12
            || &segment.data[..8] != b"ASTFILE1"
        {
            return Ok(None);
        }
        let size = u64::from(u32::from_be_bytes(segment.data[8..12].try_into().unwrap()));
        if size > MAX_FILE {
            return Ok(None);
        }
        let Some(manifest) = Segment::decode(DATA, &segment.encode()) else {
            return Ok(None);
        };
        check_output(path)?;
        let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
        let parent = parent.unwrap_or_else(|| Path::new("."));
        let nonce = crate::identity::hex(&crate::identity::random::<16>()?);
        let temporary = parent.join(format!(".astnet-{nonce}.part"));
        use std::os::unix::fs::OpenOptionsExt;
        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)?;
        Ok(Some(Self {
            manifest,
            file,
            temporary,
            output: path.to_owned(),
            size,
            written: 0,
            pending: 0,
        }))
    }

    pub fn complete(&self) -> bool {
        self.written == self.size
    }

    pub fn size(&self) -> u64 {
        self.size
    }

    pub fn accept(&mut self, segment: &Segment) -> io::Result<bool> {
        if segment.kind != DATA
            || segment.source != self.manifest.source
            || segment.transfer != self.manifest.transfer
        {
            return Ok(false);
        }
        if segment.sequence == 0 {
            return Ok(segment.same_block(&self.manifest));
        }
        let offset = (u64::from(segment.sequence) - 1) * MAX_DATA as u64;
        if offset >= self.size || offset >= self.written + 8 * MAX_DATA as u64 {
            return Ok(false);
        }
        let len = (self.size - offset).min(MAX_DATA as u64) as usize;
        if segment.data.len() != len {
            return Ok(false);
        }
        self.file.seek(SeekFrom::Start(offset))?;
        let bit = if offset < self.written {
            0
        } else {
            1u8 << ((offset - self.written) / MAX_DATA as u64)
        };
        if bit == 0 || self.pending & bit != 0 {
            let mut bytes = vec![0; len];
            self.file.read_exact(&mut bytes)?;
            return Ok(bytes == segment.data);
        }
        self.file.write_all(&segment.data)?;
        self.pending |= bit;
        while self.pending & 1 != 0 {
            self.pending >>= 1;
            self.written += (self.size - self.written).min(MAX_DATA as u64);
        }
        Ok(true)
    }

    pub fn publish(&self) -> io::Result<()> {
        if !self.complete() {
            return Err(io::Error::other("incomplete file"));
        }
        self.file.sync_all()?;
        fs::hard_link(&self.temporary, &self.output)
    }
}

impl Drop for Assembly {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.temporary);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_compact::{KeyPair, Seed};

    #[test]
    fn ordered_and_duplicate_blocks() {
        let a = KeyPair::from_seed(Seed::new([1; 32]));
        let b = KeyPair::from_seed(Seed::new([2; 32]));
        let path = std::env::temp_dir().join(format!(
            "astnet-test-{}",
            crate::identity::hex(&crate::identity::random::<16>().unwrap())
        ));
        let data = vec![42; MAX_DATA + 3];
        fs::write(&path, &data).unwrap();
        let mut source = Source::open(&path).unwrap();
        let output = path.with_extension("out");
        let mut segment = |i: usize| {
            let bytes = source.block(i).unwrap();
            Segment::new(&a, *b.pk, [3; 16], [4; 16], i as u32, DATA, &bytes).unwrap()
        };
        let mut assembly = Assembly::begin(&output, &segment(0)).unwrap().unwrap();
        assert!(assembly.accept(&segment(2)).unwrap());
        assert!(assembly.accept(&segment(2)).unwrap());
        assert!(!assembly.complete());
        assert!(!output.exists());
        assert!(assembly.accept(&segment(1)).unwrap());
        assert!(assembly.accept(&segment(1)).unwrap());
        assembly.publish().unwrap();
        assert_eq!(fs::read(&output).unwrap(), data);
        assert!(assembly.publish().is_err());
        assert_eq!(
            check_output(&output).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        drop(assembly);
        fs::remove_file(path).unwrap();
        fs::remove_file(output).unwrap();
    }
}
