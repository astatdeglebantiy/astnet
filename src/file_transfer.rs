// SPDX-License-Identifier: MPL-2.0

use astnet::transport::{DATA, MAX_DATA, Segment};
use std::{
    fs,
    io::{self, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
};

pub const MAX_FILE: u64 = 64 * 1024 * 1024;

fn digest(file: &mut fs::File) -> io::Result<[u8; 64]> {
    file.seek(SeekFrom::Start(0))?;
    let mut hash = ed25519_compact::sha512::Hash::new();
    let mut buffer = [0; 8192];
    loop {
        let n = file.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        hash.update(&buffer[..n]);
    }
    Ok(hash.finalize())
}

pub struct Source {
    file: fs::File,
    size: u64,
    digest: [u8; 64],
}

impl Source {
    pub fn open(path: &Path) -> io::Result<Self> {
        let mut file = fs::File::open(path)?;
        let metadata = file.metadata()?;
        if !metadata.is_file() || metadata.len() > MAX_FILE {
            return Err(io::Error::other("regular file up to 64 MiB required"));
        }
        let digest = digest(&mut file)?;
        Ok(Self {
            file,
            size: metadata.len(),
            digest,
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
            let mut manifest = b"ASTFILE2".to_vec();
            manifest.extend_from_slice(&(self.size as u32).to_be_bytes());
            manifest.extend_from_slice(&self.digest);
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
    checkpoint: PathBuf,
    saved: u64,
    published: bool,
}

impl Assembly {
    pub fn begin(path: &Path, segment: &Segment) -> io::Result<Option<Self>> {
        if segment.kind != DATA
            || segment.sequence != 0
            || segment.data.len() != 76
            || &segment.data[..8] != b"ASTFILE2"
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
        let name = path
            .file_name()
            .ok_or_else(|| io::Error::other("missing output name"))?;
        let mut sidecar = name.to_os_string();
        sidecar.push(".astnet-part");
        let directory = parent.join(sidecar);
        use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
        match fs::DirBuilder::new().mode(0o700).create(&directory) {
            Ok(()) => fs::File::open(parent)?.sync_all()?,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
        let meta = fs::symlink_metadata(&directory)?;
        if !meta.is_dir()
            || meta.mode() & 0o077 != 0
            || meta.uid() != fs::metadata("/proc/self")?.uid()
        {
            return Err(io::Error::other("unsafe checkpoint directory"));
        }
        let temporary = directory.join("data");
        let checkpoint = directory.join("state");
        let mut identity = segment.source.to_vec();
        identity.extend_from_slice(&segment.destination);
        identity.extend_from_slice(&segment.data);
        let mut file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&temporary)?;
        if !file.metadata()?.is_file() {
            return Err(io::Error::other("invalid partial file"));
        }
        // Exclusive advisory lock prevents two receivers sharing this checkpoint.
        file.try_lock().map_err(io::Error::other)?;
        let saved = match fs::File::open(&checkpoint).and_then(|state| {
            let mut bytes = Vec::new();
            state.take(149).read_to_end(&mut bytes)?;
            Ok(bytes)
        }) {
            Ok(bytes) => {
                if bytes.len() != identity.len() + 8 || !bytes.starts_with(&identity) {
                    return Err(io::Error::other(
                        "checkpoint belongs to another file or sender",
                    ));
                }
                let offset = u64::from_be_bytes(bytes[identity.len()..].try_into().unwrap());
                if offset > size
                    || (offset != size && offset % MAX_DATA as u64 != 0)
                    || file.metadata()?.len() < offset
                {
                    return Err(io::Error::other("invalid checkpoint offset"));
                }
                offset
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => 0,
            Err(error) => return Err(error),
        };
        file.set_len(saved)?;
        file.seek(SeekFrom::Start(saved))?;
        let mut assembly = Self {
            manifest,
            file,
            temporary,
            output: path.to_owned(),
            size,
            written: saved,
            pending: 0,
            checkpoint,
            saved,
            published: false,
        };
        assembly.save_checkpoint()?;
        Ok(Some(assembly))
    }

    fn save_checkpoint(&mut self) -> io::Result<()> {
        self.file.sync_all()?;
        let mut bytes = self.manifest.source.to_vec();
        bytes.extend_from_slice(&self.manifest.destination);
        bytes.extend_from_slice(&self.manifest.data);
        bytes.extend_from_slice(&self.written.to_be_bytes());
        let next = self.checkpoint.with_extension("next");
        use std::os::unix::fs::OpenOptionsExt;
        let mut state = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&next)?;
        state.write_all(&bytes)?;
        state.sync_all()?;
        fs::rename(next, &self.checkpoint)?;
        fs::File::open(self.checkpoint.parent().unwrap())?.sync_all()?;
        self.saved = self.written;
        Ok(())
    }

    pub fn resume_sequence(&self) -> u32 {
        1 + self.saved.div_ceil(MAX_DATA as u64) as u32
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
        if self.written - self.saved >= 64 * 1024 || self.complete() {
            self.save_checkpoint()?;
        }
        Ok(true)
    }

    pub fn publish(&mut self) -> io::Result<()> {
        if !self.complete() {
            return Err(io::Error::other("incomplete file"));
        }
        if digest(&mut self.file)? != self.manifest.data[12..] {
            return Err(io::Error::other(
                "file SHA-512 mismatch; discard checkpoint",
            ));
        }
        self.file.sync_all()?;
        fs::hard_link(&self.temporary, &self.output)?;
        let parent = self.output.parent().filter(|p| !p.as_os_str().is_empty());
        fs::File::open(parent.unwrap_or_else(|| Path::new(".")))?.sync_all()?;
        self.published = true;
        Ok(())
    }
}

impl Drop for Assembly {
    fn drop(&mut self) {
        if self.published {
            let _ = fs::remove_file(&self.temporary);
            let _ = fs::remove_file(&self.checkpoint);
            let _ = fs::remove_dir(self.checkpoint.parent().unwrap());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_compact::{KeyPair, Seed};

    #[test]
    fn checkpoint_survives_restart() {
        let a = KeyPair::from_seed(Seed::new([1; 32]));
        let b = KeyPair::from_seed(Seed::new([2; 32]));
        let path = std::env::temp_dir().join(format!(
            "astnet-resume-{}",
            crate::identity::hex(&crate::identity::random::<16>().unwrap())
        ));
        let data = vec![42; 65 * MAX_DATA];
        fs::write(&path, &data).unwrap();
        let mut source = Source::open(&path).unwrap();
        let output = path.with_extension("out");
        let mut segment = |i: usize, transfer: u8| {
            let bytes = source.block(i).unwrap();
            Segment::new(&a, *b.pk, [transfer; 16], [4; 16], i as u32, DATA, &bytes).unwrap()
        };
        let mut assembly = Assembly::begin(&output, &segment(0, 3)).unwrap().unwrap();
        for i in 1..=64 {
            assert!(assembly.accept(&segment(i, 3)).unwrap());
        }
        drop(assembly);
        let mut assembly = Assembly::begin(&output, &segment(0, 5)).unwrap().unwrap();
        assert_eq!(assembly.resume_sequence(), 65);
        assert!(assembly.accept(&segment(65, 5)).unwrap());
        assembly.publish().unwrap();
        drop(assembly);
        assert_eq!(fs::read(&output).unwrap(), data);
        fs::remove_file(path).unwrap();
        fs::remove_file(output).unwrap();
    }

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
