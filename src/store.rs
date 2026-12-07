// SPDX-License-Identifier: MPL-2.0

use crate::information::{HEADER, MAX_PAYLOAD, Object, ObjectId};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

pub const MAX_OBJECTS: usize = 4096;
pub const MAX_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, PartialEq, Eq)]
pub enum ChainStatus {
    Verified,
    Incomplete(ObjectId),
    Invalid,
}

pub struct History {
    pub entries: Vec<(ObjectId, u64)>,
    pub status: ChainStatus,
}

pub struct Store {
    root: PathBuf,
    directory: File,
}

fn name(id: &ObjectId) -> String {
    use std::fmt::Write as _;
    let mut result = String::with_capacity(128);
    for byte in id {
        write!(result, "{byte:02x}").unwrap();
    }
    result
}

fn valid_name(value: &str) -> bool {
    value.len() == 128
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn fits(count: usize, used: u64, incoming: u64) -> bool {
    count < MAX_OBJECTS && used.checked_add(incoming).is_some_and(|n| n <= MAX_BYTES)
}

fn read_object(path: &Path) -> io::Result<Object> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::other("object is not a regular file"));
    }
    let mut bytes = Vec::new();
    file.take((HEADER + MAX_PAYLOAD + 1) as u64)
        .read_to_end(&mut bytes)?;
    Object::decode(&bytes).ok_or_else(|| io::Error::other("invalid signed object"))
}

impl Store {
    pub fn open(root: &Path) -> io::Result<Self> {
        match fs::DirBuilder::new().mode(0o700).create(root) {
            Ok(()) => {
                let parent = root.parent().filter(|p| !p.as_os_str().is_empty());
                File::open(parent.unwrap_or_else(|| Path::new(".")))?.sync_all()?;
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
        let directory = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(root)?;
        let metadata = directory.metadata()?;
        if metadata.mode() & 0o077 != 0 || metadata.uid() != fs::metadata("/proc/self")?.uid() {
            return Err(io::Error::other(
                "store must be private and owned by caller",
            ));
        }
        Ok(Self {
            root: root.to_owned(),
            directory,
        })
    }

    pub fn get(&self, id: &ObjectId) -> io::Result<Object> {
        let object = read_object(&self.root.join(name(id)))?;
        if object.id() != *id {
            return Err(io::Error::other("object ID mismatch"));
        }
        Ok(object)
    }

    pub fn inventory(&self) -> io::Result<Vec<ObjectId>> {
        let mut ids = Vec::new();
        for entry in fs::read_dir(&self.root)? {
            let entry = entry?;
            let filename = entry.file_name();
            if filename == ".pending" {
                continue;
            }
            let value = filename
                .to_str()
                .filter(|value| valid_name(value))
                .ok_or_else(|| io::Error::other("invalid store entry"))?;
            if !entry.file_type()?.is_file() || ids.len() >= MAX_OBJECTS {
                return Err(io::Error::other("invalid or oversized inventory"));
            }
            let mut id = [0; 64];
            for (index, byte) in id.iter_mut().enumerate() {
                *byte = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16)
                    .map_err(io::Error::other)?;
            }
            ids.push(id);
        }
        ids.sort_unstable();
        Ok(ids)
    }

    pub fn history(&self, id: &ObjectId) -> io::Result<History> {
        let mut object = self.get(id)?;
        let mut entries = vec![(*id, object.version())];
        let status = loop {
            if object.version() == 1 {
                break ChainStatus::Verified;
            }
            let previous = object.previous();
            let parent = match self.get(&previous) {
                Ok(parent) => parent,
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    break ChainStatus::Incomplete(previous);
                }
                Err(error) => return Err(error),
            };
            if !object.follows(&parent) || entries.len() >= MAX_OBJECTS {
                break ChainStatus::Invalid;
            }
            entries.push((previous, parent.version()));
            object = parent;
        };
        Ok(History { entries, status })
    }

    pub fn conflicts(&self, id: &ObjectId) -> io::Result<Vec<ObjectId>> {
        let object = self.get(id)?;
        let mut conflicts = Vec::new();
        for candidate in self.inventory()? {
            if candidate == *id {
                continue;
            }
            let other = self.get(&candidate)?;
            if other.publisher() == object.publisher()
                && other.series() == object.series()
                && other.version() == object.version()
            {
                conflicts.push(candidate);
            }
        }
        Ok(conflicts)
    }

    pub fn import(&mut self, bytes: &[u8]) -> io::Result<ObjectId> {
        let object =
            Object::decode(bytes).ok_or_else(|| io::Error::other("invalid signed object"))?;
        self.put(&object)
    }

    pub fn put(&mut self, object: &Object) -> io::Result<ObjectId> {
        self.directory.try_lock().map_err(io::Error::other)?;
        let result = self.put_locked(object);
        self.directory.unlock()?;
        result
    }

    fn put_locked(&self, object: &Object) -> io::Result<ObjectId> {
        let id = object.id();
        match self.get(&id) {
            Ok(existing) if existing == *object => return Ok(id),
            Ok(_) => return Err(io::Error::other("object ID collision")),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        // A single fixed temporary name is safe under the exclusive directory lock.
        let temporary = self.root.join(".pending");
        match fs::remove_file(&temporary) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        let mut count = 0;
        let mut used = 0u64;
        for entry in fs::read_dir(&self.root)? {
            let entry = entry?;
            let filename = entry.file_name();
            if !filename.to_str().is_some_and(valid_name) || !entry.file_type()?.is_file() {
                return Err(io::Error::other("unexpected entry in object store"));
            }
            count += 1;
            used = used.saturating_add(entry.metadata()?.len());
            if count >= MAX_OBJECTS || used > MAX_BYTES {
                return Err(io::Error::other("object store quota exceeded"));
            }
        }
        let bytes = object.encode();
        if !fits(count, used, bytes.len() as u64) {
            return Err(io::Error::other("object store quota exceeded"));
        }
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)?;
        let result = (|| {
            file.write_all(&bytes)?;
            file.sync_all()?;
            fs::hard_link(&temporary, self.root.join(name(&id)))?;
            self.directory.sync_all()
        })();
        fs::remove_file(&temporary)?;
        self.directory.sync_all()?;
        result?;
        Ok(id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_compact::{KeyPair, Seed};

    #[test]
    fn quota_boundaries() {
        assert!(fits(MAX_OBJECTS - 1, MAX_BYTES - 1, 1));
        assert!(!fits(MAX_OBJECTS, 0, 1));
        assert!(!fits(0, MAX_BYTES, 1));
        assert!(!fits(0, u64::MAX, 1));
    }

    #[test]
    fn persistent_deduplicated_verified_objects() {
        let root = std::env::temp_dir().join(format!("astnet-cas-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let path = root.join("objects");
        let key = KeyPair::from_seed(Seed::new([1; 32]));
        let first = Object::new(&key, [2; 16], 1, [0; 64], b"first").unwrap();
        let mut store = Store::open(&path).unwrap();
        let id = store.put(&first).unwrap();
        assert_eq!(store.import(&first.encode()).unwrap(), id);
        assert_eq!(fs::read_dir(&path).unwrap().count(), 1);
        drop(store);
        let mut store = Store::open(&path).unwrap();
        assert_eq!(store.get(&id).unwrap(), first);
        let a = Object::new(&key, [2; 16], 2, id, b"branch A").unwrap();
        let b = Object::new(&key, [2; 16], 2, id, b"branch B").unwrap();
        assert_ne!(store.put(&a).unwrap(), store.put(&b).unwrap());
        assert_eq!(fs::read_dir(&path).unwrap().count(), 3);
        assert_eq!(store.inventory().unwrap().len(), 3);
        assert_eq!(
            store.history(&a.id()).unwrap().status,
            ChainStatus::Verified
        );
        assert_eq!(store.conflicts(&a.id()).unwrap(), vec![b.id()]);
        let replica_path = root.join("replica");
        let mut replica = Store::open(&replica_path).unwrap();
        replica.put(&a).unwrap();
        assert_eq!(
            replica.history(&a.id()).unwrap().status,
            ChainStatus::Incomplete(id)
        );
        replica.put(&first).unwrap();
        assert_eq!(
            replica.history(&a.id()).unwrap().status,
            ChainStatus::Verified
        );
        let invalid = Object::new(&key, [2; 16], 3, id, b"skipped version").unwrap();
        replica.put(&invalid).unwrap();
        assert_eq!(
            replica.history(&invalid.id()).unwrap().status,
            ChainStatus::Invalid
        );
        // A sparse fixture consumes the logical byte quota without expensive writes.
        let fixture = path.join("0".repeat(128));
        let file = File::create(&fixture).unwrap();
        file.set_len(MAX_BYTES).unwrap();
        let fresh = Object::new(&key, [9; 16], 1, [0; 64], b"new").unwrap();
        assert!(store.put(&fresh).is_err());
        assert_eq!(store.put(&first).unwrap(), id);
        assert!(!path.join(name(&fresh.id())).exists());
        assert!(!path.join(".pending").exists());
        fs::remove_file(fixture).unwrap();
        // The failed write must not leave the lock held.
        assert_eq!(store.put(&fresh).unwrap(), fresh.id());
        let mut bad = first.encode();
        bad[HEADER - 1] ^= 1;
        assert!(store.import(&bad).is_err());
        fs::write(path.join(name(&id)), a.encode()).unwrap();
        assert!(store.get(&id).is_err());
        drop(store);
        fs::remove_dir_all(root).unwrap();
    }
}
