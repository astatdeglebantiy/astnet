// SPDX-License-Identifier: MPL-2.0
#![forbid(unsafe_code)]

use ed25519_compact::{KeyPair, Seed};
use std::{
    fmt::Write as _,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};

const MAGIC: &[u8; 8] = b"ASTKEY01";
const KEY_SIZE: usize = 40;

fn random<const N: usize>() -> io::Result<[u8; N]> {
    let mut bytes = [0; N];
    File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(bytes)
}

pub fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(out, "{byte:02x}").expect("writing to a String cannot fail");
    }
    out
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn derive(seed: [u8; 32]) -> io::Result<[u8; 32]> {
    if seed == [0; 32] {
        return Err(invalid("invalid zero identity seed"));
    }
    Ok(*KeyPair::from_seed(Seed::new(seed)).pk)
}

pub fn show(path: &Path) -> io::Result<[u8; 32]> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.mode() & 0o077 != 0 || meta.len() != KEY_SIZE as u64 {
        return Err(invalid("invalid key file type, permissions or length"));
    }
    let mut bytes = [0; KEY_SIZE];
    file.read_exact(&mut bytes)?;
    let mut extra = [0; 1];
    if file.read(&mut extra)? != 0 || &bytes[..8] != MAGIC {
        return Err(invalid("invalid key file format"));
    }
    derive(bytes[8..].try_into().expect("fixed-size seed"))
}

pub fn init(path: &Path) -> io::Result<[u8; 32]> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let seed = random::<32>()?;
    let id = derive(seed)?;
    let temp = parent.join(format!(".astkey-{}", hex(&random::<16>()?)));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temp)?;
    // Publish without overwriting an existing identity, even under contention.
    let result = (|| {
        file.write_all(MAGIC)?;
        file.write_all(&seed)?;
        file.sync_all()?;
        fs::hard_link(&temp, path)?;
        Ok(id)
    })();
    drop(file);
    let cleanup = fs::remove_file(&temp);
    let id = result?;
    cleanup?;
    File::open(parent)?.sync_all()?;
    Ok(id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    #[test]
    fn rfc8032_public_key() {
        let seed = [
            0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92,
            0xec, 0x2c, 0xc4, 0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b,
            0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60,
        ];
        assert_eq!(
            hex(&derive(seed).unwrap()),
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
        );
        assert!(derive([0; 32]).is_err());
    }

    #[test]
    fn persistent_and_non_overwriting() {
        let dir = std::env::temp_dir().join(format!("astnet-test-{}", hex(&random::<16>().unwrap())));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("identity");
        let id = init(&path).unwrap();
        assert_eq!(show(&path).unwrap(), id);
        assert_eq!(init(&path).unwrap_err().kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(show(&path).unwrap(), id);
        let alias = dir.join("alias");
        symlink(&path, &alias).unwrap();
        assert!(show(&alias).is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(show(&path).is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(&path, b"corrupt").unwrap();
        assert!(show(&path).is_err());
        assert!(init(&path).is_err());
        fs::remove_dir_all(dir).unwrap();
    }
}
