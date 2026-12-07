// SPDX-License-Identifier: MPL-2.0

use crate::identity;
use astnet::{
    information::{HEADER, MAX_PAYLOAD, Object, ObjectId},
    store::{ChainStatus, Store},
};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::OpenOptionsExt,
    path::Path,
};

const USAGE: &str = "object <store> publish <payload-file> [key-file]; revise <parent-id> <payload-file> [key-file]; import <object-file>; export <id> <output>; read <id> <output>; inspect <id>; list; history <id>; verify <id>; conflicts <id>";

fn parse_id(value: &str) -> io::Result<ObjectId> {
    if value.len() != 128 || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(io::Error::other("expected 128 hexadecimal digits"));
    }
    let mut id = [0; 64];
    for (index, byte) in id.iter_mut().enumerate() {
        *byte =
            u8::from_str_radix(&value[index * 2..index * 2 + 2], 16).map_err(io::Error::other)?;
    }
    Ok(id)
}

fn read_bounded(path: &str, limit: usize) -> io::Result<Vec<u8>> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::other("regular input file required"));
    }
    let mut bytes = Vec::new();
    file.take((limit + 1) as u64).read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(io::Error::other("input exceeds size limit"));
    }
    Ok(bytes)
}

fn write_output(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let temporary = parent.join(format!(
        ".astobj-{}",
        identity::hex(&identity::random::<16>()?)
    ));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temporary)?;
    let result = (|| {
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::hard_link(&temporary, path)?;
        File::open(parent)?.sync_all()
    })();
    drop(file);
    let cleanup = fs::remove_file(&temporary);
    result?;
    cleanup
}

fn key(path: Option<&str>) -> io::Result<ed25519_compact::KeyPair> {
    match path {
        Some(path) => identity::load(Path::new(path)),
        None => {
            identity::system_identity()?;
            identity::load(Path::new(identity::SYSTEM_KEY))
        }
    }
}

pub fn run(args: &[Option<&str>]) -> io::Result<()> {
    let [Some(root), command @ ..] = args else {
        return Err(io::Error::other(USAGE));
    };
    let mut store = Store::open(Path::new(root))?;
    match command {
        [Some("publish"), Some(input)] | [Some("publish"), Some(input), Some(_)] => {
            let key = key(command.get(2).copied().flatten())?;
            let payload = read_bounded(input, MAX_PAYLOAD)?;
            let object = Object::new(&key, identity::random()?, 1, [0; 64], &payload)
                .ok_or_else(|| io::Error::other("invalid object"))?;
            println!("{}", identity::hex(&store.put(&object)?));
        }
        [Some("revise"), Some(parent), Some(input)]
        | [Some("revise"), Some(parent), Some(input), Some(_)] => {
            let parent = store.get(&parse_id(parent)?)?;
            let key = key(command.get(3).copied().flatten())?;
            if *key.pk != parent.publisher() {
                return Err(io::Error::other("publisher key mismatch"));
            }
            let version = parent
                .version()
                .checked_add(1)
                .ok_or_else(|| io::Error::other("version overflow"))?;
            let payload = read_bounded(input, MAX_PAYLOAD)?;
            let object = Object::new(&key, parent.series(), version, parent.id(), &payload)
                .ok_or_else(|| io::Error::other("invalid successor"))?;
            println!("{}", identity::hex(&store.put(&object)?));
        }
        [Some("import"), Some(input)] => {
            let bytes = read_bounded(input, HEADER + MAX_PAYLOAD)?;
            println!("{}", identity::hex(&store.import(&bytes)?));
        }
        [Some(mode @ ("export" | "read")), Some(id), Some(output)] => {
            let object = store.get(&parse_id(id)?)?;
            if *mode == "export" {
                write_output(Path::new(output), &object.encode())?;
            } else {
                write_output(Path::new(output), object.payload())?;
            }
        }
        [Some("list")] => {
            for id in store.inventory()? {
                let object = store.get(&id)?;
                println!(
                    "{} v{} {} bytes",
                    identity::hex(&id),
                    object.version(),
                    object.payload().len()
                );
            }
        }
        [Some(mode @ ("history" | "verify")), Some(id)] => {
            let history = store.history(&parse_id(id)?)?;
            if *mode == "history" {
                for (id, version) in &history.entries {
                    println!("v{version} {}", identity::hex(id));
                }
            }
            match history.status {
                ChainStatus::Verified => println!("Verified"),
                ChainStatus::Incomplete(id) => {
                    println!("Incomplete: missing {}", identity::hex(&id));
                    return Err(io::Error::other("incomplete history"));
                }
                ChainStatus::Invalid => return Err(io::Error::other("invalid history")),
            }
        }
        [Some("conflicts"), Some(id)] => {
            let conflicts = store.conflicts(&parse_id(id)?)?;
            if conflicts.is_empty() {
                println!("No local conflicts");
            } else {
                for conflict in conflicts {
                    println!("Conflict: {}", identity::hex(&conflict));
                }
            }
        }
        [Some("inspect"), Some(id)] => {
            let object = store.get(&parse_id(id)?)?;
            println!("Object: {}", identity::hex(&object.id()));
            println!("Publisher: {}", identity::hex(&object.publisher()));
            println!("Series: {}", identity::hex(&object.series()));
            println!("Version: {}", object.version());
            println!("Previous: {}", identity::hex(&object.previous()));
            println!("Payload: {} bytes", object.payload().len());
        }
        _ => return Err(io::Error::other(USAGE)),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_id_parser() {
        assert_eq!(parse_id(&"ab".repeat(64)).unwrap(), [0xab; 64]);
        assert!(parse_id(&"+a".repeat(64)).is_err());
        assert!(parse_id("abc").is_err());
    }

    #[test]
    fn offline_cli_roundtrip() {
        let root = std::env::temp_dir().join(format!(
            "astnet-objects-{}",
            identity::hex(&identity::random::<16>().unwrap())
        ));
        fs::create_dir(&root).unwrap();
        let key = root.join("key");
        let input = root.join("input");
        let output = root.join("output");
        let exported = root.join("exported");
        let a = root.join("a");
        let b = root.join("b");
        identity::init(&key).unwrap();
        fs::write(&input, b"offline").unwrap();
        let a = a.to_str().unwrap();
        let b = b.to_str().unwrap();
        let input = input.to_str().unwrap();
        let key = key.to_str().unwrap();
        let output = output.to_str().unwrap();
        let exported = exported.to_str().unwrap();
        run(&[Some(a), Some("publish"), Some(input), Some(key)]).unwrap();
        let entry = fs::read_dir(a).unwrap().next().unwrap().unwrap();
        let filename = entry.file_name();
        let id = filename.to_str().unwrap();
        run(&[Some(a), Some("export"), Some(id), Some(exported)]).unwrap();
        run(&[Some(b), Some("import"), Some(exported)]).unwrap();
        run(&[Some(b), Some("read"), Some(id), Some(output)]).unwrap();
        assert_eq!(fs::read(output).unwrap(), b"offline");
        assert!(run(&[Some(b), Some("read"), Some(id), Some(output)]).is_err());
        run(&[Some(a), Some("revise"), Some(id), Some(input), Some(key)]).unwrap();
        assert_eq!(fs::read_dir(a).unwrap().count(), 2);
        fs::remove_dir_all(root).unwrap();
    }
}
