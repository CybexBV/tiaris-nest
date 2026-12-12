//! Durable custody on the Nest's state disk: the journal and the encrypted
//! copies of student work.
//!
//! Write order for every acknowledgement: copy → fsync → rename → directory
//! fsync, then journal → fsync → rename → directory fsync. Only then does a
//! seat hear "saved". The previous good copy stays until the new journal names
//! its successor. Copies are AES-256-GCM with a random key kept beside them:
//! that protects copies and backups of the folder, not a stolen whole disk.
use std::{
    fs::{self, File, OpenOptions},
    io::Write,
    os::{
        fd::AsRawFd,
        unix::fs::{OpenOptionsExt, PermissionsExt},
    },
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, anyhow, bail, ensure};
use rand::RngCore;
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use serde::{Serialize, de::DeserializeOwned};

const MAGIC: &[u8; 4] = b"TLB1";
const KEY_FILE: &str = "custody.key";
const JOURNAL: &str = "journal.json";
const INITIALIZED: &str = "journal.initialized";
const BLOBS: &str = "blobs";
const ARCHIVE: &str = "archive";
const MAX_JOURNAL_BYTES: u64 = 16 * 1024 * 1024;

pub struct Store {
    dir: PathBuf,
    key: LessSafeKey,
    key_digest: String,
}

impl Store {
    /// Opens (and on first use creates) the custody folder, mode 0700.
    pub fn open(dir: &Path) -> Result<Self> {
        for path in [dir.to_path_buf(), dir.join(BLOBS), dir.join(ARCHIVE)] {
            create_private_dir(&path)?;
        }
        // The daemon and the staff-code command can both be first to open
        // this directory. They must never generate two different keys.
        let lock = File::open(dir)?;
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) } != 0 {
            return Err(std::io::Error::last_os_error()).context("lock Live custody");
        }
        let marker = dir.join(INITIALIZED);
        let initialized = marker.try_exists()?;
        let journal = dir.join(JOURNAL).try_exists()?;
        ensure!(
            !initialized || journal,
            "the Live custody journal is missing"
        );
        let key_path = dir.join(KEY_FILE);
        let key = match fs::read(&key_path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                ensure!(
                    !journal
                        && fs::read_dir(dir.join(BLOBS))?.next().is_none()
                        && fs::read_dir(dir.join(ARCHIVE))?.next().is_none(),
                    "the Live custody key is missing"
                );
                let mut bytes = vec![0_u8; 32];
                rand::rngs::OsRng.fill_bytes(&mut bytes);
                write_atomic(&key_path, &bytes)?;
                bytes
            }
            Err(error) => return Err(error).context("read the Live custody key"),
        };
        ensure!(key.len() == 32, "the Live custody key is damaged");
        let key_digest = super::wire::sha256_hex(&key);
        if initialized {
            ensure!(
                fs::read_to_string(marker)? == key_digest,
                "the Live custody key changed"
            );
        }
        let key = LessSafeKey::new(
            UnboundKey::new(&AES_256_GCM, &key).map_err(|_| anyhow!("Live custody key"))?,
        );
        Ok(Self {
            dir: dir.to_path_buf(),
            key,
            key_digest,
        })
    }

    pub fn load_journal<T: DeserializeOwned + Default>(&self) -> Result<T> {
        let path = self.dir.join(JOURNAL);
        match fs::symlink_metadata(&path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(T::default()),
            Err(error) => return Err(error.into()),
            Ok(metadata) => ensure!(
                metadata.is_file() && metadata.len() <= MAX_JOURNAL_BYTES,
                "the Live journal is not a regular file"
            ),
        }
        serde_json::from_slice(&fs::read(&path)?).context("the Live journal is damaged")
    }

    /// Persist the boot fence before accepting a new room. A crash before
    /// the journal rename can then only protect extra PCs. All MACs from
    /// the prior sitting stay covered through its Windows return period.
    pub fn protect_boot(&self, journal: &super::custody::Journal) -> Result<()> {
        let Some(active) = &journal.active else {
            return Ok(());
        };
        let mut macs: Vec<_> = active
            .seats
            .iter()
            .map(|s| s.mac.as_str())
            .chain(journal.returns.iter().map(|r| r.mac.as_str()))
            .collect();
        macs.sort_unstable();
        macs.dedup();
        let data = macs.join("\n");
        let digest = super::wire::sha256_hex(data.as_bytes());
        let index = format!("{digest}\n{data}");
        let path = self.dir.join("boot-macs");
        if fs::read_to_string(&path).ok().as_deref() != Some(&index) {
            write_atomic(&path, index.as_bytes())?;
        }
        Ok(())
    }

    /// Missing or corrupt index means that the room cannot be narrowed.
    pub fn protected_macs(dir: &Path) -> Option<Vec<String>> {
        let text = fs::read_to_string(dir.join("boot-macs")).ok()?;
        let (digest, data) = text.split_once('\n')?;
        if super::wire::sha256_hex(data.as_bytes()) != digest
            || data.is_empty()
            || !data.lines().all(super::wire::is_canonical_mac)
        {
            return None;
        }
        Some(data.lines().map(String::from).collect())
    }

    pub fn save_journal<T: Serialize>(&self, journal: &T) -> Result<()> {
        let bytes = serde_json::to_vec(journal)?;
        ensure!(
            bytes.len() as u64 <= MAX_JOURNAL_BYTES,
            "the Live journal grew too large"
        );
        write_atomic(&self.dir.join(JOURNAL), &bytes)?;
        // A missing file is a fresh start only before the very first commit.
        let marker = self.dir.join(INITIALIZED);
        if !marker.try_exists()? {
            write_atomic(&marker, self.key_digest.as_bytes())?;
        }
        Ok(())
    }

    /// Writes one encrypted copy; `aad` binds it to its place in the journal.
    pub fn write_blob(&self, sitting: &str, name: &str, aad: &str, plain: &[u8]) -> Result<()> {
        let dir = self.dir.join(BLOBS).join(safe(sitting)?);
        create_private_dir(&dir)?;
        let mut nonce = [0_u8; 12];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let mut sealed = plain.to_vec();
        self.key
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(aad.as_bytes()),
                &mut sealed,
            )
            .map_err(|_| anyhow!("encrypt a Live copy"))?;
        let mut bytes = Vec::with_capacity(sealed.len() + 16);
        bytes.extend_from_slice(MAGIC);
        bytes.extend_from_slice(&nonce);
        bytes.extend_from_slice(&sealed);
        write_atomic(&dir.join(safe(name)?), &bytes)
    }

    pub fn read_blob(&self, sitting: &str, name: &str, aad: &str) -> Result<Vec<u8>> {
        let path = self.dir.join(BLOBS).join(safe(sitting)?).join(safe(name)?);
        let bytes = fs::read(&path).context("a Live copy is missing")?;
        ensure!(
            bytes.len() >= 16 + 16 && &bytes[..4] == MAGIC,
            "a Live copy is damaged"
        );
        let nonce = Nonce::try_assume_unique_for_key(&bytes[4..16])
            .map_err(|_| anyhow!("a Live copy is damaged"))?;
        let mut sealed = bytes[16..].to_vec();
        let plain = self
            .key
            .open_in_place(nonce, Aad::from(aad.as_bytes()), &mut sealed)
            .map_err(|_| anyhow!("a Live copy does not decrypt"))?;
        Ok(plain.to_vec())
    }

    /// Removes the copies of `sitting` named `prefix…` that are not in
    /// `keep` (best effort). Callers prune only what they serialize.
    pub fn prune_blobs(&self, sitting: &str, prefix: &str, keep: &[String]) {
        let Ok(dir) = safe(sitting).map(|s| self.dir.join(BLOBS).join(s)) else {
            return;
        };
        let Ok(entries) = fs::read_dir(&dir) else {
            return;
        };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with(prefix) && !keep.iter().any(|kept| *kept == name) {
                let _ = fs::remove_file(entry.path());
            }
        }
        let _ = sync_dir(&dir);
    }

    pub fn remove_sitting_blobs(&self, sitting: &str) -> Result<()> {
        let dir = self.dir.join(BLOBS).join(safe(sitting)?);
        match fs::remove_dir_all(&dir) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error.into()),
            _ => sync_dir(&self.dir.join(BLOBS)),
        }
    }

    /// Keeps the journal of a finished sitting apart from the active slot.
    pub fn archive<T: Serialize>(&self, sitting: &str, record: &T) -> Result<()> {
        write_atomic(
            &self
                .dir
                .join(ARCHIVE)
                .join(format!("{}.json", safe(sitting)?)),
            &serde_json::to_vec(record)?,
        )
    }

    pub fn remove_archive(&self, sitting: &str) -> Result<()> {
        let path = self
            .dir
            .join(ARCHIVE)
            .join(format!("{}.json", safe(sitting)?));
        match fs::remove_file(&path) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error.into()),
            _ => sync_dir(&self.dir.join(ARCHIVE)),
        }
    }

    /// Free bytes on the custody file system.
    #[allow(clippy::unnecessary_cast)] // the statvfs field types vary by platform
    pub fn available_bytes(&self) -> Result<u64> {
        let path = std::ffi::CString::new(self.dir.as_os_str().as_encoded_bytes())?;
        let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::statvfs(path.as_ptr(), &mut stat) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        Ok((stat.f_bavail as u64).saturating_mul(stat.f_frsize as u64))
    }
}

fn safe(name: &str) -> Result<&str> {
    if name.is_empty()
        || name.len() > 160
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
        || name.starts_with('.')
    {
        bail!("unsafe Live custody name");
    }
    Ok(name)
}

fn create_private_dir(path: &Path) -> Result<()> {
    match fs::create_dir(path) {
        Ok(()) => {
            fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
            if let Some(parent) = path.parent() {
                sync_dir(parent)?;
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            let metadata = fs::symlink_metadata(path)?;
            ensure!(metadata.is_dir(), "a Live custody folder is not a folder");
        }
        Err(error) => {
            return Err(error).with_context(|| format!("create {}", path.display()));
        }
    }
    Ok(())
}

/// temp → fsync → rename → fsync of the folder.
pub(crate) fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| anyhow!("a Live file has no folder"))?;
    let mut suffix = [0_u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut suffix);
    let tmp = parent.join(format!(
        ".{}.{}.tmp",
        path.file_name().unwrap_or_default().to_string_lossy(),
        hex::encode(suffix)
    ));
    let result = (|| -> Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::rename(&tmp, path)?;
        sync_dir(parent)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

fn sync_dir(path: &Path) -> Result<()> {
    File::open(path)?.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lost_custody_is_not_mistaken_for_a_new_room() {
        let dir = std::env::temp_dir().join(format!("live-lost-{}", uuid::Uuid::new_v4()));
        Store::open(&dir).unwrap().save_journal(&vec![1]).unwrap();
        let key = dir.join(KEY_FILE);
        let original = fs::read(&key).unwrap();
        fs::remove_file(&key).unwrap();
        assert!(Store::open(&dir).is_err());
        assert!(!key.exists());
        fs::write(&key, [0; 32]).unwrap();
        assert!(Store::open(&dir).is_err());
        fs::write(key, original).unwrap();
        assert!(Store::open(&dir).is_ok());
        fs::remove_file(dir.join(JOURNAL)).unwrap();
        assert!(Store::open(&dir).is_err());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn copies_decrypt_only_in_their_place_and_survive_reopening() {
        let dir = std::env::temp_dir().join(format!("live-store-{}", uuid::Uuid::new_v4()));
        let store = Store::open(&dir).unwrap();
        store
            .write_blob("s1", "a-1.blob", "aad-1", b"work")
            .unwrap();
        assert_eq!(store.read_blob("s1", "a-1.blob", "aad-1").unwrap(), b"work");
        assert!(store.read_blob("s1", "a-1.blob", "aad-2").is_err());
        let raw = fs::read(dir.join("blobs/s1/a-1.blob")).unwrap();
        assert!(!raw.windows(4).any(|w| w == b"work"));

        let reopened = Store::open(&dir).unwrap();
        assert_eq!(
            reopened.read_blob("s1", "a-1.blob", "aad-1").unwrap(),
            b"work"
        );
        reopened.write_blob("s1", "a-2.blob", "aad", b"x").unwrap();
        reopened.write_blob("s1", "b-1.blob", "aad", b"y").unwrap();
        reopened.prune_blobs("s1", "a-", &["a-2.blob".to_string()]);
        assert!(reopened.read_blob("s1", "a-1.blob", "aad-1").is_err());
        assert!(
            reopened.read_blob("s1", "b-1.blob", "aad").is_ok(),
            "other attempts stay"
        );
        assert!(safe("../x").is_err() && safe(".x").is_err());

        let journal: Vec<u32> = reopened.load_journal().unwrap();
        assert!(journal.is_empty());
        reopened.save_journal(&vec![1_u32, 2]).unwrap();
        assert_eq!(
            Store::open(&dir)
                .unwrap()
                .load_journal::<Vec<u32>>()
                .unwrap(),
            vec![1, 2]
        );
        assert!(reopened.available_bytes().unwrap() > 0);
        let mode = fs::metadata(dir.join(KEY_FILE))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        fs::remove_dir_all(dir).unwrap();
    }
}
