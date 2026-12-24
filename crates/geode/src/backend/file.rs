//! Encrypted file backend for owner-local hosts without a platform key store.
//!
//! The file contains non-secret metadata in the clear and one AES-256-GCM
//! ciphertext per secret, bound to its reference as associated data. The key is
//! supplied by the host (geoded reads a 0600 key file); the file itself is
//! written 0600 and replaced atomically.
//!
//! This is a deliberate, explicit backend. It is not a substitute for Keychain,
//! Secret Service, or TPM sealing: the key file sits next to the store, so a
//! copied disk still contains both pieces. It exists so `geoded` can be useful
//! on a headless host before a platform backend lands.
//!
//! Multi-process coherence: the broker (`geoded`) and operator processes
//! (`geoded --put`, `geode-sync import`) share one store file. Entries are
//! cached in memory, so every read/write first stats the file and reloads
//! when another process replaced it (atomic rename changes the inode);
//! writes additionally hold an advisory lock file across reload+flush.
//! Without this, an import done while the broker runs is invisible to the
//! broker and is clobbered by its next flush (the old stop/import/start
//! dance). With it, import-while-running is the normal path.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::RwLock;

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};

use crate::backend::{Backend, StoredRecord};
use crate::reference::GeodeRef;
use crate::secret::SecretMeta;
use crate::GeodeError;

const FILE_VERSION: u32 = 1;
const NONCE_BYTES: usize = 12;

#[derive(Serialize, Deserialize)]
struct DiskFile {
    version: u32,
    entries: BTreeMap<String, DiskEntry>,
}

#[derive(Serialize, Deserialize)]
struct DiskEntry {
    meta: SecretMeta,
    nonce: String,
    ciphertext: String,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct DiskStamp {
    len: u64,
    modified_nanos: u128,
    #[cfg(unix)]
    inode: u64,
}

fn disk_stamp(path: &Path) -> Option<DiskStamp> {
    let metadata = fs::metadata(path).ok()?;
    let modified_nanos = metadata
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    #[cfg(unix)]
    let inode = {
        use std::os::unix::fs::MetadataExt;
        metadata.ino()
    };
    Some(DiskStamp {
        len: metadata.len(),
        modified_nanos,
        #[cfg(unix)]
        inode,
    })
}

struct State {
    entries: BTreeMap<GeodeRef, StoredRecord>,
    stamp: Option<DiskStamp>,
}

/// Advisory cross-process write lock (create_new lock file, stale-broken).
/// Held only across reload+flush; reads rely on atomic rename.
struct WriteLock {
    path: PathBuf,
}

impl WriteLock {
    fn acquire(store_path: &Path) -> Result<Self, GeodeError> {
        let path = store_path.with_extension("lock");
        for _ in 0..250 {
            match fs::OpenOptions::new().write(true).create_new(true).open(&path) {
                Ok(mut file) => {
                    let _ = writeln!(file, "{}", std::process::id());
                    return Ok(Self { path });
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    let stale = fs::metadata(&path)
                        .and_then(|m| m.modified())
                        .map(|t| t.elapsed().map(|age| age.as_secs() > 30).unwrap_or(false))
                        .unwrap_or(false);
                    if stale {
                        let _ = fs::remove_file(&path);
                        continue;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
                Err(error) => {
                    return Err(GeodeError::Backend(format!(
                        "file backend: store lock {error}"
                    )))
                }
            }
        }
        Err(GeodeError::Backend(
            "file backend: store lock contended; refusing to risk a clobber".into(),
        ))
    }
}

impl Drop for WriteLock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

/// An encrypted, atomically rewritten credential file.
pub struct FileBackend {
    path: PathBuf,
    cipher: Aes256Gcm,
    state: RwLock<State>,
}

impl std::fmt::Debug for FileBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileBackend")
            .field("path", &self.path)
            .field(
                "entries",
                &self.state.read().map(|s| s.entries.len()).unwrap_or(0),
            )
            .finish()
    }
}

impl FileBackend {
    /// Open or create the store. The key must be exactly 32 bytes.
    pub fn open(path: impl Into<PathBuf>, key: [u8; 32]) -> Result<Self, GeodeError> {
        let path = path.into();
        let cipher = Aes256Gcm::new_from_slice(&key)
            .map_err(|_| GeodeError::Backend("file backend: invalid key length".into()))?;
        let entries = Self::load(&path, &cipher)?;
        let stamp = disk_stamp(&path);
        Ok(Self {
            path,
            cipher,
            state: RwLock::new(State { entries, stamp }),
        })
    }

    fn load(
        path: &Path,
        cipher: &Aes256Gcm,
    ) -> Result<BTreeMap<GeodeRef, StoredRecord>, GeodeError> {
        if !path.exists() {
            return Ok(BTreeMap::new());
        }
        let bytes = fs::read(path)
            .map_err(|error| GeodeError::Backend(format!("file backend: read {error}")))?;
        let disk: DiskFile = serde_json::from_slice(&bytes)
            .map_err(|error| GeodeError::Backend(format!("file backend: parse {error}")))?;
        if disk.version != FILE_VERSION {
            return Err(GeodeError::Backend(
                "file backend: unsupported store version".into(),
            ));
        }
        let mut entries = BTreeMap::new();
        for (reference, entry) in disk.entries {
            let reference = GeodeRef::parse(&reference)
                .map_err(|error| GeodeError::Backend(format!("file backend: {error}")))?;
            let nonce = STANDARD
                .decode(entry.nonce)
                .map_err(|_| GeodeError::Backend("file backend: invalid nonce".into()))?;
            let ciphertext = STANDARD
                .decode(entry.ciphertext)
                .map_err(|_| GeodeError::Backend("file backend: invalid ciphertext".into()))?;
            let plaintext = cipher
                .decrypt(
                    Nonce::from_slice(&nonce),
                    Payload {
                        msg: &ciphertext,
                        aad: reference.as_reference().as_bytes(),
                    },
                )
                .map_err(|_| {
                    GeodeError::Backend(format!(
                        "file backend: cannot decrypt {reference} (wrong key or corruption)"
                    ))
                })?;
            entries.insert(
                reference,
                StoredRecord::new(crate::secret::SecretBytes::new(plaintext), entry.meta),
            );
        }
        Ok(entries)
    }

    /// Reload when another process replaced the store file. This is the
    /// broker-reload fix: no stop/import/start, no cache clobber.
    fn reload_if_changed(&self) -> Result<(), GeodeError> {
        let stamp = disk_stamp(&self.path);
        {
            let state = self
                .state
                .read()
                .map_err(|_| GeodeError::Backend("file backend: lock poisoned".into()))?;
            if state.stamp == stamp {
                return Ok(());
            }
        }
        let entries = Self::load(&self.path, &self.cipher)?;
        let mut state = self
            .state
            .write()
            .map_err(|_| GeodeError::Backend("file backend: lock poisoned".into()))?;
        // Re-check under the write lock: a concurrent reload may have won.
        if state.stamp != stamp {
            state.entries = entries;
            state.stamp = stamp;
        }
        Ok(())
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn flush(&self, entries: &BTreeMap<GeodeRef, StoredRecord>) -> Result<Option<DiskStamp>, GeodeError> {
        let mut disk_entries = BTreeMap::new();
        for (reference, record) in entries {
            record
                .meta
                .validate()
                .map_err(|error| GeodeError::Backend(format!("file backend: {error}")))?;
            let mut nonce = [0u8; NONCE_BYTES];
            OsRng.fill_bytes(&mut nonce);
            let ciphertext = self
                .cipher
                .encrypt(
                    Nonce::from_slice(&nonce),
                    Payload {
                        msg: record.secret.expose(),
                        aad: reference.as_reference().as_bytes(),
                    },
                )
                .map_err(|_| GeodeError::Backend("file backend: encryption failed".into()))?;
            disk_entries.insert(
                reference.as_reference(),
                DiskEntry {
                    meta: record.meta.clone(),
                    nonce: STANDARD.encode(nonce),
                    ciphertext: STANDARD.encode(ciphertext),
                },
            );
        }
        let disk = DiskFile {
            version: FILE_VERSION,
            entries: disk_entries,
        };
        let bytes = serde_json::to_vec(&disk)
            .map_err(|error| GeodeError::Backend(format!("file backend: encode {error}")))?;
        let temporary = self
            .path
            .with_extension(format!("tmp.{}", std::process::id()));
        {
            let mut file = fs::OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .open(&temporary)
                .map_err(|error| GeodeError::Backend(format!("file backend: write {error}")))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                file.set_permissions(fs::Permissions::from_mode(0o600))
                    .map_err(|error| GeodeError::Backend(format!("file backend: chmod {error}")))?;
            }
            file.write_all(&bytes)
                .map_err(|error| GeodeError::Backend(format!("file backend: write {error}")))?;
            file.sync_all()
                .map_err(|error| GeodeError::Backend(format!("file backend: sync {error}")))?;
        }
        fs::rename(&temporary, &self.path)
            .map_err(|error| GeodeError::Backend(format!("file backend: rename {error}")))?;
        Ok(disk_stamp(&self.path))
    }
}

impl Backend for FileBackend {
    fn read(&self, reference: &GeodeRef) -> Result<Option<StoredRecord>, GeodeError> {
        self.reload_if_changed()?;
        Ok(self
            .state
            .read()
            .map_err(|_| GeodeError::Backend("file backend: lock poisoned".into()))?
            .entries
            .get(reference)
            .map(|record| StoredRecord::new(record.secret.clone(), record.meta.clone())))
    }

    fn write(&self, reference: &GeodeRef, record: StoredRecord) -> Result<(), GeodeError> {
        let _lock = WriteLock::acquire(&self.path)?;
        self.reload_if_changed()?;
        let mut state = self
            .state
            .write()
            .map_err(|_| GeodeError::Backend("file backend: lock poisoned".into()))?;
        let mut candidate = state.entries.clone();
        candidate.insert(reference.clone(), record);
        state.stamp = self.flush(&candidate)?;
        state.entries = candidate;
        Ok(())
    }

    fn delete(&self, reference: &GeodeRef) -> Result<bool, GeodeError> {
        let _lock = WriteLock::acquire(&self.path)?;
        self.reload_if_changed()?;
        let mut state = self
            .state
            .write()
            .map_err(|_| GeodeError::Backend("file backend: lock poisoned".into()))?;
        if !state.entries.contains_key(reference) {
            return Ok(false);
        }
        let mut candidate = state.entries.clone();
        candidate.remove(reference);
        state.stamp = self.flush(&candidate)?;
        state.entries = candidate;
        Ok(true)
    }

    fn kind(&self) -> &'static str {
        "file"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secret::{CredentialKind, Purpose, SecretBytes};
    use std::collections::BTreeSet;

    fn record(body: &str) -> StoredRecord {
        StoredRecord::new(
            SecretBytes::from(body),
            SecretMeta {
                kind: CredentialKind::Opaque,
                label: Some("test".into()),
                created_at: 1,
                rotated_at: 1,
                last_used_at: None,
                expires_at: None,
                purposes: BTreeSet::from([Purpose::test()]),
            },
        )
    }

    #[test]
    fn persists_across_reopen_and_rejects_a_wrong_key() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("geode.db");
        let reference = GeodeRef::parse("geode://test/unit/secret").unwrap();
        {
            let backend = FileBackend::open(&path, [7u8; 32]).unwrap();
            backend.write(&reference, record("hunter2")).unwrap();
            assert_eq!(
                backend.read(&reference).unwrap().unwrap().secret.expose(),
                b"hunter2"
            );
        }
        let backend = FileBackend::open(&path, [7u8; 32]).unwrap();
        assert_eq!(
            backend.read(&reference).unwrap().unwrap().secret.expose(),
            b"hunter2"
        );
        drop(backend);
        assert!(FileBackend::open(&path, [8u8; 32]).is_err());
    }

    #[test]
    fn external_import_is_visible_and_not_clobbered() {
        // Broker process and importer process share one store file.
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("geode.db");
        let broker = FileBackend::open(&path, [3u8; 32]).unwrap();
        let importer = FileBackend::open(&path, [3u8; 32]).unwrap();
        let existing = GeodeRef::parse("geode://test/unit/existing").unwrap();
        let imported = GeodeRef::parse("geode://test/unit/imported").unwrap();
        broker.write(&existing, record("old")).unwrap();
        // Import while the broker is running: no stop/start.
        importer.write(&imported, record("new")).unwrap();
        assert_eq!(
            broker.read(&imported).unwrap().unwrap().secret.expose(),
            b"new"
        );
        // Broker flush (e.g. lease last_used bookkeeping) must not clobber.
        broker.write(&existing, record("old2")).unwrap();
        assert_eq!(
            importer.read(&imported).unwrap().unwrap().secret.expose(),
            b"new"
        );
        assert_eq!(
            importer.read(&existing).unwrap().unwrap().secret.expose(),
            b"old2"
        );
    }

    #[test]
    fn delete_rewrites_the_store() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("geode.db");
        let reference = GeodeRef::parse("geode://test/unit/secret").unwrap();
        let backend = FileBackend::open(&path, [1u8; 32]).unwrap();
        backend.write(&reference, record("x")).unwrap();
        assert!(backend.delete(&reference).unwrap());
        assert!(!backend.delete(&reference).unwrap());
        drop(backend);
        let backend = FileBackend::open(&path, [1u8; 32]).unwrap();
        assert!(backend.read(&reference).unwrap().is_none());
    }
}
