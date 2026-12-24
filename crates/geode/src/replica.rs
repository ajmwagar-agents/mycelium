//! Recipient-scoped encrypted Geode profiles for eligible replicas.
//!
//! A profile is a set of non-secret Geode references/metadata plus encrypted
//! credential envelopes. Each envelope is addressed to one X25519 recipient and
//! authenticated over the reference, metadata and validity window. The profile
//! JSON contains no plaintext secret; a replica without the recipient secret
//! cannot decrypt it, and a revoked recipient is refused even if it has the key.
//!
//! This is not a fleet-wide secret share. It is an explicit host-to-recipient
//! materialization artifact; delivering it through Records/VFS is the caller's
//! responsibility and the artifact remains ciphertext.

use std::collections::BTreeSet;

use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit, Nonce};
use hkdf::Hkdf;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};

use crate::{GeodeError, GeodeRef, SecretBytes, SecretMeta, StoredRecord};

pub const PROFILE_SCHEMA_VERSION: u32 = 1;
const ENVELOPE_SCHEMA_VERSION: u32 = 1;
const NONCE_BYTES: usize = 12;
const MAX_PROFILE_ENTRIES: usize = 1024;
const MAX_SECRET_BYTES: usize = 1024 * 1024;

fn replay_error(message: impl Into<String>) -> GeodeError {
    GeodeError::Replica(message.into())
}

fn fingerprint(public: &[u8; 32]) -> String {
    hex(&Sha256::digest(public))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn parse_32(value: &str) -> Result<[u8; 32], GeodeError> {
    if value.len() != 64 || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(replay_error("replica key must be 32-byte hex"));
    }
    let mut bytes = [0u8; 32];
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16)
            .map_err(|_| replay_error("replica key is not valid hex"))?;
    }
    Ok(bytes)
}

/// One recipient key. The secret stays host-local; `Debug` never prints it.
pub struct RecipientKey {
    secret: StaticSecret,
    public: PublicKey,
}

impl std::fmt::Debug for RecipientKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RecipientKey")
            .field("fingerprint", &self.fingerprint())
            .finish_non_exhaustive()
    }
}

impl RecipientKey {
    pub fn generate() -> Self {
        let secret = StaticSecret::random_from_rng(OsRng);
        let public = PublicKey::from(&secret);
        Self { secret, public }
    }

    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        let secret = StaticSecret::from(bytes);
        let public = PublicKey::from(&secret);
        Self { secret, public }
    }

    pub fn public_bytes(&self) -> [u8; 32] {
        self.public.to_bytes()
    }

    pub fn public_hex(&self) -> String {
        hex(&self.public.to_bytes())
    }

    pub fn fingerprint(&self) -> String {
        fingerprint(&self.public.to_bytes())
    }
}

/// A ciphertext-only profile artifact for one replica recipient.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplicaProfile {
    pub schema_version: u32,
    pub profile_id: String,
    pub recipient: String,
    pub entries: Vec<ReplicaEnvelope>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplicaEnvelope {
    pub schema_version: u32,
    pub recipient: String,
    pub reference: String,
    pub meta: SecretMeta,
    pub ephemeral_public: String,
    pub nonce: String,
    pub ciphertext: String,
    pub created_at: u64,
    pub expires_at: u64,
}

fn aad(
    recipient: &str,
    reference: &str,
    meta: &SecretMeta,
    created_at: u64,
    expires_at: u64,
) -> Result<Vec<u8>, GeodeError> {
    let meta = serde_json::to_vec(meta)
        .map_err(|error| replay_error(format!("encode replica metadata: {error}")))?;
    let mut bytes = b"geode/replica/v1\0".to_vec();
    for field in [recipient.as_bytes(), reference.as_bytes()] {
        bytes.extend_from_slice(&(field.len() as u64).to_be_bytes());
        bytes.extend_from_slice(field);
    }
    bytes.extend_from_slice(&created_at.to_be_bytes());
    bytes.extend_from_slice(&expires_at.to_be_bytes());
    bytes.extend_from_slice(&(meta.len() as u64).to_be_bytes());
    bytes.extend_from_slice(&meta);
    Ok(bytes)
}

fn derive_key(shared: &[u8; 32], context: &[u8]) -> Result<[u8; 32], GeodeError> {
    let hkdf = Hkdf::<Sha256>::new(Some(b"geode/replica/v1"), shared);
    let mut key = [0u8; 32];
    hkdf.expand(context, &mut key)
        .map_err(|_| replay_error("derive replica key"))?;
    Ok(key)
}

impl ReplicaEnvelope {
    pub fn seal(
        recipient_public: &[u8; 32],
        reference: &GeodeRef,
        record: &StoredRecord,
        now: u64,
        expires_at: u64,
    ) -> Result<Self, GeodeError> {
        record.meta.validate()?;
        if record.secret.len() > MAX_SECRET_BYTES {
            return Err(replay_error("secret exceeds replica bound"));
        }
        if expires_at <= now {
            return Err(replay_error("replica envelope must expire in the future"));
        }
        let recipient = fingerprint(recipient_public);
        let ephemeral = StaticSecret::random_from_rng(OsRng);
        let ephemeral_public = PublicKey::from(&ephemeral);
        let shared = ephemeral.diffie_hellman(&PublicKey::from(*recipient_public));
        let reference_text = reference.as_reference();
        let aad = aad(&recipient, &reference_text, &record.meta, now, expires_at)?;
        let key = derive_key(shared.as_bytes(), &aad)?;
        let cipher = ChaCha20Poly1305::new_from_slice(&key)
            .map_err(|_| replay_error("invalid replica cipher key"))?;
        let mut nonce = [0u8; NONCE_BYTES];
        OsRng.fill_bytes(&mut nonce);
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: record.secret.expose(),
                    aad: &aad,
                },
            )
            .map_err(|_| replay_error("encrypt replica envelope"))?;
        Ok(Self {
            schema_version: ENVELOPE_SCHEMA_VERSION,
            recipient,
            reference: reference_text,
            meta: record.meta.clone(),
            ephemeral_public: hex(&ephemeral_public.to_bytes()),
            nonce: hex(&nonce),
            ciphertext: base64(&ciphertext),
            created_at: now,
            expires_at,
        })
    }

    pub fn open(&self, recipient: &RecipientKey, now: u64) -> Result<StoredRecord, GeodeError> {
        if self.schema_version != ENVELOPE_SCHEMA_VERSION {
            return Err(replay_error("unsupported replica envelope schema"));
        }
        if self.recipient != recipient.fingerprint() {
            return Err(replay_error(
                "replica envelope belongs to another recipient",
            ));
        }
        if now >= self.expires_at {
            return Err(replay_error("replica envelope expired"));
        }
        let ephemeral = PublicKey::from(parse_32(&self.ephemeral_public)?);
        let shared = recipient.secret.diffie_hellman(&ephemeral);
        let aad = aad(
            &self.recipient,
            &self.reference,
            &self.meta,
            self.created_at,
            self.expires_at,
        )?;
        let key = derive_key(shared.as_bytes(), &aad)?;
        let cipher = ChaCha20Poly1305::new_from_slice(&key)
            .map_err(|_| replay_error("invalid replica cipher key"))?;
        let nonce = decode_hex(&self.nonce, NONCE_BYTES)?;
        let ciphertext = decode_base64(&self.ciphertext)?;
        let plaintext = cipher
            .decrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| replay_error("replica envelope authentication failed"))?;
        Ok(StoredRecord::new(
            SecretBytes::new(plaintext),
            self.meta.clone(),
        ))
    }
}

impl ReplicaProfile {
    /// Seal one profile for one recipient. Entries are sorted by reference so
    /// the artifact is deterministic for the same inputs/time.
    pub fn seal(
        profile_id: impl Into<String>,
        recipient: &RecipientKey,
        entries: Vec<(GeodeRef, StoredRecord)>,
        now: u64,
        expires_at: u64,
    ) -> Result<Self, GeodeError> {
        Self::seal_for_public(
            profile_id,
            &recipient.public_bytes(),
            entries,
            now,
            expires_at,
        )
    }

    /// Seal for a recipient known only by public key. This is the fanout
    /// path: the source host must never hold a target's recipient secret.
    pub fn seal_for_public(
        profile_id: impl Into<String>,
        recipient_public: &[u8; 32],
        mut entries: Vec<(GeodeRef, StoredRecord)>,
        now: u64,
        expires_at: u64,
    ) -> Result<Self, GeodeError> {
        let profile_id = profile_id.into();
        if profile_id.is_empty()
            || profile_id.len() > 128
            || !profile_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-:".contains(&b))
            || entries.len() > MAX_PROFILE_ENTRIES
        {
            return Err(replay_error("invalid replica profile identity or size"));
        }
        entries.sort_by_key(|left| left.0.as_reference());
        let recipient_fingerprint = fingerprint(recipient_public);
        let public = *recipient_public;
        let envelopes = entries
            .iter()
            .map(|(reference, record)| {
                ReplicaEnvelope::seal(&public, reference, record, now, expires_at)
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            schema_version: PROFILE_SCHEMA_VERSION,
            profile_id,
            recipient: recipient_fingerprint,
            entries: envelopes,
        })
    }

    /// Decrypt a profile for its recipient, refusing a revoked fingerprint.
    pub fn open(
        &self,
        recipient: &RecipientKey,
        revoked: &BTreeSet<String>,
        now: u64,
    ) -> Result<Vec<(GeodeRef, StoredRecord)>, GeodeError> {
        if self.schema_version != PROFILE_SCHEMA_VERSION || self.entries.len() > MAX_PROFILE_ENTRIES
        {
            return Err(replay_error("unsupported or oversized replica profile"));
        }
        let fingerprint = recipient.fingerprint();
        if self.recipient != fingerprint {
            return Err(replay_error("replica profile belongs to another recipient"));
        }
        if revoked.contains(&fingerprint) {
            return Err(replay_error("replica recipient is revoked"));
        }
        self.entries
            .iter()
            .map(|entry| {
                let record = entry.open(recipient, now)?;
                let reference = GeodeRef::parse(&entry.reference)?;
                Ok((reference, record))
            })
            .collect()
    }
}

fn base64(bytes: &[u8]) -> String {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    STANDARD.encode(bytes)
}

fn decode_base64(value: &str) -> Result<Vec<u8>, GeodeError> {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    STANDARD
        .decode(value)
        .map_err(|_| replay_error("invalid replica ciphertext encoding"))
}

fn decode_hex(value: &str, length: usize) -> Result<Vec<u8>, GeodeError> {
    if value.len() != length * 2 || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(replay_error("invalid replica nonce encoding"));
    }
    (0..length)
        .map(|index| {
            u8::from_str_radix(&value[index * 2..index * 2 + 2], 16)
                .map_err(|_| replay_error("invalid replica nonce encoding"))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secret::{CredentialKind, Purpose};

    fn record(secret: &str) -> StoredRecord {
        StoredRecord::new(
            SecretBytes::from(secret),
            SecretMeta {
                kind: CredentialKind::Opaque,
                label: Some("bifrost".into()),
                created_at: 1,
                rotated_at: 1,
                last_used_at: None,
                expires_at: None,
                purposes: BTreeSet::from([Purpose::test()]),
            },
        )
    }

    fn reference() -> GeodeRef {
        GeodeRef::parse("geode://auth/bifrost/test").unwrap()
    }

    #[test]
    fn recipient_allowed_denied_and_restart() {
        let recipient = RecipientKey::generate();
        let other = RecipientKey::generate();
        let profile = ReplicaProfile::seal(
            "bifrost-pris",
            &recipient,
            vec![(reference(), record("secret"))],
            10,
            100,
        )
        .unwrap();
        let bytes = serde_json::to_vec(&profile).unwrap();
        assert!(!String::from_utf8_lossy(&bytes).contains("secret"));
        let loaded: ReplicaProfile = serde_json::from_slice(&bytes).unwrap();
        let opened = loaded.open(&recipient, &BTreeSet::new(), 20).unwrap();
        assert_eq!(opened[0].1.secret.expose(), b"secret");
        assert!(loaded.open(&other, &BTreeSet::new(), 20).is_err());
        assert!(loaded
            .open(&recipient, &BTreeSet::from([recipient.fingerprint()]), 20)
            .is_err());
        assert!(loaded.open(&recipient, &BTreeSet::new(), 100).is_err());
    }

    #[test]
    fn rotation_replaces_ciphertext_not_plaintext() {
        let recipient = RecipientKey::generate();
        let first = ReplicaProfile::seal(
            "bifrost-pris",
            &recipient,
            vec![(reference(), record("old"))],
            10,
            100,
        )
        .unwrap();
        let second = ReplicaProfile::seal(
            "bifrost-pris",
            &recipient,
            vec![(reference(), record("new"))],
            20,
            200,
        )
        .unwrap();
        assert_ne!(first.entries[0].ciphertext, second.entries[0].ciphertext);
        assert_eq!(
            first.open(&recipient, &BTreeSet::new(), 30).unwrap()[0]
                .1
                .secret
                .expose(),
            b"old"
        );
        assert_eq!(
            second.open(&recipient, &BTreeSet::new(), 30).unwrap()[0]
                .1
                .secret
                .expose(),
            b"new"
        );
        let json = serde_json::to_string(&second).unwrap();
        assert!(!json.contains("new"));
    }

    #[test]
    fn tampering_is_rejected() {
        let recipient = RecipientKey::generate();
        let mut profile = ReplicaProfile::seal(
            "bifrost-pris",
            &recipient,
            vec![(reference(), record("secret"))],
            10,
            100,
        )
        .unwrap();
        profile.entries[0].meta.label = Some("tampered".into());
        assert!(profile.open(&recipient, &BTreeSet::new(), 20).is_err());
    }
}
