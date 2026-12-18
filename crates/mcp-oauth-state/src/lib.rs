//! Authoritative OAuth state for an anycast MCP front door.
//!
//! This crate deliberately contains no HTTP-facing OAuth authorization page.
//! It is the state authority the edge gateway calls: canonical grants, token
//! hashes, refresh families, revocation and the signing key are shared, while
//! the edge can be replicated. The authority is a single writer guarded by a
//! process lock and a fenced epoch in Records. Followers forward to it and fail
//! closed when it is unavailable; they never keep a second token store.
//!
//! Records never contains a plaintext access token, refresh token or signing
//! key. Entity ids and `token_hash` fields are SHA-256 digests. The signing key
//! is leased from Geode on demand by reference and purpose.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{bail, ensure, Context, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use fs2::FileExt;
use jsonwebtoken::{EncodingKey, Header};
use rand_core::{OsRng, RngCore};
use rsa::pkcs1::DecodeRsaPrivateKey;
use rsa::pkcs8::DecodePrivateKey;
use rsa::traits::PublicKeyParts;
use rsa::{RsaPrivateKey, RsaPublicKey};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

pub const BOOK: &str = "mcp/oauth";
pub const AUTHORITY_SCHEMA: &str = "mcp.oauth.authority@1";
pub const GRANT_SCHEMA: &str = "mcp.oauth.grant@1";
pub const FAMILY_SCHEMA: &str = "mcp.oauth.family@1";
pub const ACCESS_SCHEMA: &str = "mcp.oauth.access@1";
pub const REFRESH_SCHEMA: &str = "mcp.oauth.refresh@1";
pub const ACCESS_TTL_SEC: u64 = 3600;
pub const REFRESH_TTL_SEC: u64 = 30 * 24 * 3600;
const MAX_TOKEN_BYTES: usize = 8192;

#[derive(Clone, Debug)]
pub struct Config {
    pub records_root: PathBuf,
    pub book: String,
    pub owner: String,
    pub issuer: String,
    pub audience: String,
    pub resource: String,
    pub key_ref: String,
    pub key_purpose: String,
    pub admin_ref: String,
    pub admin_purpose: String,
    pub access_ttl: u64,
    pub refresh_ttl: u64,
    pub unibus_config: Option<PathBuf>,
    /// Opaque access tokens preserve the current gateway contract and need no
    /// signing key. JWT mode is opt-in for exporters that need JWKS.
    pub opaque: bool,
    /// SHA-256 hex digests of accepted internal service credentials. This lets
    /// existing service tokens authorize state calls without copying a new
    /// shared secret to every node.
    pub admin_hashes: Vec<String>,
    /// Optional FPL Auth introspection endpoint for self-service Mycelium-only
    /// admin bearer keys (`sk-mycelium-*`). Unset means static keys fail closed.
    pub key_introspect_url: Option<String>,
    /// Issuer/audience/resource expected on the FPL Auth introspection view.
    pub key_issuer: String,
    pub key_audience: String,
    pub key_resource: String,
    /// Revision of the Mycelium MCP consent catalog accepted for static keys.
    pub key_consent_revision: u64,
}

impl Config {
    pub fn new(records_root: impl Into<PathBuf>, owner: impl Into<String>) -> Self {
        Self {
            records_root: records_root.into(),
            book: BOOK.into(),
            owner: owner.into(),
            issuer: "https://mcp.fpl.dev".into(),
            audience: "https://mcp.fpl.dev/mcp".into(),
            resource: "https://mcp.fpl.dev/mcp".into(),
            key_ref: "geode://mcp/oauth/signing-key".into(),
            key_purpose: "oauth2.id".into(),
            admin_ref: "geode://mcp/oauth/state-admin".into(),
            admin_purpose: "mcp.invoke".into(),
            access_ttl: ACCESS_TTL_SEC,
            refresh_ttl: REFRESH_TTL_SEC,
            unibus_config: None,
            opaque: false,
            admin_hashes: Vec::new(),
            key_introspect_url: None,
            key_issuer: "https://sso.fpl.dev".into(),
            key_audience: "mycelium-mcp".into(),
            key_resource: "https://mcp.fpl.dev/mcp".into(),
            key_consent_revision: 8,
        }
    }
}

/// The narrow secret source the authority needs. Production uses `GeodeSource`;
/// tests use a static map. It intentionally cannot enumerate or write secrets.
pub trait SecretSource: Send + Sync {
    fn lease(&self, reference: &str, purpose: &str, ttl_ms: u64) -> Result<Zeroizing<Vec<u8>>>;
}

impl<T: SecretSource + ?Sized> SecretSource for std::sync::Arc<T> {
    fn lease(&self, reference: &str, purpose: &str, ttl_ms: u64) -> Result<Zeroizing<Vec<u8>>> {
        (**self).lease(reference, purpose, ttl_ms)
    }
}

pub struct GeodeSource {
    socket: PathBuf,
}

impl GeodeSource {
    pub fn new(socket: impl Into<PathBuf>) -> Self {
        Self {
            socket: socket.into(),
        }
    }
}

impl SecretSource for GeodeSource {
    fn lease(&self, reference: &str, purpose: &str, ttl_ms: u64) -> Result<Zeroizing<Vec<u8>>> {
        let mut stream = UnixStream::connect(&self.socket)
            .with_context(|| format!("connect geoded at {}", self.socket.display()))?;
        let request = json!({
            "op": "lease",
            "reference": reference,
            "purpose": purpose,
            "ttl_ms": ttl_ms,
        });
        serde_json::to_writer(&mut stream, &request)?;
        stream.write_all(b"\n")?;
        stream.flush()?;
        let mut line = String::new();
        stream.read_to_string(&mut line)?;
        let response: Value =
            serde_json::from_str(line.trim()).context("geoded returned a non-JSON response")?;
        if response.get("ok").and_then(Value::as_bool) != Some(true) {
            bail!(
                "geode denied {reference}: {}",
                response
                    .get("error")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown")
            );
        }
        let encoded = response
            .get("secret_b64")
            .and_then(Value::as_str)
            .context("geode response has no secret_b64")?;
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .context("decode geode secret")?;
        Ok(Zeroizing::new(bytes))
    }
}

#[derive(Clone, Debug)]
struct KeyView {
    kid: String,
    jwk: Value,
}

struct Engine {
    config: Config,
    store: fungos_records::Store,
    secrets: Box<dyn SecretSource>,
    _lock: File,
    epoch: u64,
    key: Option<KeyView>,
    previous_key: Option<KeyView>,
    admin_token: Option<Zeroizing<String>>,
    admin_hashes: Vec<String>,
    mutations: u64,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct Grant {
    pub client_id: String,
    pub email: String,
    pub subject: Option<String>,
    pub issuer: String,
    pub tenant: Option<String>,
    pub scopes: Vec<String>,
    pub consent: Option<Value>,
    pub consent_expires_at: u64,
    pub revision: u64,
    pub updated_at: u64,
}

#[derive(Serialize, Debug)]
pub struct Issued {
    pub access_token: String,
    pub refresh_token: String,
    pub token_type: &'static str,
    pub expires_in: u64,
    pub scope: String,
    pub family_id: String,
}

impl Engine {
    pub fn open(config: Config, secrets: Box<dyn SecretSource>) -> Result<Self> {
        fs::create_dir_all(&config.records_root)?;
        let lock_path = config.records_root.join("mcp-oauth-state.lock");
        let lock = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)?;
        lock.try_lock_exclusive()
            .with_context(|| format!("authority lock {} is held", lock_path.display()))?;

        let mut store = fungos_records::Store::open(
            &config.records_root,
            &config.records_root.join("device_id"),
        )?;
        let prior = store.get_optional(&config.book, "authority")?;
        let epoch = prior
            .as_ref()
            .and_then(|row| row.fields.get("epoch"))
            .and_then(Value::as_u64)
            .unwrap_or(0)
            .saturating_add(1);
        let key = if config.opaque {
            None
        } else {
            Some(load_key(&*secrets, &config)?)
        };
        let admin_token = if config.admin_hashes.is_empty() {
            Some(load_admin(&*secrets, &config)?)
        } else {
            None
        };
        let admin_hashes = config.admin_hashes.clone();
        let key_id = key
            .as_ref()
            .map(|key| key.kid.clone())
            .unwrap_or_else(|| "opaque".into());
        let authority = json!({
            "schema": AUTHORITY_SCHEMA,
            "owner": config.owner,
            "epoch": epoch,
            "fence": format!("{}:{}", config.owner, epoch),
            "issuer": config.issuer,
            "audience": config.audience,
            "resource": config.resource,
            "key_id": key_id,
            "jwks_digest": key.as_ref().map(|key| jwks_digest(std::slice::from_ref(key))).unwrap_or_else(|| hash(b"opaque")),
            "updated_at": now(),
        });
        store.put_record(&config.book, "authority", AUTHORITY_SCHEMA, 1, authority)?;
        Ok(Self {
            config,
            store,
            secrets,
            _lock: lock,
            epoch,
            key,
            previous_key: None,
            admin_token,
            admin_hashes,
            mutations: 0,
        })
    }

    pub fn health(&self) -> Value {
        let watermark =
            self.store
                .watermark(&self.config.book)
                .unwrap_or(fungos_records::Watermark {
                    revision: 0,
                    records: 0,
                });
        json!({
            "ok": true,
            "service": "mcp-oauth-state",
            "role": "authority",
            "owner": self.config.owner,
            "epoch": self.epoch,
            "fence": format!("{}:{}", self.config.owner, self.epoch),
            "issuer": self.config.issuer,
            "audience": self.config.audience,
            "resource": self.config.resource,
            "key_id": self.key.as_ref().map(|key| key.kid.clone()).unwrap_or_else(|| "opaque".into()),
            "jwks_sha256": self.key.as_ref().map(|key| jwks_digest(std::slice::from_ref(key))).unwrap_or_else(|| hash(b"opaque")),
            "previous_key_id": self.previous_key.as_ref().map(|key| key.kid.clone()),
            "mutations": self.mutations,
            "records_revision": watermark.revision,
            "records_count": watermark.records,
            "key_introspection_configured": self.config.key_introspect_url.is_some(),
            "key_audience": self.config.key_audience,
        })
    }

    pub fn jwks(&self) -> Value {
        let mut keys = Vec::new();
        if let Some(key) = &self.key {
            keys.push(key.jwk.clone());
        }
        if let Some(previous) = &self.previous_key {
            keys.push(previous.jwk.clone());
        }
        json!({ "keys": keys })
    }

    pub fn admin_matches(&self, token: &str) -> bool {
        if !self.admin_hashes.is_empty() {
            let digest = hash(token.as_bytes());
            return self
                .admin_hashes
                .iter()
                .any(|allowed| allowed.eq_ignore_ascii_case(&digest));
        }
        self.admin_token
            .as_ref()
            .map(|value| token == value.as_str())
            .unwrap_or(false)
    }

    pub fn reload_key(&mut self) -> Result<Value> {
        if self.config.opaque {
            return Ok(self.health());
        }
        let key = load_key(&*self.secrets, &self.config)?;
        if self.key.as_ref().map(|current| current.kid.as_str()) != Some(key.kid.as_str()) {
            let previous = self.key.replace(key);
            if let Some(previous) = previous {
                self.previous_key = Some(previous);
            }
            self.write_authority()?;
        }
        Ok(self.health())
    }

    pub fn issue(&mut self, grant: Grant) -> Result<Issued> {
        self.check_fence()?;
        let now = now();
        let grant_id = grant_id(&grant.client_id, &grant.email);
        self.store.put_record(
            &self.config.book,
            &grant_id,
            GRANT_SCHEMA,
            1,
            serde_json::to_value(&grant)?,
        )?;
        let family = random_token(18);
        self.store.put_record(
            &self.config.book,
            &format!("family:{family}"),
            FAMILY_SCHEMA,
            1,
            json!({"created_at": now, "revoked_at": Value::Null, "generation": 0}),
        )?;
        self.issue_in_family(&grant, &family, 1)
    }

    fn issue_in_family(&mut self, grant: &Grant, family: &str, generation: u64) -> Result<Issued> {
        let now = now();
        let family_id = family.to_string();
        let access = self.sign_access(grant, family, generation)?;
        let refresh = random_token(48);
        let access_hash = hash(&access);
        let refresh_hash = hash(&refresh);
        self.store.put_record(
            &self.config.book,
            &format!("access:{access_hash}"),
            ACCESS_SCHEMA,
            1,
            json!({
                "family_id": family,
                "grant_id": grant_id(&grant.client_id, &grant.email),
                "client_id": grant.client_id,
                "email": grant.email,
                "subject": grant.subject,
                "issuer": grant.issuer,
                "tenant": grant.tenant,
                "audience": self.config.audience,
                "scopes": grant.scopes,
                "consent": grant.consent,
                "consent_expires_at": grant.consent_expires_at,
                "issued_at": now,
                "expires_at": now + self.config.access_ttl,
                "generation": generation,
                "revoked": false,
                "token_hash": access_hash,
            }),
        )?;
        self.store.put_record(
            &self.config.book,
            &format!("refresh:{refresh_hash}"),
            REFRESH_SCHEMA,
            1,
            json!({
                "family_id": family,
                "grant_id": grant_id(&grant.client_id, &grant.email),
                "client_id": grant.client_id,
                "email": grant.email,
                "subject": grant.subject,
                "issuer": grant.issuer,
                "tenant": grant.tenant,
                "scopes": grant.scopes,
                "consent": grant.consent,
                "consent_expires_at": grant.consent_expires_at,
                "issued_at": now,
                "expires_at": now + self.config.refresh_ttl,
                "generation": generation,
                "status": "active",
                "replaced_by": Value::Null,
                "token_hash": refresh_hash,
            }),
        )?;
        self.mutations += 1;
        self.publish_invalidation("issue", family, generation)?;
        Ok(Issued {
            access_token: access,
            refresh_token: refresh,
            token_type: "Bearer",
            expires_in: self.config.access_ttl,
            scope: grant.scopes.join(" "),
            family_id,
        })
    }

    pub fn refresh(&mut self, client_id: &str, refresh_token: &str) -> Result<Issued> {
        self.check_fence()?;
        let token = bounded(refresh_token)?;
        let token_hash = hash(token);
        let entity = format!("refresh:{token_hash}");
        let record = self
            .store
            .get_optional(&self.config.book, &entity)?
            .context("refresh token is invalid or expired")?;
        if record.fields.get("client_id").and_then(Value::as_str) != Some(client_id) {
            bail!("refresh token does not match client");
        }
        if record.fields.get("status").and_then(Value::as_str) != Some("active") {
            bail!("refresh token has already been rotated");
        }
        let expires = record
            .fields
            .get("expires_at")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        if expires <= now() {
            bail!("refresh token is expired");
        }
        let family = record
            .fields
            .get("family_id")
            .and_then(Value::as_str)
            .context("refresh family is missing")?
            .to_string();
        self.ensure_family_active(&family)?;
        if record
            .fields
            .get("consent")
            .map(|value| !value.is_null())
            .unwrap_or(false)
            && record
                .fields
                .get("consent_expires_at")
                .and_then(Value::as_u64)
                .unwrap_or(0)
                <= now()
        {
            bail!("consent expired");
        }
        let grant = Grant {
            client_id: client_id.into(),
            email: record
                .fields
                .get("email")
                .and_then(Value::as_str)
                .unwrap_or("")
                .into(),
            subject: record
                .fields
                .get("subject")
                .and_then(Value::as_str)
                .map(str::to_string),
            issuer: record
                .fields
                .get("issuer")
                .and_then(Value::as_str)
                .unwrap_or(&self.config.issuer)
                .into(),
            tenant: record
                .fields
                .get("tenant")
                .and_then(Value::as_str)
                .map(str::to_string),
            scopes: record
                .fields
                .get("scopes")
                .and_then(Value::as_array)
                .map(|items| {
                    items
                        .iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default(),
            consent: record
                .fields
                .get("consent")
                .cloned()
                .filter(|value| !value.is_null()),
            consent_expires_at: record
                .fields
                .get("consent_expires_at")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            revision: 0,
            updated_at: now(),
        };
        let generation = record
            .fields
            .get("generation")
            .and_then(Value::as_u64)
            .unwrap_or(0)
            + 1;
        // Consume the old refresh before writing the replacement. A crash here
        // loses a refresh (the client reauthorizes) but can never let two
        // concurrent rotations both win from the same old token.
        let mut consumed = record.fields;
        consumed["status"] = json!("consumed");
        consumed["consumed_at"] = json!(now());
        self.store
            .put_record(&self.config.book, &entity, REFRESH_SCHEMA, 1, consumed)?;
        let issued = self.issue_in_family(&grant, &family, generation)?;
        let new_refresh_hash = hash(&issued.refresh_token);
        let updated = self.store.get(&self.config.book, &entity)?;
        let mut fields = updated.fields;
        fields["replaced_by"] = json!(new_refresh_hash);
        self.store
            .put_record(&self.config.book, &entity, REFRESH_SCHEMA, 1, fields)?;
        self.publish_invalidation("refresh", &family, generation)?;
        Ok(issued)
    }

    pub fn validate(&self, access_token: &str, required_scope: &str) -> Result<Value> {
        let token = bounded(access_token)?;
        if token.starts_with("sk-mycelium-") {
            return self.validate_mycelium_key(token, required_scope);
        }
        if token.starts_with("sk-fpl-") {
            bail!(
                "wrong token audience: Bifrost compatibility keys are not accepted by Mycelium MCP"
            );
        }
        let token_hash = hash(token);
        let record = self
            .store
            .get_optional(&self.config.book, &format!("access:{token_hash}"))?
            .context("missing or invalid bearer token")?;
        if record.fields.get("revoked").and_then(Value::as_bool) == Some(true) {
            bail!("access token is revoked");
        }
        let expires = record
            .fields
            .get("expires_at")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        if expires <= now() {
            bail!("access token expired");
        }
        if record.fields.get("audience").and_then(Value::as_str) != Some(&self.config.audience) {
            bail!("wrong token audience");
        }
        let family = record
            .fields
            .get("family_id")
            .and_then(Value::as_str)
            .context("family missing")?;
        self.ensure_family_active(family)?;
        if record
            .fields
            .get("consent")
            .map(|value| !value.is_null())
            .unwrap_or(false)
            && record
                .fields
                .get("consent_expires_at")
                .and_then(Value::as_u64)
                .unwrap_or(0)
                <= now()
        {
            bail!("consent expired");
        }
        let scopes: Vec<String> = record
            .fields
            .get("scopes")
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        if !scopes.iter().any(|scope| scope == required_scope) {
            bail!("insufficient_scope");
        }
        Ok(json!({
            "valid": true,
            "subject": record.fields.get("subject"),
            "client_id": record.fields.get("client_id"),
            "issuer": record.fields.get("issuer"),
            "audience": record.fields.get("audience"),
            "family_id": family,
            "scopes": scopes,
            "consent": record.fields.get("consent").cloned().unwrap_or(Value::Null),
            "consent_expires_at": record.fields.get("consent_expires_at").cloned().unwrap_or(Value::Null),
            "email": record.fields.get("email").cloned().unwrap_or(Value::Null),
            "tenant": record.fields.get("tenant").cloned().unwrap_or(Value::Null),
            "expires_at": expires,
        }))
    }

    fn validate_mycelium_key(&self, token: &str, required_scope: &str) -> Result<Value> {
        let url = self
            .config
            .key_introspect_url
            .as_deref()
            .context("mycelium key introspection is not configured")?;
        let agent = ureq::AgentBuilder::new()
            .timeout(Duration::from_secs(5))
            .build();
        let response = match agent
            .post(url)
            .set("authorization", &format!("Bearer {token}"))
            .set("content-type", "application/json")
            .send_string("{}")
        {
            Ok(response) => response,
            Err(ureq::Error::Status(401, _)) | Err(ureq::Error::Status(403, _)) => {
                bail!("missing or invalid bearer token")
            }
            Err(error) => bail!("mycelium key introspection unavailable: {error}"),
        };
        ensure!(
            response.status() == 200,
            "mycelium key introspection returned status {}",
            response.status()
        );
        let mut bytes = Vec::new();
        response
            .into_reader()
            .take(256 * 1024)
            .read_to_end(&mut bytes)
            .context("read mycelium key introspection response")?;
        let body: Value = serde_json::from_slice(&bytes)
            .context("mycelium key introspection returned non-JSON")?;
        parse_mycelium_key_view(&self.config, &body, required_scope, now())
    }

    pub fn revoke(&mut self, token: &str) -> Result<Value> {
        self.check_fence()?;
        let token = bounded(token)?;
        let token_hash = hash(token);
        let access = format!("access:{token_hash}");
        let refresh = format!("refresh:{token_hash}");
        let record = self
            .store
            .get_optional(&self.config.book, &access)?
            .or(self.store.get_optional(&self.config.book, &refresh)?);
        let Some(record) = record else {
            // RFC 7009: an unknown token is still a successful revocation.
            return Ok(json!({"revoked": false, "known": false}));
        };
        let family = record
            .fields
            .get("family_id")
            .and_then(Value::as_str)
            .context("family missing")?;
        self.store.put_record(
            &self.config.book,
            &format!("family:{family}"),
            FAMILY_SCHEMA,
            1,
            json!({"revoked_at": now(), "generation": record.fields.get("generation")}),
        )?;
        self.mutations += 1;
        self.publish_invalidation("revoke", family, 0)?;
        Ok(json!({"revoked": true, "known": true, "family_id": family}))
    }

    fn ensure_family_active(&self, family: &str) -> Result<()> {
        let record = self
            .store
            .get(&self.config.book, &format!("family:{family}"))?;
        if record
            .fields
            .get("revoked_at")
            .and_then(Value::as_u64)
            .is_some()
        {
            bail!("token family is revoked");
        }
        Ok(())
    }

    fn check_fence(&self) -> Result<()> {
        let record = self.store.get(&self.config.book, "authority")?;
        let epoch = record
            .fields
            .get("epoch")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        if epoch != self.epoch {
            bail!("authority fence changed: this writer is no longer authoritative");
        }
        Ok(())
    }

    fn write_authority(&mut self) -> Result<()> {
        self.check_fence()?;
        self.store.put_record(
            &self.config.book,
            "authority",
            AUTHORITY_SCHEMA,
            1,
            json!({
                "schema": AUTHORITY_SCHEMA,
                "owner": self.config.owner,
                "epoch": self.epoch,
                "fence": format!("{}:{}", self.config.owner, self.epoch),
                "issuer": self.config.issuer,
                "audience": self.config.audience,
                "resource": self.config.resource,
                "key_id": self.key.as_ref().map(|key| key.kid.clone()).unwrap_or_else(|| "opaque".into()),
                "jwks_digest": self.key.as_ref().map(|key| jwks_digest(std::slice::from_ref(key))).unwrap_or_else(|| hash(b"opaque")),
                "updated_at": now(),
            }),
        )?;
        Ok(())
    }

    fn sign_access(&self, grant: &Grant, family: &str, generation: u64) -> Result<String> {
        if self.config.opaque {
            return Ok(random_token(32));
        }
        let key_view = self.key.as_ref().context("JWT mode has no signing key")?;
        let pem = self
            .secrets
            .lease(&self.config.key_ref, &self.config.key_purpose, 60_000)?;
        let key = EncodingKey::from_rsa_pem(&pem).context("signing key is not RSA PEM")?;
        let now = now();
        let jti = random_token(18);
        let claims = json!({
            "iss": self.config.issuer,
            "aud": self.config.audience,
            "resource": self.config.resource,
            "sub": grant.subject,
            "email": grant.email,
            "tenant": grant.tenant,
            "client_id": grant.client_id,
            "scope": grant.scopes.join(" "),
            "family_id": family,
            "generation": generation,
            "jti": jti,
            "iat": now,
            "exp": now + self.config.access_ttl,
        });
        let mut header = Header::new(jsonwebtoken::Algorithm::RS256);
        header.kid = Some(key_view.kid.clone());
        jsonwebtoken::encode(&header, &claims, &key).context("sign access token")
    }

    fn publish_invalidation(&self, reason: &str, family: &str, generation: u64) -> Result<()> {
        let Some(path) = &self.config.unibus_config else {
            return Ok(());
        };
        let mut config: unibus::client::ClientConfig = serde_json::from_slice(&fs::read(path)?)?;
        config.resolve_token_file(path);
        let client = unibus::client::Client::connect(config)?;
        let message = unibus::Message::new(
            "mcp.oauth.invalidate.v1",
            json!({
                "reason": reason,
                "family_id": family,
                "generation": generation,
                "epoch": self.epoch,
                "issuer": self.config.issuer,
                "at_ms": now() * 1000,
            }),
        );
        client.send(&client.envelope(None, message)?, &[])?;
        Ok(())
    }
}

pub struct Authority {
    inner: Mutex<Engine>,
}

impl Authority {
    pub fn open(config: Config, secrets: Box<dyn SecretSource>) -> Result<Self> {
        Ok(Self {
            inner: Mutex::new(Engine::open(config, secrets)?),
        })
    }

    pub fn health(&self) -> Value {
        self.inner.lock().unwrap().health()
    }

    pub fn jwks(&self) -> Value {
        self.inner.lock().unwrap().jwks()
    }

    pub fn admin_matches(&self, token: &str) -> bool {
        self.inner.lock().unwrap().admin_matches(token)
    }

    pub fn reload_key(&self) -> Result<Value> {
        self.inner.lock().unwrap().reload_key()
    }

    pub fn issue(&self, grant: Grant) -> Result<Issued> {
        self.inner.lock().unwrap().issue(grant)
    }

    pub fn refresh(&self, client_id: &str, refresh_token: &str) -> Result<Issued> {
        self.inner.lock().unwrap().refresh(client_id, refresh_token)
    }

    pub fn validate(&self, token: &str, scope: &str) -> Result<Value> {
        self.inner.lock().unwrap().validate(token, scope)
    }

    pub fn revoke(&self, token: &str) -> Result<Value> {
        self.inner.lock().unwrap().revoke(token)
    }
}

/// Import redacted legacy OAuth state (hashes and metadata only) from one or
/// more gateway `state.json` snapshots. No plaintext token is required or read.
pub fn import_legacy(config: &Config, state_paths: &[PathBuf]) -> Result<Value> {
    let mut store =
        fungos_records::Store::open(&config.records_root, &config.records_root.join("device_id"))?;
    let mut access = 0u64;
    let mut refresh = 0u64;
    let mut families = 0u64;
    for path in state_paths {
        let value: Value = serde_json::from_slice(
            &fs::read(path).with_context(|| format!("read legacy state {}", path.display()))?,
        )
        .with_context(|| format!("parse legacy state {}", path.display()))?;
        for (group, kind) in [("tokens", "access"), ("refresh", "refresh")] {
            let Some(entries) = value.get(group).and_then(Value::as_object) else {
                continue;
            };
            for (token_hash, record) in entries {
                if token_hash.len() < 16 {
                    continue;
                }
                let entity = format!("{kind}:{token_hash}");
                if store.get_optional(&config.book, &entity)?.is_some() {
                    continue;
                }
                let family = format!("legacy-{kind}-{}", &token_hash[..16]);
                if store
                    .get_optional(&config.book, &format!("family:{family}"))?
                    .is_none()
                {
                    store.put_record(
                        &config.book,
                        &format!("family:{family}"),
                        FAMILY_SCHEMA,
                        1,
                        json!({"created_at": now(), "revoked_at": Value::Null, "generation": 0}),
                    )?;
                    families += 1;
                }
                let client_id = record
                    .get("client_id")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let email = record.get("email").and_then(Value::as_str).unwrap_or("");
                let scopes = record.get("scopes").cloned().unwrap_or_else(|| json!([]));
                let common = json!({
                    "family_id": family,
                    "grant_id": grant_id(client_id, email),
                    "client_id": client_id,
                    "email": email,
                    "subject": record.get("subject").cloned().unwrap_or(Value::Null),
                    "issuer": record.get("issuer").and_then(Value::as_str).unwrap_or(&config.issuer),
                    "tenant": record.get("tenant").cloned().unwrap_or(Value::Null),
                    "scopes": scopes,
                    "consent": record.get("consent").cloned().unwrap_or(Value::Null),
                    "consent_expires_at": record.get("consent_expires_at").cloned().unwrap_or(json!(0)),
                    "issued_at": record.get("issued_at").cloned().unwrap_or(json!(now())),
                    "expires_at": record.get("expires_at").cloned().unwrap_or(json!(0)),
                    "token_hash": token_hash,
                });
                let mut fields = common.as_object().cloned().unwrap_or_default();
                if kind == "access" {
                    fields.insert(
                        "audience".into(),
                        record
                            .get("audience")
                            .cloned()
                            .unwrap_or_else(|| json!(config.audience)),
                    );
                    fields.insert("generation".into(), json!(0));
                    fields.insert("revoked".into(), json!(false));
                    store.put_record(
                        &config.book,
                        &entity,
                        ACCESS_SCHEMA,
                        1,
                        Value::Object(fields),
                    )?;
                    access += 1;
                } else {
                    fields.insert("generation".into(), json!(1));
                    fields.insert("status".into(), json!("active"));
                    fields.insert("replaced_by".into(), Value::Null);
                    store.put_record(
                        &config.book,
                        &entity,
                        REFRESH_SCHEMA,
                        1,
                        Value::Object(fields),
                    )?;
                    refresh += 1;
                }
            }
        }
    }
    Ok(json!({"ok": true, "access": access, "refresh": refresh, "families": families}))
}

const MYCELIUM_KEY_SCOPES: &[&str] = &[
    "mcp:read",
    "mcp:dispatch",
    "mcp:interrupt",
    "mcp:tasks:write",
    "mcp:tasks:sensitive",
];

fn bounded_field<'a>(body: &'a Value, name: &str, max: usize) -> Result<&'a str> {
    let value = body
        .get(name)
        .and_then(Value::as_str)
        .with_context(|| format!("mycelium key view is missing {name}"))?;
    ensure!(
        !value.trim().is_empty() && value.len() <= max && !value.chars().any(char::is_control),
        "mycelium key view has invalid {name}"
    );
    Ok(value)
}

fn parse_mycelium_key_view(
    config: &Config,
    body: &Value,
    required_scope: &str,
    now: u64,
) -> Result<Value> {
    ensure!(
        body.get("active").and_then(Value::as_bool) == Some(true),
        "mycelium key is inactive"
    );
    if let Some(status) = body.get("status").and_then(Value::as_str) {
        ensure!(status == "active", "mycelium key status is {status}");
    }
    let aud = bounded_field(body, "aud", 128)?;
    ensure!(aud == config.key_audience, "wrong token audience");
    let iss = bounded_field(body, "iss", 256)?.trim_end_matches('/');
    ensure!(
        iss == config.key_issuer.trim_end_matches('/'),
        "wrong token issuer"
    );
    let resource = bounded_field(body, "resource", 256)?;
    ensure!(resource == config.key_resource, "wrong token resource");
    let key_id = bounded_field(body, "key_id", 128)?;
    let email = bounded_field(body, "email", 254)?;
    let subject = bounded_field(body, "sub", 256)?;
    let client_id = bounded_field(body, "client_id", 256)?;
    let device_id = bounded_field(body, "device_id", 128)?;
    let company_id = bounded_field(body, "company_id", 128)?;
    let project_id = bounded_field(body, "project_id", 160)?;
    let tenant = bounded_field(body, "tenant", 128)?;
    ensure!(
        tenant == company_id,
        "mycelium key tenant is not its company binding"
    );
    if let Some(tenants) = body.get("tenants").and_then(Value::as_array) {
        ensure!(
            tenants.len() == 1 && tenants[0].as_str() == Some(tenant),
            "mycelium key tenants are not its explicit company binding"
        );
    }
    let expires_at = body
        .get("expires_at")
        .and_then(Value::as_u64)
        .context("mycelium key view is missing expires_at")?;
    ensure!(expires_at > now, "mycelium key expired");
    let scopes = body
        .get("scopes")
        .and_then(Value::as_array)
        .context("mycelium key view is missing scopes")?;
    ensure!(
        !scopes.is_empty() && scopes.len() <= MYCELIUM_KEY_SCOPES.len(),
        "mycelium key scopes are invalid"
    );
    let mut normalized_scopes = Vec::with_capacity(scopes.len());
    for scope in scopes {
        let scope = scope
            .as_str()
            .filter(|scope| MYCELIUM_KEY_SCOPES.contains(scope))
            .context("mycelium key contains an unsupported scope")?;
        ensure!(
            !normalized_scopes.iter().any(|existing| existing == scope),
            "mycelium key contains duplicate scopes"
        );
        normalized_scopes.push(scope.to_owned());
    }
    if let Some(scope_text) = body.get("scope").and_then(Value::as_str) {
        ensure!(
            scope_text.split_whitespace().collect::<Vec<_>>() == normalized_scopes,
            "mycelium key scope string does not match its scope list"
        );
    }
    ensure!(
        normalized_scopes
            .iter()
            .any(|scope| scope == required_scope),
        "insufficient_scope"
    );
    let revision = body
        .get("consent_revision")
        .and_then(Value::as_u64)
        .context("mycelium key view is missing consent_revision")?;
    ensure!(
        revision == config.key_consent_revision,
        "consent_revision_mismatch: reauthorize the Mycelium key"
    );
    let consent = body
        .get("consent")
        .and_then(Value::as_array)
        .context("mycelium key view is missing consent")?;
    ensure!(!consent.is_empty(), "mycelium key consent is empty");
    for entry in consent {
        let resource = entry
            .get("resource")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty() && value.len() <= 128)
            .context("mycelium key consent has an invalid resource")?;
        let _ = resource;
        ensure!(
            entry
                .get("revision")
                .and_then(Value::as_u64)
                .is_some_and(|value| value == config.key_consent_revision),
            "consent_revision_mismatch: reauthorize the Mycelium key"
        );
        let operations = entry
            .get("operations")
            .and_then(Value::as_array)
            .context("mycelium key consent is missing operations")?;
        ensure!(
            !operations.is_empty()
                && operations.len() <= 256
                && operations.iter().all(|operation| {
                    operation
                        .as_str()
                        .is_some_and(|value| !value.is_empty() && value.len() <= 128)
                }),
            "mycelium key consent has invalid operations"
        );
    }
    let consent_expires_at = body
        .get("consent_expires_at")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    ensure!(
        consent_expires_at > now,
        "consent_expired: reauthorize the Mycelium key"
    );
    let preset = body
        .get("preset")
        .and_then(Value::as_str)
        .unwrap_or("scoped");
    ensure!(
        matches!(preset, "scoped" | "full_admin"),
        "mycelium key preset is invalid"
    );
    Ok(json!({
        "valid": true,
        "subject": subject,
        "client_id": client_id,
        "issuer": iss,
        "audience": config.audience,
        "family_id": format!("fpl-auth-mycelium-key:{key_id}"),
        "scopes": normalized_scopes,
        "scope": normalized_scopes.join(" "),
        "consent": consent,
        "consent_expires_at": consent_expires_at,
        "consent_revision": config.key_consent_revision,
        "email": email,
        "expires_at": expires_at,
        "tenant": tenant,
        "tenants": [tenant],
        "device_id": device_id,
        "company_id": company_id,
        "project_id": project_id,
        "key_id": key_id,
        "preset": preset,
        "credential_kind": "mycelium_admin_key",
        "method": "fpl-auth-key",
    }))
}

fn load_key(secrets: &dyn SecretSource, config: &Config) -> Result<KeyView> {
    let pem = secrets.lease(&config.key_ref, &config.key_purpose, 60_000)?;
    key_view(&pem)
}

fn load_admin(secrets: &dyn SecretSource, config: &Config) -> Result<Zeroizing<String>> {
    let bytes = secrets.lease(&config.admin_ref, &config.admin_purpose, 60_000)?;
    let text = std::str::from_utf8(&bytes).context("admin token is not UTF-8")?;
    ensure!(!text.trim().is_empty(), "admin token is empty");
    Ok(Zeroizing::new(text.trim().to_string()))
}

fn key_view(pem: &[u8]) -> Result<KeyView> {
    let text = std::str::from_utf8(pem).context("RSA key is not UTF-8 PEM")?;
    let private = RsaPrivateKey::from_pkcs8_pem(text)
        .or_else(|_| RsaPrivateKey::from_pkcs1_pem(text))
        .context("parse RSA private key")?;
    let public = RsaPublicKey::from(&private);
    let n = URL_SAFE_NO_PAD.encode(public.n().to_bytes_be());
    let e = URL_SAFE_NO_PAD.encode(public.e().to_bytes_be());
    let digest = Sha256::digest(public.n().to_bytes_be());
    let kid = format!("mcp-oauth-{}", hex(&digest[..8]));
    Ok(KeyView {
        kid: kid.clone(),
        jwk: json!({"kty":"RSA","use":"sig","alg":"RS256","kid":kid,"n":n,"e":e}),
    })
}

fn grant_id(client_id: &str, email: &str) -> String {
    format!("grant:{}", hash(format!("{client_id}\0{email}").as_bytes()))
}

fn jwks_digest(keys: &[KeyView]) -> String {
    let payload = Value::Array(keys.iter().map(|key| key.jwk.clone()).collect());
    hex(&Sha256::digest(
        serde_json::to_vec(&payload).unwrap_or_default(),
    ))
}

fn bounded(value: &str) -> Result<&str> {
    ensure!(
        !value.is_empty() && value.len() <= MAX_TOKEN_BYTES,
        "token is empty or oversized"
    );
    Ok(value)
}

fn hash(bytes: impl AsRef<[u8]>) -> String {
    hex(&Sha256::digest(bytes.as_ref()))
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0xf) as usize] as char);
    }
    out
}

fn random_token(bytes: usize) -> String {
    let mut value = vec![0u8; bytes];
    OsRng.fill_bytes(&mut value);
    URL_SAFE_NO_PAD.encode(value)
}

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::path::Path;
    use std::sync::Arc;

    struct StaticSecrets {
        values: Mutex<BTreeMap<String, Zeroizing<Vec<u8>>>>,
    }

    impl StaticSecrets {
        fn new(key: &str, admin: &str) -> Self {
            Self {
                values: Mutex::new(BTreeMap::from([
                    (
                        "geode://mcp/oauth/signing-key".into(),
                        Zeroizing::new(key.as_bytes().to_vec()),
                    ),
                    (
                        "geode://mcp/oauth/state-admin".into(),
                        Zeroizing::new(admin.as_bytes().to_vec()),
                    ),
                ])),
            }
        }
        fn rotate(&self, key: &str) {
            self.values.lock().unwrap().insert(
                "geode://mcp/oauth/signing-key".into(),
                Zeroizing::new(key.as_bytes().to_vec()),
            );
        }
    }

    impl SecretSource for StaticSecrets {
        fn lease(
            &self,
            reference: &str,
            _purpose: &str,
            _ttl_ms: u64,
        ) -> Result<Zeroizing<Vec<u8>>> {
            self.values
                .lock()
                .unwrap()
                .get(reference)
                .cloned()
                .with_context(|| format!("no static secret {reference}"))
        }
    }

    fn keypair() -> (String, String) {
        let mut rng = rand_core::OsRng;
        let key = RsaPrivateKey::new(&mut rng, 2048).unwrap();
        let pem = rsa::pkcs8::EncodePrivateKey::to_pkcs8_pem(&key, rsa::pkcs8::LineEnding::LF)
            .unwrap()
            .to_string();
        (pem, "admin-test-token".into())
    }

    fn engine(dir: &Path, secrets: Arc<StaticSecrets>) -> Authority {
        let mut config = Config::new(dir, "test-authority");
        config.access_ttl = 60;
        config.refresh_ttl = 600;
        Authority::open(config, Box::new(secrets)).unwrap()
    }

    fn grant() -> Grant {
        Grant {
            client_id: "client-test".into(),
            email: "canary@fpl.dev".into(),
            subject: Some("subject-test".into()),
            issuer: "https://sso.fpl.dev".into(),
            tenant: Some("fpl".into()),
            scopes: vec!["mcp:read".into(), "mcp:dispatch".into()],
            consent: None,
            consent_expires_at: 0,
            revision: 1,
            updated_at: now(),
        }
    }

    #[test]
    fn issue_validate_refresh_and_revoke() {
        let dir = tempfile::tempdir().unwrap();
        let (pem, admin) = keypair();
        let authority = engine(dir.path(), Arc::new(StaticSecrets::new(&pem, &admin)));
        let issued = authority.issue(grant()).unwrap();
        assert_eq!(
            authority
                .validate(&issued.access_token, "mcp:read")
                .unwrap()["valid"],
            true
        );
        let refreshed = authority
            .refresh("client-test", &issued.refresh_token)
            .unwrap();
        assert_ne!(issued.refresh_token, refreshed.refresh_token);
        assert!(authority
            .refresh("client-test", &issued.refresh_token)
            .is_err());
        authority.revoke(&refreshed.access_token).unwrap();
        assert!(authority
            .validate(&refreshed.access_token, "mcp:read")
            .is_err());
    }

    #[test]
    fn concurrent_refresh_has_one_winner() {
        let dir = tempfile::tempdir().unwrap();
        let (pem, admin) = keypair();
        let authority = Arc::new(engine(
            dir.path(),
            Arc::new(StaticSecrets::new(&pem, &admin)),
        ));
        let issued = authority.issue(grant()).unwrap();
        let first = {
            let authority = Arc::clone(&authority);
            let token = issued.refresh_token.clone();
            std::thread::spawn(move || authority.refresh("client-test", &token).is_ok())
        };
        let second = {
            let authority = Arc::clone(&authority);
            let token = issued.refresh_token.clone();
            std::thread::spawn(move || authority.refresh("client-test", &token).is_ok())
        };
        let wins = [first.join().unwrap(), second.join().unwrap()]
            .into_iter()
            .filter(|ok| *ok)
            .count();
        assert_eq!(wins, 1);
        assert!(authority.validate(&issued.access_token, "mcp:read").is_ok());
    }

    #[test]
    fn restart_keeps_state_and_key_rotation_keeps_previous_jwks() {
        let dir = tempfile::tempdir().unwrap();
        let (pem, admin) = keypair();
        let secrets = Arc::new(StaticSecrets::new(&pem, &admin));
        let authority = engine(dir.path(), Arc::clone(&secrets));
        let issued = authority.issue(grant()).unwrap();
        let old_health = authority.health();
        drop(authority);
        let authority = engine(dir.path(), Arc::clone(&secrets));
        assert!(authority.validate(&issued.access_token, "mcp:read").is_ok());
        assert!(
            authority.health()["epoch"].as_u64().unwrap() > old_health["epoch"].as_u64().unwrap()
        );
        let (new_pem, _) = keypair();
        secrets.rotate(&new_pem);
        let health = authority.reload_key().unwrap();
        let jwks = authority.jwks();
        assert_ne!(health["key_id"], old_health["key_id"]);
        assert_eq!(jwks["keys"].as_array().unwrap().len(), 2);
        assert!(authority.validate(&issued.access_token, "mcp:read").is_ok());
    }

    #[test]
    fn opaque_mode_and_legacy_hash_import_preserve_existing_tokens() {
        let dir = tempfile::tempdir().unwrap();
        let secrets = Arc::new(StaticSecrets::new("", ""));
        let mut config = Config::new(dir.path(), "opaque-test");
        config.opaque = true;
        config.admin_hashes = vec![hash(b"admin-test-token")];
        let authority = Authority::open(config.clone(), Box::new(Arc::clone(&secrets))).unwrap();
        let issued = authority.issue(grant()).unwrap();
        assert!(!issued.access_token.contains('.'));
        assert!(authority.validate(&issued.access_token, "mcp:read").is_ok());
        assert!(authority
            .refresh("client-test", &issued.refresh_token)
            .is_ok());

        let legacy_access = "legacy-access-token";
        let legacy_refresh = "legacy-refresh-token";
        let state = json!({
            "tokens": { hash(legacy_access): {
                "client_id": "legacy-client", "email": "legacy@fpl.dev", "subject": "legacy-subject",
                "issuer": "https://sso.fpl.dev", "tenant": "fpl", "scopes": ["mcp:read"],
                "consent": Value::Null, "consent_expires_at": 0, "issued_at": now(),
                "expires_at": now() + 60, "audience": "https://mcp.fpl.dev/mcp"
            }},
            "refresh": { hash(legacy_refresh): {
                "client_id": "legacy-client", "email": "legacy@fpl.dev", "subject": "legacy-subject",
                "issuer": "https://sso.fpl.dev", "tenant": "fpl", "scopes": ["mcp:read"],
                "consent": Value::Null, "consent_expires_at": 0, "issued_at": now(),
                "expires_at": now() + 600
            }}
        });
        let path = dir.path().join("legacy-state.json");
        fs::write(&path, serde_json::to_vec(&state).unwrap()).unwrap();
        let summary = import_legacy(&config, &[path]).unwrap();
        assert_eq!(summary["access"], 1);
        assert_eq!(summary["refresh"], 1);
        drop(authority);
        let authority = Authority::open(config, Box::new(secrets)).unwrap();
        assert!(authority.validate(legacy_access, "mcp:read").is_ok());
        assert!(authority.refresh("legacy-client", legacy_refresh).is_ok());
    }

    #[test]
    fn lock_prevents_a_second_authority() {
        let dir = tempfile::tempdir().unwrap();
        let (pem, admin) = keypair();
        let secrets = Arc::new(StaticSecrets::new(&pem, &admin));
        let _first = engine(dir.path(), Arc::clone(&secrets));
        let mut config = Config::new(dir.path(), "second");
        config.access_ttl = 60;
        assert!(Authority::open(config, Box::new(secrets)).is_err());
    }
    fn mycelium_key_view(now: u64) -> Value {
        json!({
            "active": true,
            "status": "active",
            "aud": "mycelium-mcp",
            "iss": "https://sso.fpl.dev",
            "resource": "https://mcp.fpl.dev/mcp",
            "sub": "subject-fixture",
            "email": "fixture@example.invalid",
            "key_id": "fixture-key-id",
            "label": "fixture key",
            "client_id": "fpl-auth-mycelium-key:fixture-key-id",
            "device_id": "fixture-desktop",
            "company_id": "fixture-company",
            "project_id": "fixture-company:project",
            "tenant": "fixture-company",
            "tenants": ["fixture-company"],
            "preset": "full_admin",
            "scope": "mcp:read mcp:dispatch mcp:interrupt mcp:tasks:write mcp:tasks:sensitive",
            "scopes": ["mcp:read", "mcp:dispatch", "mcp:interrupt", "mcp:tasks:write", "mcp:tasks:sensitive"],
            "consent": [{"resource": "identity", "operations": ["whoami"], "revision": 8}],
            "consent_revision": 8,
            "consent_expires_at": now + 600,
            "expires_at": now + 600,
        })
    }

    #[test]
    fn static_mycelium_key_requires_live_verified_view_and_explicit_bindings() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = Config::new(dir.path(), "static-key-test");
        config.opaque = true;
        let now = now();
        let view =
            parse_mycelium_key_view(&config, &mycelium_key_view(now), "mcp:read", now).unwrap();
        assert_eq!(view["valid"], true);
        assert_eq!(view["audience"], "https://mcp.fpl.dev/mcp");
        assert_eq!(view["tenant"], "fixture-company");
        assert_eq!(view["device_id"], "fixture-desktop");
        assert_eq!(view["project_id"], "fixture-company:project");
        assert_eq!(view["credential_kind"], "mycelium_admin_key");

        let mut wrong_audience = mycelium_key_view(now);
        wrong_audience["aud"] = json!("bifrost");
        assert!(parse_mycelium_key_view(&config, &wrong_audience, "mcp:read", now).is_err());

        let mut wrong_resource = mycelium_key_view(now);
        wrong_resource["resource"] = json!("https://ai.fpl.dev/mcp");
        assert!(parse_mycelium_key_view(&config, &wrong_resource, "mcp:read", now).is_err());

        let mut no_binding = mycelium_key_view(now);
        no_binding["project_id"] = json!("");
        assert!(parse_mycelium_key_view(&config, &no_binding, "mcp:read", now).is_err());

        let mut expired = mycelium_key_view(now);
        expired["expires_at"] = json!(now - 1);
        assert!(parse_mycelium_key_view(&config, &expired, "mcp:read", now).is_err());

        let mut revoked = mycelium_key_view(now);
        revoked["active"] = json!(false);
        revoked["status"] = json!("revoked");
        assert!(parse_mycelium_key_view(&config, &revoked, "mcp:read", now).is_err());

        let mut old_consent = mycelium_key_view(now);
        old_consent["consent_revision"] = json!(7);
        assert!(parse_mycelium_key_view(&config, &old_consent, "mcp:read", now).is_err());

        assert!(parse_mycelium_key_view(
            &config,
            &mycelium_key_view(now),
            "mcp:tasks:sensitive",
            now
        )
        .is_ok());
        let mut read_only = mycelium_key_view(now);
        read_only["scopes"] = json!(["mcp:read"]);
        read_only["scope"] = json!("mcp:read");
        let error = parse_mycelium_key_view(&config, &read_only, "mcp:tasks:sensitive", now)
            .unwrap_err()
            .to_string();
        assert!(error.contains("insufficient_scope"), "{error}");
    }

    #[test]
    fn authority_static_key_validation_uses_external_introspection_and_rejects_bifrost() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let now = now();
        let body = serde_json::to_vec(&mycelium_key_view(now)).unwrap();
        let expected = "Bearer sk-mycelium-fixture-token";
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut request = Vec::new();
            let mut chunk = [0u8; 1024];
            while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                let size = stream.read(&mut chunk).unwrap();
                if size == 0 {
                    break;
                }
                request.extend_from_slice(&chunk[..size]);
            }
            let text = String::from_utf8_lossy(&request);
            assert!(
                text.to_ascii_lowercase()
                    .contains(&expected.to_ascii_lowercase()),
                "{text}"
            );
            write!(
                stream,
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                body.len()
            )
            .unwrap();
            stream.write_all(&body).unwrap();
        });
        let dir = tempfile::tempdir().unwrap();
        let secrets = Arc::new(StaticSecrets::new("", "admin-fixture"));
        let mut config = Config::new(dir.path(), "static-key-http-test");
        config.opaque = true;
        config.key_introspect_url = Some(format!("http://{address}/api/mycelium/keys/introspect"));
        let authority = Authority::open(config, Box::new(secrets)).unwrap();
        let view = authority
            .validate("sk-mycelium-fixture-token", "mcp:read")
            .unwrap();
        server.join().unwrap();
        assert_eq!(view["valid"], true);
        assert_eq!(view["audience"], "https://mcp.fpl.dev/mcp");
        assert_eq!(view["issuer"], "https://sso.fpl.dev");
        let bifrost_error = authority
            .validate("sk-fpl-fixture.key", "mcp:read")
            .unwrap_err()
            .to_string();
        assert!(
            bifrost_error.contains("wrong token audience"),
            "{bifrost_error}"
        );
        let missing_dir = tempfile::tempdir().unwrap();
        let mut missing = Config::new(missing_dir.path(), "missing-key-config");
        missing.opaque = true;
        let missing_config = Authority::open(
            missing,
            Box::new(Arc::new(StaticSecrets::new("", "admin-fixture"))),
        )
        .unwrap();
        assert!(missing_config
            .validate("sk-mycelium-fixture-token", "mcp:read")
            .is_err());
    }
}
