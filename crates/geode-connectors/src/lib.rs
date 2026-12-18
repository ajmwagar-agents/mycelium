//! Typed connector bridge between the existing FPL Auth Connections vault and
//! native Loam/MCP, mediated by the canonical Geode broker.
//!
//! The broker owns policy and the provider call. A provider access token is
//! leased from FPL Auth's existing encrypted connection store only inside the
//! broker process, used for one upstream operation, and dropped. It is never
//! serialized into a tool result, prompt, VFS, log, or guest environment.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use geode::SecretBytes;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

pub const CONNECTOR_SCHEMA_VERSION: u32 = 1;
pub const CONNECTOR_CAPABILITY_REVISION: u32 = 1;
pub const CONSENT_RESOURCE: &str = "connectors";
const MAX_IDEMPOTENCY_ENTRIES: usize = 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectorStatus {
    Connected,
    Missing,
    Revoked,
    Unauthorized,
    RefreshRequired,
}

impl fmt::Display for ConnectorStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl ConnectorStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Connected => "connected",
            Self::Missing => "missing",
            Self::Revoked => "revoked",
            Self::Unauthorized => "unauthorized",
            Self::RefreshRequired => "refresh_required",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "connected" => Some(Self::Connected),
            "missing" => Some(Self::Missing),
            "revoked" => Some(Self::Revoked),
            "unauthorized" => Some(Self::Unauthorized),
            "refresh_required" => Some(Self::RefreshRequired),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GrantKind {
    Personal,
    Shared,
}

impl GrantKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Personal => "personal",
            Self::Shared => "shared",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ConnectorGrant {
    pub provider: String,
    pub kind: GrantKind,
    /// Explicit owner kind, e.g. `user`, `company`, or `team`.
    pub owner_kind: String,
    /// Explicit owner id: the authenticated principal for personal grants, or
    /// the workspace/company/team id for shared grants.
    pub owner_id: String,
    /// Optional operation allowlist. `None` means all declared operations for
    /// this provider/connection; an empty list grants nothing.
    #[serde(default)]
    pub operations: Option<Vec<String>>,
    #[serde(default)]
    pub expires_at: Option<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ConsentGrant {
    pub resource: String,
    pub operations: Vec<String>,
    /// Must match the broker's current capability catalog revision.
    pub revision: u32,
    #[serde(default)]
    pub expires_at: Option<u64>,
}

/// Internal authorization context. It is never decoded from caller-supplied
/// JSON: the broker constructs it only from a verified signed delegation.
#[derive(Clone, Debug)]
pub struct ConnectorContext {
    pub issuer: String,
    pub subject: String,
    pub principal: String,
    pub tenant: String,
    pub project: Option<String>,
    pub scopes: Vec<String>,
    pub grants: Vec<ConnectorGrant>,
    pub grants_implicit_personal: bool,
    pub consent: Vec<ConsentGrant>,
    pub connection_id: Option<String>,
}

impl ConnectorContext {
    pub fn validate(&self) -> Result<(), ConnectorError> {
        if self.issuer.trim().is_empty()
            || self.subject.trim().is_empty()
            || self.principal.trim().is_empty()
            || self.tenant.trim().is_empty()
        {
            return Err(ConnectorError::Typed {
                status: ConnectorStatus::Unauthorized,
                message: "delegation must carry issuer, subject, principal, and tenant".into(),
            });
        }
        Ok(())
    }

    pub fn has_scope(&self, required: &str) -> bool {
        self.scopes.iter().any(|scope| scope == required)
    }

    fn matching_grant(&self, provider: &str, now: u64) -> Option<ConnectorGrant> {
        if let Some(grant) = self.grants.iter().find(|grant| {
            grant.provider == provider
                && grant.expires_at.is_none_or(|expires| expires > now)
                && (grant.owner_kind != "user") == (grant.kind == GrantKind::Shared)
        }) {
            return Some(grant.clone());
        }
        // Compatible default for a signed delegation that did not carry an
        // explicit grants claim: only the authenticated principal's own personal
        // connection can be selected. Shared grants always require the signed
        // grants claim; an explicit empty grants claim grants nothing.
        if self.grants_implicit_personal {
            return Some(ConnectorGrant {
                provider: provider.to_owned(),
                kind: GrantKind::Personal,
                owner_kind: "user".into(),
                owner_id: self.principal.clone(),
                operations: None,
                expires_at: None,
            });
        }
        None
    }
}

/// The exact delegation format used by the Mycelium MCP OAuth gateway
/// (`scripts/mcp-delegation.mjs`): base64url(JSON claims) + "." +
/// base64url(HMAC-SHA256(secret, body)).
#[derive(Clone, Debug, Deserialize)]
struct DelegationClaims {
    v: u32,
    iss: String,
    aud: String,
    sub: String,
    principal: String,
    #[serde(default)]
    issuer: Option<String>,
    #[serde(default)]
    tenant: Option<String>,
    #[serde(default)]
    project: Option<String>,
    #[serde(default)]
    client_id: Option<String>,
    #[serde(default)]
    scopes: Option<ScopesClaim>,
    #[serde(default)]
    consent: Option<Vec<ConsentGrant>>,
    #[serde(default)]
    grants: Option<Vec<ConnectorGrant>>,
    exp: u64,
    #[serde(default)]
    nbf: Option<u64>,
    #[serde(default)]
    iat: Option<u64>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(untagged)]
enum ScopesClaim {
    List(Vec<String>),
    Text(String),
}

impl ScopesClaim {
    fn into_vec(self) -> Vec<String> {
        match self {
            Self::List(items) => items,
            Self::Text(text) => text.split_ascii_whitespace().map(str::to_owned).collect(),
        }
    }
}

/// Broker-side verifier for short-lived signed delegations. The secret is
/// leased from the canonical Geode store, never from a caller-authored file.
pub struct DelegationVerifier {
    secret: SecretBytes,
    issuer: String,
    audience: String,
    max_ttl_secs: u64,
}

impl fmt::Debug for DelegationVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DelegationVerifier")
            .field("secret", &self.secret)
            .field("issuer", &self.issuer)
            .field("audience", &self.audience)
            .field("max_ttl_secs", &self.max_ttl_secs)
            .finish()
    }
}

impl DelegationVerifier {
    pub fn new(
        secret: SecretBytes,
        issuer: impl Into<String>,
        audience: impl Into<String>,
        max_ttl_secs: u64,
    ) -> Result<Self, ConnectorError> {
        let secret_value = secret.expose();
        if secret_value.len() < 32 {
            return Err(ConnectorError::Invalid(
                "delegation secret must be at least 32 bytes".into(),
            ));
        }
        let issuer = issuer.into();
        let audience = audience.into();
        if issuer.trim().is_empty() || audience.trim().is_empty() {
            return Err(ConnectorError::Invalid(
                "delegation issuer and audience are required".into(),
            ));
        }
        Ok(Self {
            secret,
            issuer,
            audience,
            max_ttl_secs: max_ttl_secs.max(1),
        })
    }

    pub fn verify(&self, token: &str, now: u64) -> Result<ConnectorContext, ConnectorError> {
        let unauthorized = |message: &str| ConnectorError::Typed {
            status: ConnectorStatus::Unauthorized,
            message: message.to_owned(),
        };
        let token = token.trim();
        let mut parts = token.split('.');
        let (Some(body), Some(mac_b64), None) = (parts.next(), parts.next(), parts.next()) else {
            return Err(unauthorized("delegation must be a single signed token"));
        };
        if body.is_empty() || mac_b64.is_empty() || body.len() > 16 * 1024 {
            return Err(unauthorized("delegation token is malformed"));
        }
        let mac_bytes = URL_SAFE_NO_PAD
            .decode(mac_b64)
            .map_err(|_| unauthorized("delegation signature is malformed"))?;
        let mut hmac = Hmac::<Sha256>::new_from_slice(self.secret.expose())
            .map_err(|_| unauthorized("delegation verifier is unavailable"))?;
        hmac.update(body.as_bytes());
        hmac.verify_slice(&mac_bytes)
            .map_err(|_| unauthorized("delegation signature is invalid"))?;
        let claims_body = URL_SAFE_NO_PAD
            .decode(body)
            .map_err(|_| unauthorized("delegation payload is malformed"))?;
        let claims: DelegationClaims = serde_json::from_slice(&claims_body)
            .map_err(|_| unauthorized("delegation claims are malformed"))?;
        if claims.v != 1 {
            return Err(unauthorized("delegation version is not supported"));
        }
        if claims.iss != self.issuer {
            return Err(unauthorized("delegation issuer is not trusted"));
        }
        if claims.aud != self.audience {
            return Err(unauthorized("delegation audience is not this broker"));
        }
        if claims.exp <= now {
            return Err(unauthorized("delegation has expired"));
        }
        if claims.exp.saturating_sub(now) > self.max_ttl_secs {
            return Err(unauthorized("delegation lifetime exceeds broker bound"));
        }
        if claims.nbf.is_some_and(|nbf| nbf > now.saturating_add(60)) {
            return Err(unauthorized("delegation is not valid yet"));
        }
        if claims.iat.is_some_and(|iat| iat > now.saturating_add(60)) {
            return Err(unauthorized("delegation issue time is in the future"));
        }
        let issuer = claims
            .issuer
            .filter(|value| !value.trim().is_empty())
            .ok_or_else(|| unauthorized("delegation is missing the SSO issuer"))?;
        let tenant = claims
            .tenant
            .filter(|value| !value.trim().is_empty())
            .ok_or_else(|| unauthorized("delegation is missing tenant"))?;
        if claims.sub.trim().is_empty() || claims.principal.trim().is_empty() {
            return Err(unauthorized("delegation is missing subject or principal"));
        }
        let grants_implicit_personal = claims.grants.is_none();
        let grants = claims.grants.unwrap_or_default();
        let scopes = claims.scopes.map(ScopesClaim::into_vec).unwrap_or_default();
        let consent = claims.consent.unwrap_or_default();
        // Validate explicit grants cannot claim a non-user owner as personal or
        // a user owner as shared.
        for grant in &grants {
            let is_shared = grant.kind == GrantKind::Shared;
            if (grant.owner_kind != "user") != is_shared
                || grant.provider.trim().is_empty()
                || grant.owner_id.trim().is_empty()
            {
                return Err(unauthorized("delegation contains an invalid grant binding"));
            }
        }
        let ctx = ConnectorContext {
            issuer,
            subject: claims.sub,
            principal: claims.principal,
            tenant,
            project: claims.project.filter(|value| !value.trim().is_empty()),
            scopes,
            grants,
            grants_implicit_personal,
            consent,
            connection_id: None,
        };
        ctx.validate()?;
        let _ = claims.client_id;
        Ok(ctx)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Capability {
    pub id: String,
    pub provider: String,
    pub operation: String,
    /// `read` or `write`.
    pub effect: String,
    pub description: String,
    #[serde(default)]
    pub required_scope: String,
    #[serde(default)]
    pub required_oauth_scopes: Vec<String>,
    #[serde(default)]
    pub idempotent: bool,
    #[serde(default)]
    pub input_schema: Value,
}

#[derive(Clone, Debug)]
pub struct ConnectionView {
    pub provider: String,
    pub status: ConnectorStatus,
    pub connection_id: Option<String>,
    pub provider_subject: Option<String>,
    pub username: Option<String>,
    pub owner_kind: Option<String>,
    pub owner_id: Option<String>,
    pub grant: Option<String>,
    pub scopes: Vec<String>,
    pub capabilities: Vec<Capability>,
}

#[derive(Clone, Debug)]
pub struct ConnectorList {
    pub status: ConnectorStatus,
    pub connection: Option<ConnectionView>,
    pub tools: Vec<Capability>,
}

#[derive(Clone, Debug)]
pub struct Authorization {
    pub status: ConnectorStatus,
    pub message: Option<String>,
    pub connection_id: Option<String>,
    pub provider_subject: Option<String>,
    pub username: Option<String>,
    pub owner_kind: Option<String>,
    pub owner_id: Option<String>,
    pub scopes: Vec<String>,
    pub access_token: Option<SecretBytes>,
}

impl Authorization {
    pub fn connected_token(mut self) -> Result<SecretBytes, ConnectorError> {
        match self.status {
            ConnectorStatus::Connected => self.access_token.take().ok_or_else(|| {
                ConnectorError::Unavailable("auth authority returned no token".into())
            }),
            other => Err(ConnectorError::from_status(other, self.message)),
        }
    }
}

#[derive(Clone, Debug)]
pub struct InvokeResult {
    pub status: ConnectorStatus,
    pub provider: String,
    pub operation: String,
    pub data: Value,
    pub replayed: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ConnectorError {
    #[error("connector status {status}: {message}")]
    Typed {
        status: ConnectorStatus,
        message: String,
    },
    #[error("connector operation is not declared: {0}")]
    NotFound(String),
    #[error("invalid connector request: {0}")]
    Invalid(String),
    #[error("connector unavailable: {0}")]
    Unavailable(String),
}

impl ConnectorError {
    pub fn from_status(status: ConnectorStatus, message: Option<String>) -> Self {
        match status {
            ConnectorStatus::Connected => Self::Unavailable(
                message.unwrap_or_else(|| "connector reported connected without a result".into()),
            ),
            other => Self::Typed {
                status: other,
                message: message.unwrap_or_else(|| other.as_str().to_owned()),
            },
        }
    }

    pub fn status(&self) -> Option<ConnectorStatus> {
        match self {
            Self::Typed { status, .. } => Some(*status),
            Self::NotFound(_) => Some(ConnectorStatus::Missing),
            Self::Invalid(_) | Self::Unavailable(_) => None,
        }
    }

    pub fn status_name(&self) -> &'static str {
        match self {
            Self::Typed { status, .. } => status.as_str(),
            Self::NotFound(_) => ConnectorStatus::Missing.as_str(),
            Self::Invalid(_) => "unauthorized",
            Self::Unavailable(_) => "unauthorized",
        }
    }
}

/// FPL Auth's existing encrypted provider vault behind a narrow typed API.
pub trait CredentialSource: Send + Sync {
    fn status(
        &self,
        ctx: &ConnectorContext,
        provider: &str,
        grant: Option<&ConnectorGrant>,
        required_scopes: &[String],
    ) -> Result<Authorization, ConnectorError>;

    fn authorize(
        &self,
        ctx: &ConnectorContext,
        provider: &str,
        grant: &ConnectorGrant,
        required_oauth_scopes: &[String],
    ) -> Result<Authorization, ConnectorError>;
}

pub trait ProviderAdapter: Send + Sync {
    fn provider(&self) -> &str;
    fn capabilities(&self) -> Vec<Capability>;
    fn invoke(
        &self,
        operation: &str,
        args: &Value,
        access_token: &SecretBytes,
    ) -> Result<Value, ConnectorError>;
}

/// A secret string that cannot leak through Debug or Serialize accidentally.
pub struct ClientSecret(Zeroizing<String>);

impl ClientSecret {
    pub fn new(value: impl Into<String>) -> Self {
        Self(Zeroizing::new(value.into()))
    }

    fn expose(&self) -> &str {
        self.0.as_str()
    }
}

impl fmt::Debug for ClientSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ClientSecret(***redacted***)")
    }
}

/// Existing FPL Auth `/credentials/connector/*` client.
pub struct FplAuthClient {
    base_url: String,
    client_secret: ClientSecret,
    agent: ureq::Agent,
}

impl fmt::Debug for FplAuthClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FplAuthClient")
            .field("base_url", &self.base_url)
            .field("client_secret", &self.client_secret)
            .finish()
    }
}

impl FplAuthClient {
    pub fn new(base_url: impl Into<String>, client_secret: impl Into<String>) -> Self {
        let agent = ureq::AgentBuilder::new()
            .timeout_connect(Duration::from_secs(3))
            .timeout(Duration::from_secs(10))
            .redirects(0)
            .build();
        Self {
            base_url: base_url.into().trim_end_matches('/').to_owned(),
            client_secret: ClientSecret::new(client_secret),
            agent,
        }
    }

    fn request_body(
        &self,
        ctx: &ConnectorContext,
        provider: &str,
        grant: Option<&ConnectorGrant>,
        required_scopes: &[String],
    ) -> Value {
        let (owner_kind, owner_id, grant_kind) = grant
            .map(|grant| {
                (
                    Some(grant.owner_kind.clone()),
                    Some(grant.owner_id.clone()),
                    Some(grant.kind.as_str().to_owned()),
                )
            })
            .unwrap_or((None, None, None));
        json!({
            "email": ctx.principal,
            "oidc_issuer": ctx.issuer,
            "oidc_subject": ctx.subject,
            "provider": provider,
            "connection_id": ctx.connection_id,
            "owner_kind": owner_kind,
            "owner_id": owner_id,
            "billing_company_id": ctx.tenant,
            "project_id": ctx.project,
            "grant": grant_kind,
            "required_scopes": required_scopes,
            "purpose": format!("connector:{provider}"),
        })
    }

    fn call(&self, path: &str, body: &Value) -> Result<Value, ConnectorError> {
        let url = format!("{}{}", self.base_url, path);
        let response = self
            .agent
            .post(&url)
            .set(
                "authorization",
                &format!("Bearer {}", self.client_secret.expose()),
            )
            .set("accept", "application/json")
            .send_json(body.clone());
        let response = match response {
            Ok(response) => response,
            Err(ureq::Error::Status(status, _response)) => {
                if status == 401 || status == 403 {
                    return Err(ConnectorError::Typed {
                        status: ConnectorStatus::Unauthorized,
                        message: "credential client is not authorized for this connector".into(),
                    });
                }
                return Err(ConnectorError::Unavailable(format!(
                    "fpl-auth connector endpoint returned HTTP {status}"
                )));
            }
            Err(_) => {
                return Err(ConnectorError::Unavailable(
                    "fpl-auth connector endpoint is unreachable".into(),
                ))
            }
        };
        let text = response.into_string().map_err(|_| {
            ConnectorError::Unavailable("fpl-auth connector response was unreadable".into())
        })?;
        // Never include the body in an error: a connected response may contain a
        // short-lived token.
        serde_json::from_str(&text).map_err(|_| {
            ConnectorError::Unavailable("fpl-auth connector response was invalid".into())
        })
    }

    fn parse_authorization(value: Value) -> Result<Authorization, ConnectorError> {
        let status = value
            .get("status")
            .and_then(Value::as_str)
            .and_then(ConnectorStatus::parse)
            .ok_or_else(|| ConnectorError::Unavailable("fpl-auth status was missing".into()))?;
        let message = value
            .get("message")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let access_token = value
            .get("access_token")
            .and_then(Value::as_str)
            .map(|token| SecretBytes::from(token.to_owned()));
        Ok(Authorization {
            status,
            message,
            connection_id: value
                .get("connection_id")
                .and_then(Value::as_str)
                .map(str::to_owned),
            provider_subject: value
                .get("provider_subject")
                .and_then(Value::as_str)
                .map(str::to_owned),
            username: value
                .get("username")
                .and_then(Value::as_str)
                .map(str::to_owned),
            owner_kind: value
                .get("owner_kind")
                .and_then(Value::as_str)
                .map(str::to_owned),
            owner_id: value
                .get("owner_id")
                .and_then(Value::as_str)
                .map(str::to_owned),
            scopes: value
                .get("scopes")
                .and_then(Value::as_array)
                .map(|items| {
                    items
                        .iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default(),
            access_token,
        })
    }
}

impl CredentialSource for FplAuthClient {
    fn status(
        &self,
        ctx: &ConnectorContext,
        provider: &str,
        grant: Option<&ConnectorGrant>,
        required_scopes: &[String],
    ) -> Result<Authorization, ConnectorError> {
        let body = self.request_body(ctx, provider, grant, required_scopes);
        let value = self.call("/credentials/connector/status", &body)?;
        Self::parse_authorization(value)
    }

    fn authorize(
        &self,
        ctx: &ConnectorContext,
        provider: &str,
        grant: &ConnectorGrant,
        required_oauth_scopes: &[String],
    ) -> Result<Authorization, ConnectorError> {
        let body = self.request_body(ctx, provider, Some(grant), required_oauth_scopes);
        let value = self.call("/credentials/connector/authorize", &body)?;
        Self::parse_authorization(value)
    }
}

/// GitHub API adapter. The token is used only as an Authorization header in
/// this process; no response or error contains it.
pub struct GitHubAdapter {
    api_url: String,
    agent: ureq::Agent,
}

impl GitHubAdapter {
    pub fn new(api_url: impl Into<String>) -> Self {
        let agent = ureq::AgentBuilder::new()
            .timeout_connect(Duration::from_secs(5))
            .timeout(Duration::from_secs(20))
            .redirects(0)
            .build();
        Self {
            api_url: api_url.into().trim_end_matches('/').to_owned(),
            agent,
        }
    }

    fn validate_repo(repo: &str) -> Result<(), ConnectorError> {
        let mut parts = repo.split('/');
        let owner = parts.next().unwrap_or_default();
        let name = parts.next().unwrap_or_default();
        let valid_part = |part: &str| {
            !part.is_empty()
                && part.len() <= 100
                && part
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
                && part != "."
                && part != ".."
        };
        if parts.next().is_some() || !valid_part(owner) || !valid_part(name) {
            return Err(ConnectorError::Invalid(
                "repo must be a bounded owner/name pair".into(),
            ));
        }
        Ok(())
    }

    fn request(
        &self,
        method: &str,
        path: &str,
        access_token: &SecretBytes,
        body: Option<Value>,
    ) -> Result<Value, ConnectorError> {
        let token = access_token
            .expose_str()
            .map_err(|_| ConnectorError::Typed {
                status: ConnectorStatus::Unauthorized,
                message: "provider token was not UTF-8".into(),
            })?;
        let url = format!("{}{}", self.api_url, path);
        let response = match method {
            "GET" => self
                .agent
                .get(&url)
                .set("authorization", &format!("Bearer {token}"))
                .set("accept", "application/vnd.github+json")
                .set("user-agent", "geode-connector")
                .call(),
            "POST" => {
                let request = self
                    .agent
                    .post(&url)
                    .set("authorization", &format!("Bearer {token}"))
                    .set("accept", "application/vnd.github+json")
                    .set("user-agent", "geode-connector");
                match body {
                    Some(body) => request.send_json(body),
                    None => request.send_json(json!({})),
                }
            }
            _ => {
                return Err(ConnectorError::Invalid("unsupported method".into()));
            }
        };
        let response = match response {
            Ok(response) => response,
            Err(ureq::Error::Status(status, _)) => {
                return Err(ConnectorError::Unavailable(format!(
                    "GitHub API returned HTTP {status}"
                )))
            }
            Err(_) => {
                return Err(ConnectorError::Unavailable(
                    "GitHub API is unreachable".into(),
                ))
            }
        };
        let text = response.into_string().map_err(|_| {
            ConnectorError::Unavailable("GitHub API response was unreadable".into())
        })?;
        let mut value: Value = serde_json::from_str(&text)
            .map_err(|_| ConnectorError::Unavailable("GitHub API response was invalid".into()))?;
        // Defensive redaction if an upstream ever echoes the bearer token.
        redact_value(&mut value, token.as_bytes());
        Ok(value)
    }
}

fn redact_value(value: &mut Value, secret: &[u8]) {
    if secret.is_empty() {
        return;
    }
    let Ok(secret) = std::str::from_utf8(secret) else {
        return;
    };
    match value {
        Value::String(text) => {
            if text.contains(secret) {
                *text = text.replace(secret, "[redacted]");
            }
        }
        Value::Array(items) => {
            for item in items {
                redact_value(item, secret.as_bytes());
            }
        }
        Value::Object(map) => {
            for item in map.values_mut() {
                redact_value(item, secret.as_bytes());
            }
        }
        _ => {}
    }
}

impl ProviderAdapter for GitHubAdapter {
    fn provider(&self) -> &str {
        "github"
    }

    fn capabilities(&self) -> Vec<Capability> {
        vec![
            Capability {
                id: "github.identity".into(),
                provider: "github".into(),
                operation: "identity".into(),
                effect: "read".into(),
                description: "Read the connected GitHub identity (login and numeric id).".into(),
                required_scope: "mcp:read".into(),
                required_oauth_scopes: vec!["read:user".into(), "user".into(), "user:email".into()],
                idempotent: true,
                input_schema: json!({"type":"object","properties":{},"additionalProperties":false}),
            },
            Capability {
                id: "github.repo.get".into(),
                provider: "github".into(),
                operation: "repo.get".into(),
                effect: "read".into(),
                description: "Read metadata for an explicitly named GitHub repository.".into(),
                required_scope: "mcp:read".into(),
                required_oauth_scopes: vec!["repo".into()],
                idempotent: true,
                input_schema: json!({
                    "type":"object",
                    "properties":{"repo":{"type":"string","pattern":"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$"}},
                    "required":["repo"],
                    "additionalProperties":false
                }),
            },
            Capability {
                id: "github.issue.create".into(),
                provider: "github".into(),
                operation: "issue.create".into(),
                effect: "write".into(),
                description: "Create an issue in an explicitly named sandbox GitHub repository."
                    .into(),
                required_scope: "mcp:dispatch".into(),
                required_oauth_scopes: vec!["repo".into()],
                idempotent: false,
                input_schema: json!({
                    "type":"object",
                    "properties":{
                        "repo":{"type":"string","pattern":"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$"},
                        "title":{"type":"string","minLength":1,"maxLength":256},
                        "body":{"type":"string","maxLength":8192}
                    },
                    "required":["repo","title"],
                    "additionalProperties":false
                }),
            },
        ]
    }

    fn invoke(
        &self,
        operation: &str,
        args: &Value,
        access_token: &SecretBytes,
    ) -> Result<Value, ConnectorError> {
        match operation {
            "identity" | "github.identity" => {
                let value = self.request("GET", "/user", access_token, None)?;
                Ok(json!({
                    "id": value.get("id").cloned().unwrap_or(Value::Null),
                    "login": value.get("login").cloned().unwrap_or(Value::Null),
                    "name": value.get("name").cloned().unwrap_or(Value::Null),
                }))
            }
            "repo.get" | "github.repo.get" => {
                let repo = args
                    .get("repo")
                    .and_then(Value::as_str)
                    .ok_or_else(|| ConnectorError::Invalid("repo is required".into()))?;
                Self::validate_repo(repo)?;
                let value = self.request("GET", &format!("/repos/{repo}"), access_token, None)?;
                Ok(json!({
                    "full_name": value.get("full_name").cloned().unwrap_or(Value::Null),
                    "private": value.get("private").cloned().unwrap_or(Value::Null),
                    "default_branch": value.get("default_branch").cloned().unwrap_or(Value::Null),
                    "archived": value.get("archived").cloned().unwrap_or(Value::Null),
                }))
            }
            "issue.create" | "github.issue.create" => {
                let repo = args
                    .get("repo")
                    .and_then(Value::as_str)
                    .ok_or_else(|| ConnectorError::Invalid("repo is required".into()))?;
                Self::validate_repo(repo)?;
                let title = args
                    .get("title")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|title| !title.is_empty() && title.len() <= 256)
                    .ok_or_else(|| ConnectorError::Invalid("title is required".into()))?;
                let mut body = json!({"title": title});
                if let Some(text) = args.get("body").and_then(Value::as_str) {
                    if text.len() > 8192 {
                        return Err(ConnectorError::Invalid("body is too long".into()));
                    }
                    body["body"] = json!(text);
                }
                let value = self.request(
                    "POST",
                    &format!("/repos/{repo}/issues"),
                    access_token,
                    Some(body),
                )?;
                Ok(json!({
                    "number": value.get("number").cloned().unwrap_or(Value::Null),
                    "html_url": value.get("html_url").cloned().unwrap_or(Value::Null),
                    "state": value.get("state").cloned().unwrap_or(Value::Null),
                    "title": value.get("title").cloned().unwrap_or(Value::Null),
                }))
            }
            other => Err(ConnectorError::NotFound(format!("github.{other}"))),
        }
    }
}

#[derive(Clone)]
struct CachedResult {
    inserted_at: u64,
    result: Value,
}

/// The canonical broker. It owns discovery filtering and re-checks the complete
/// principal/tenant/scope/grant/consent tuple at invocation.
pub struct ConnectorBroker {
    credentials: Box<dyn CredentialSource>,
    providers: BTreeMap<String, Box<dyn ProviderAdapter>>,
    idempotency: Mutex<BTreeMap<String, CachedResult>>,
    delegation: Option<DelegationVerifier>,
}

impl ConnectorBroker {
    pub fn new(credentials: Box<dyn CredentialSource>) -> Self {
        Self {
            credentials,
            providers: BTreeMap::new(),
            idempotency: Mutex::new(BTreeMap::new()),
            delegation: None,
        }
    }

    pub fn with_delegation_verifier(mut self, verifier: DelegationVerifier) -> Self {
        self.delegation = Some(verifier);
        self
    }

    fn verify_delegation(&self, token: &str) -> Result<ConnectorContext, ConnectorError> {
        let Some(verifier) = &self.delegation else {
            return Err(ConnectorError::Typed {
                status: ConnectorStatus::Unauthorized,
                message: "signed delegation verification is not configured".into(),
            });
        };
        verifier.verify(token, Self::now())
    }

    pub fn with_provider(mut self, provider: Box<dyn ProviderAdapter>) -> Self {
        self.providers
            .insert(provider.provider().to_owned(), provider);
        self
    }

    pub fn with_github(self, api_url: impl Into<String>) -> Self {
        self.with_provider(Box::new(GitHubAdapter::new(api_url)))
    }

    fn consent_allows(ctx: &ConnectorContext, capability: &Capability, now: u64) -> bool {
        ctx.consent.iter().any(|entry| {
            let resource_matches = entry.resource == CONSENT_RESOURCE
                || entry.resource == capability.provider
                || entry.resource == capability.id;
            resource_matches
                && entry.revision == CONNECTOR_CAPABILITY_REVISION
                && entry.expires_at.is_none_or(|expires| expires > now)
                && entry.operations.iter().any(|operation| {
                    operation == "*"
                        || operation == &capability.id
                        || operation == &capability.operation
                })
        })
    }

    fn grant_allows(grant: &ConnectorGrant, capability: &Capability, now: u64) -> bool {
        if grant.expires_at.is_some_and(|expires| expires <= now) {
            return false;
        }
        match &grant.operations {
            None => true,
            Some(operations) => operations.iter().any(|operation| {
                operation == "*"
                    || operation == &capability.id
                    || operation == &capability.operation
            }),
        }
    }

    fn now() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_secs())
            .unwrap_or(0)
    }

    /// Connection status/list and typed tool discovery from a broker-verified
    /// signed delegation. Caller-authored context is never accepted.
    pub fn list(&self, delegation: &str) -> Result<ConnectorList, ConnectorError> {
        let ctx = self.verify_delegation(delegation)?;
        self.list_ctx(&ctx)
    }

    fn list_ctx(&self, ctx: &ConnectorContext) -> Result<ConnectorList, ConnectorError> {
        ctx.validate()?;
        let now = Self::now();
        let provider = self
            .providers
            .keys()
            .next()
            .cloned()
            .ok_or_else(|| ConnectorError::Unavailable("no connectors configured".into()))?;
        let grant = ctx.matching_grant(&provider, now);
        // Status is still queried for a missing grant so the caller gets an
        // explicit unauthorized/missing result rather than a silent empty list.
        let mut authorization = self
            .credentials
            .status(ctx, &provider, grant.as_ref(), &[])?;
        if grant.is_none() && authorization.status == ConnectorStatus::Connected {
            authorization.status = ConnectorStatus::Unauthorized;
        }
        let adapter = self.providers.get(&provider).expect("provider exists");
        let mut tools = Vec::new();
        if authorization.status == ConnectorStatus::Connected {
            let Some(grant) = grant else {
                let connection = self.connection_view(&provider, &authorization, Vec::new());
                return Ok(ConnectorList {
                    status: ConnectorStatus::Unauthorized,
                    connection: Some(connection),
                    tools,
                });
            };
            for capability in adapter.capabilities() {
                if !ctx.has_scope(&capability.required_scope) {
                    continue;
                }
                if !Self::grant_allows(&grant, &capability, now) {
                    continue;
                }
                if !Self::consent_allows(ctx, &capability, now) {
                    continue;
                }
                let scopes_ok = authorization.scopes.iter().any(|scope| {
                    capability
                        .required_oauth_scopes
                        .iter()
                        .any(|required| scope == required)
                }) || capability.required_oauth_scopes.is_empty();
                if !scopes_ok {
                    continue;
                }
                tools.push(capability);
            }
        }
        let connection = self.connection_view(&provider, &authorization, tools.clone());
        Ok(ConnectorList {
            status: authorization.status,
            connection: Some(connection),
            tools,
        })
    }

    fn connection_view(
        &self,
        provider: &str,
        auth: &Authorization,
        capabilities: Vec<Capability>,
    ) -> ConnectionView {
        ConnectionView {
            provider: provider.to_owned(),
            status: auth.status,
            connection_id: auth.connection_id.clone(),
            provider_subject: auth.provider_subject.clone(),
            username: auth.username.clone(),
            owner_kind: auth.owner_kind.clone(),
            owner_id: auth.owner_id.clone(),
            grant: auth.owner_kind.as_deref().map(|kind| {
                if kind == "user" {
                    "personal".to_owned()
                } else {
                    "shared".to_owned()
                }
            }),
            scopes: auth.scopes.clone(),
            capabilities,
        }
    }

    /// Invoke one typed operation from a broker-verified signed delegation.
    /// Every check runs again at the invocation boundary; a previously listed
    /// tool is never authorization by itself.
    pub fn invoke(
        &self,
        delegation: &str,
        provider: &str,
        operation: &str,
        args: &Value,
        idempotency_key: Option<&str>,
    ) -> Result<InvokeResult, ConnectorError> {
        let ctx = self.verify_delegation(delegation)?;
        self.invoke_ctx(&ctx, provider, operation, args, idempotency_key)
    }

    fn invoke_ctx(
        &self,
        ctx: &ConnectorContext,
        provider: &str,
        operation: &str,
        args: &Value,
        idempotency_key: Option<&str>,
    ) -> Result<InvokeResult, ConnectorError> {
        ctx.validate()?;
        let now = Self::now();
        let adapter = self
            .providers
            .get(provider)
            .ok_or_else(|| ConnectorError::NotFound(provider.to_owned()))?;
        let normalized = operation
            .strip_prefix(&format!("{provider}."))
            .unwrap_or(operation);
        let capability = adapter
            .capabilities()
            .into_iter()
            .find(|capability| capability.operation == normalized || capability.id == operation)
            .ok_or_else(|| ConnectorError::NotFound(format!("{provider}.{normalized}")))?;
        if !ctx.has_scope(&capability.required_scope) {
            return Err(ConnectorError::Typed {
                status: ConnectorStatus::Unauthorized,
                message: format!("caller lacks scope {}", capability.required_scope),
            });
        }
        let grant = ctx
            .matching_grant(provider, now)
            .ok_or_else(|| ConnectorError::Typed {
                status: ConnectorStatus::Unauthorized,
                message: "no explicit personal/shared grant for this provider".into(),
            })?;
        if !Self::grant_allows(&grant, &capability, now) {
            return Err(ConnectorError::Typed {
                status: ConnectorStatus::Unauthorized,
                message: "explicit grant does not include this operation".into(),
            });
        }
        if !Self::consent_allows(ctx, &capability, now) {
            return Err(ConnectorError::Typed {
                status: ConnectorStatus::Unauthorized,
                message: "current consent does not include this operation".into(),
            });
        }
        let cache_key = idempotency_key.map(|key| {
            let mut hasher = Sha256::new();
            hasher.update(ctx.issuer.as_bytes());
            hasher.update([0]);
            hasher.update(ctx.subject.as_bytes());
            hasher.update([0]);
            hasher.update(ctx.tenant.as_bytes());
            hasher.update([0]);
            hasher.update(ctx.project.as_deref().unwrap_or("").as_bytes());
            hasher.update([0]);
            hasher.update(provider.as_bytes());
            hasher.update([0]);
            hasher.update(capability.id.as_bytes());
            hasher.update([0]);
            hasher.update(key.as_bytes());
            format!("{:x}", hasher.finalize())
        });
        if let Some(key) = &cache_key {
            if let Ok(cache) = self.idempotency.lock() {
                if let Some(cached) = cache.get(key) {
                    return Ok(InvokeResult {
                        status: ConnectorStatus::Connected,
                        provider: provider.to_owned(),
                        operation: capability.operation.clone(),
                        data: cached.result.clone(),
                        replayed: true,
                    });
                }
            }
        }
        let authorization =
            self.credentials
                .authorize(ctx, provider, &grant, &capability.required_oauth_scopes)?;
        if authorization.status != ConnectorStatus::Connected {
            return Err(ConnectorError::from_status(
                authorization.status,
                authorization.message,
            ));
        }
        // Double-check that FPL Auth resolved exactly the explicit grant we asked
        // for. A personal request must never silently use a shared connection.
        let expected_owner_kind = grant.owner_kind.as_str();
        let expected_owner_id = grant.owner_id.as_str();
        if authorization.owner_kind.as_deref() != Some(expected_owner_kind)
            || authorization.owner_id.as_deref() != Some(expected_owner_id)
        {
            return Err(ConnectorError::Typed {
                status: ConnectorStatus::Unauthorized,
                message: "resolved connection owner does not match explicit grant".into(),
            });
        }
        let token = authorization.connected_token()?;
        let data = adapter.invoke(normalized, args, &token)?;
        if let Some(key) = cache_key {
            if let Ok(mut cache) = self.idempotency.lock() {
                if cache.len() >= MAX_IDEMPOTENCY_ENTRIES {
                    if let Some(oldest) = cache
                        .iter()
                        .min_by_key(|(_, cached)| cached.inserted_at)
                        .map(|(key, _)| key.clone())
                    {
                        cache.remove(&oldest);
                    }
                }
                cache.insert(
                    key,
                    CachedResult {
                        inserted_at: now,
                        result: data.clone(),
                    },
                );
            }
        }
        Ok(InvokeResult {
            status: ConnectorStatus::Connected,
            provider: provider.to_owned(),
            operation: capability.operation,
            data,
            replayed: false,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    struct FixtureSource {
        connections: Mutex<HashMap<(String, String), FixtureConnection>>,
        calls: AtomicUsize,
    }

    #[derive(Clone)]
    struct FixtureConnection {
        token: String,
        status: ConnectorStatus,
        owner_kind: String,
        owner_id: String,
        scopes: Vec<String>,
    }

    impl FixtureSource {
        fn new(entries: Vec<(&str, &str, FixtureConnection)>) -> Self {
            let mut map = HashMap::new();
            for (issuer, subject, connection) in entries {
                map.insert((issuer.to_owned(), subject.to_owned()), connection);
            }
            Self {
                connections: Mutex::new(map),
                calls: AtomicUsize::new(0),
            }
        }
    }

    impl CredentialSource for Arc<FixtureSource> {
        fn status(
            &self,
            ctx: &ConnectorContext,
            _provider: &str,
            grant: Option<&ConnectorGrant>,
            _required_scopes: &[String],
        ) -> Result<Authorization, ConnectorError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let connections = self.connections.lock().unwrap();
            let Some(connection) = connections.get(&(ctx.issuer.clone(), ctx.subject.clone()))
            else {
                return Ok(Authorization {
                    status: ConnectorStatus::Missing,
                    message: None,
                    connection_id: None,
                    provider_subject: None,
                    username: None,
                    owner_kind: None,
                    owner_id: None,
                    scopes: Vec::new(),
                    access_token: None,
                });
            };
            let mut status = connection.status;
            if let Some(grant) = grant {
                if grant.owner_kind != connection.owner_kind
                    || grant.owner_id != connection.owner_id
                {
                    status = ConnectorStatus::Unauthorized;
                }
            }
            Ok(Authorization {
                status,
                message: None,
                connection_id: Some("conn-fixture".into()),
                provider_subject: Some("1001".into()),
                username: Some("fixture".into()),
                owner_kind: Some(connection.owner_kind.clone()),
                owner_id: Some(connection.owner_id.clone()),
                scopes: connection.scopes.clone(),
                access_token: None,
            })
        }

        fn authorize(
            &self,
            ctx: &ConnectorContext,
            _provider: &str,
            grant: &ConnectorGrant,
            required_oauth_scopes: &[String],
        ) -> Result<Authorization, ConnectorError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let connections = self.connections.lock().unwrap();
            let Some(connection) = connections.get(&(ctx.issuer.clone(), ctx.subject.clone()))
            else {
                return Ok(Authorization {
                    status: ConnectorStatus::Missing,
                    message: None,
                    connection_id: None,
                    provider_subject: None,
                    username: None,
                    owner_kind: None,
                    owner_id: None,
                    scopes: Vec::new(),
                    access_token: None,
                });
            };
            if connection.status != ConnectorStatus::Connected {
                return Ok(Authorization {
                    status: connection.status,
                    message: None,
                    connection_id: Some("conn-fixture".into()),
                    provider_subject: None,
                    username: None,
                    owner_kind: Some(connection.owner_kind.clone()),
                    owner_id: Some(connection.owner_id.clone()),
                    scopes: connection.scopes.clone(),
                    access_token: None,
                });
            }
            if connection.owner_kind != grant.owner_kind || connection.owner_id != grant.owner_id {
                return Ok(Authorization {
                    status: ConnectorStatus::Unauthorized,
                    message: Some("owner mismatch".into()),
                    connection_id: Some("conn-fixture".into()),
                    provider_subject: None,
                    username: None,
                    owner_kind: Some(connection.owner_kind.clone()),
                    owner_id: Some(connection.owner_id.clone()),
                    scopes: connection.scopes.clone(),
                    access_token: None,
                });
            }
            if !required_oauth_scopes.is_empty()
                && !required_oauth_scopes
                    .iter()
                    .any(|required| connection.scopes.iter().any(|scope| scope == required))
            {
                return Ok(Authorization {
                    status: ConnectorStatus::Unauthorized,
                    message: Some("scope missing".into()),
                    connection_id: Some("conn-fixture".into()),
                    provider_subject: None,
                    username: None,
                    owner_kind: Some(connection.owner_kind.clone()),
                    owner_id: Some(connection.owner_id.clone()),
                    scopes: connection.scopes.clone(),
                    access_token: None,
                });
            }
            Ok(Authorization {
                status: ConnectorStatus::Connected,
                message: None,
                connection_id: Some("conn-fixture".into()),
                provider_subject: Some("1001".into()),
                username: Some("fixture".into()),
                owner_kind: Some(connection.owner_kind.clone()),
                owner_id: Some(connection.owner_id.clone()),
                scopes: connection.scopes.clone(),
                access_token: Some(SecretBytes::from(connection.token.clone())),
            })
        }
    }

    fn fake_github(
        expected_token: &'static str,
        calls: Arc<AtomicUsize>,
    ) -> (String, std::thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            for stream in listener.incoming().take(4) {
                let mut stream = stream.unwrap();
                let mut buf = [0u8; 8192];
                let read = stream.read(&mut buf).unwrap_or(0);
                let request = String::from_utf8_lossy(&buf[..read]);
                calls.fetch_add(1, Ordering::SeqCst);
                let (status, body) = if !request.contains(&format!("Bearer {expected_token}")) {
                    (
                        "401 Unauthorized",
                        r#"{"message":"bad credentials"}"#.to_owned(),
                    )
                } else if request.starts_with("GET /user ") {
                    (
                        "200 OK",
                        r#"{"id":4242,"login":"fixture-user","name":"Fixture"}"#.to_owned(),
                    )
                } else if request.starts_with("GET /repos/acme/sandbox ") {
                    ("200 OK", r#"{"full_name":"acme/sandbox","private":true,"default_branch":"main","archived":false}"#.to_owned())
                } else if request.starts_with("POST /repos/acme/sandbox/issues ") {
                    (
                        "201 Created",
                        r#"{"number":7,"html_url":"http://example/7","state":"open","title":"hi"}"#
                            .to_owned(),
                    )
                } else {
                    ("404 Not Found", r#"{"message":"not found"}"#.to_owned())
                };
                let response = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes());
            }
        });
        (format!("http://{addr}"), handle)
    }

    fn read_http_request(mut stream: &std::net::TcpStream) -> String {
        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
        let mut data = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            let read = stream.read(&mut buf).unwrap_or(0);
            if read == 0 {
                break;
            }
            data.extend_from_slice(&buf[..read]);
            if let Some(pos) = data.windows(4).position(|window| window == b"\r\n\r\n") {
                let headers = String::from_utf8_lossy(&data[..pos]).to_ascii_lowercase();
                let length = headers
                    .lines()
                    .find_map(|line| line.strip_prefix("content-length:"))
                    .and_then(|value| value.trim().parse::<usize>().ok())
                    .unwrap_or(0);
                if data.len() >= pos + 4 + length {
                    break;
                }
            }
        }
        String::from_utf8_lossy(&data).into_owned()
    }

    fn fpl_auth_fixture(
        responses: Arc<Mutex<HashMap<String, Value>>>,
    ) -> (String, std::thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                let responses = Arc::clone(&responses);
                std::thread::spawn(move || {
                    let request = read_http_request(&stream);
                    let body = request.split("\r\n\r\n").nth(1).unwrap_or("{}");
                    let payload: Value = serde_json::from_str(body).unwrap_or(json!({}));
                    let subject = payload["oidc_subject"].as_str().unwrap_or("");
                    let path = request.lines().next().unwrap_or("");
                    let key = format!("{path}|{subject}");
                    let value = responses
                        .lock()
                        .unwrap()
                        .get(&key)
                        .cloned()
                        .unwrap_or_else(|| json!({"status":"missing"}));
                    let body = value.to_string();
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(response.as_bytes());
                });
            }
        });
        (format!("http://{addr}"), handle)
    }

    const TEST_SECRET: &str = "fixture-delegation-secret-32-bytes-minimum";
    const TEST_ISSUER: &str = "https://gateway.example.test";
    const TEST_AUDIENCE: &str = "https://mcp.example.test/mcp";

    fn test_verifier() -> DelegationVerifier {
        DelegationVerifier::new(
            SecretBytes::from(TEST_SECRET),
            TEST_ISSUER,
            TEST_AUDIENCE,
            120,
        )
        .unwrap()
    }

    fn signed(claims: Value) -> String {
        let mut claims = claims;
        if claims.get("v").is_none() {
            claims["v"] = json!(1);
        }
        if claims.get("iss").is_none() {
            claims["iss"] = json!(TEST_ISSUER);
        }
        if claims.get("aud").is_none() {
            claims["aud"] = json!(TEST_AUDIENCE);
        }
        if claims.get("exp").is_none() {
            claims["exp"] = json!(ConnectorBroker::now() + 60);
        }
        let body = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap());
        let mut mac = Hmac::<Sha256>::new_from_slice(TEST_SECRET.as_bytes()).unwrap();
        mac.update(body.as_bytes());
        let signature = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
        format!("{body}.{signature}")
    }

    fn test_claims(subject: &str, principal: &str, tenant: &str, scopes: &[&str]) -> Value {
        json!({
            "issuer": "https://idp.example.test",
            "sub": subject,
            "principal": principal,
            "tenant": tenant,
            "client_id": "client-a",
            "scopes": scopes,
            "consent": [{
                "resource": CONSENT_RESOURCE,
                "operations": ["*"],
                "revision": CONNECTOR_CAPABILITY_REVISION
            }]
        })
    }

    fn test_token(subject: &str, principal: &str, tenant: &str, scopes: &[&str]) -> String {
        signed(test_claims(subject, principal, tenant, scopes))
    }

    fn connection(token: &str, scopes: &[&str]) -> FixtureConnection {
        FixtureConnection {
            token: token.into(),
            status: ConnectorStatus::Connected,
            owner_kind: "user".into(),
            owner_id: "alice@example.test".into(),
            scopes: scopes.iter().map(|scope| (*scope).to_owned()).collect(),
        }
    }

    #[test]
    fn two_distinct_identities_use_distinct_credentials_and_consent_filters_tools() {
        let mut connection_b = connection("token-b", &["read:user", "repo"]);
        connection_b.owner_id = "bob@example.test".into();
        let source = Arc::new(FixtureSource::new(vec![
            (
                "https://idp.example.test",
                "subject-a",
                connection("token-a", &["read:user", "repo"]),
            ),
            ("https://idp.example.test", "subject-b", connection_b),
        ]));
        let github_calls_b = Arc::new(AtomicUsize::new(0));
        let (url_b, handle_b) = fake_github("token-b", github_calls_b.clone());
        let broker_b = ConnectorBroker::new(Box::new(source.clone()))
            .with_delegation_verifier(test_verifier())
            .with_github(url_b);
        let wrong_grant = signed(json!({
            "issuer": "https://idp.example.test",
            "sub": "subject-b",
            "principal": "bob@example.test",
            "tenant": "tenant-b",
            "client_id": "client-a",
            "scopes": ["mcp:read", "mcp:dispatch"],
            "grants": [{
                "provider": "github",
                "kind": "personal",
                "owner_kind": "user",
                "owner_id": "alice@example.test",
                "operations": null,
                "expires_at": null
            }],
            "consent": [{
                "resource": CONSENT_RESOURCE,
                "operations": ["*"],
                "revision": CONNECTOR_CAPABILITY_REVISION
            }]
        }));
        let denied = broker_b
            .invoke(&wrong_grant, "github", "identity", &json!({}), None)
            .unwrap_err();
        assert_eq!(denied.status_name(), "unauthorized");
        let good_token = test_token(
            "subject-b",
            "bob@example.test",
            "tenant-b",
            &["mcp:read", "mcp:dispatch"],
        );
        let result = broker_b
            .invoke(&good_token, "github", "identity", &json!({}), None)
            .unwrap();
        assert_eq!(result.data["login"], "fixture-user");
        assert!(!result.data.to_string().contains("token-b"));
        assert_eq!(github_calls_b.load(Ordering::SeqCst), 1);
        let _ = handle_b;

        // Consent filter hides all tools without a current matching revision.
        let no_consent = signed(json!({
            "issuer": "https://idp.example.test",
            "sub": "subject-a",
            "principal": "alice@example.test",
            "tenant": "tenant-a",
            "client_id": "client-a",
            "scopes": ["mcp:read"],
            "consent": []
        }));
        let list = broker_b.list(&no_consent).unwrap();
        assert!(list.tools.is_empty());
        let stale_consent = signed(json!({
            "issuer": "https://idp.example.test",
            "sub": "subject-a",
            "principal": "alice@example.test",
            "tenant": "tenant-a",
            "client_id": "client-a",
            "scopes": ["mcp:read"],
            "consent": [{
                "resource": CONSENT_RESOURCE,
                "operations": ["github.identity"],
                "revision": CONNECTOR_CAPABILITY_REVISION - 1
            }]
        }));
        assert!(broker_b.list(&stale_consent).unwrap().tools.is_empty());
    }

    #[test]
    fn scope_denial_and_idempotent_retry_are_enforced_at_invocation() {
        let source = Arc::new(FixtureSource::new(vec![(
            "https://idp.example.test",
            "subject-a",
            connection("token-a", &["read:user", "repo"]),
        )]));
        let github_calls = Arc::new(AtomicUsize::new(0));
        let (url, handle) = fake_github("token-a", github_calls.clone());
        let _broker = ConnectorBroker::new(Box::new(source))
            .with_delegation_verifier(test_verifier())
            .with_github(url);
        let token = test_token(
            "subject-a",
            "alice@example.test",
            "tenant-a",
            &["mcp:read", "mcp:dispatch"],
        );
        // Reading repo requires the `repo` OAuth scope; a read:user-only
        // connection is denied before the upstream call.
        let narrow = Arc::new(FixtureSource::new(vec![(
            "https://idp.example.test",
            "subject-a",
            connection("token-a", &["read:user"]),
        )]));
        let deny_broker = ConnectorBroker::new(Box::new(narrow))
            .with_delegation_verifier(test_verifier())
            .with_github("http://127.0.0.1:1");
        let denied = deny_broker
            .invoke(
                &token,
                "github",
                "repo.get",
                &json!({"repo":"acme/sandbox"}),
                None,
            )
            .unwrap_err();
        assert_eq!(denied.status_name(), "unauthorized");
        assert_eq!(github_calls.load(Ordering::SeqCst), 0);
        let _ = handle;

        let github_calls = Arc::new(AtomicUsize::new(0));
        let (url, handle) = fake_github("token-a", github_calls.clone());
        let broker = ConnectorBroker::new(Box::new(Arc::new(FixtureSource::new(vec![(
            "https://idp.example.test",
            "subject-a",
            connection("token-a", &["read:user", "repo"]),
        )]))))
        .with_delegation_verifier(test_verifier())
        .with_github(url);
        let first = broker
            .invoke(
                &token,
                "github",
                "issue.create",
                &json!({"repo":"acme/sandbox","title":"hi"}),
                Some("retry-key"),
            )
            .unwrap();
        assert!(!first.replayed);
        assert_eq!(first.data["number"], 7);
        let second = broker
            .invoke(
                &token,
                "github",
                "issue.create",
                &json!({"repo":"acme/sandbox","title":"hi"}),
                Some("retry-key"),
            )
            .unwrap();
        assert!(second.replayed);
        assert_eq!(second.data["number"], 7);
        assert_eq!(github_calls.load(Ordering::SeqCst), 1);
        let _ = handle;
    }

    #[test]
    fn revoked_and_missing_statuses_are_explicit() {
        let mut revoked = connection("token-a", &["read:user", "repo"]);
        revoked.status = ConnectorStatus::Revoked;
        let source = Arc::new(FixtureSource::new(vec![(
            "https://idp.example.test",
            "subject-a",
            revoked,
        )]));
        let broker = ConnectorBroker::new(Box::new(source))
            .with_delegation_verifier(test_verifier())
            .with_github("http://127.0.0.1:1");
        let token = test_token("subject-a", "alice@example.test", "tenant-a", &["mcp:read"]);
        let err = broker
            .invoke(&token, "github", "identity", &json!({}), None)
            .unwrap_err();
        assert_eq!(err.status(), Some(ConnectorStatus::Revoked));

        let missing = test_token(
            "subject-missing",
            "alice@example.test",
            "tenant-a",
            &["mcp:read"],
        );
        let err = broker
            .invoke(&missing, "github", "identity", &json!({}), None)
            .unwrap_err();
        assert_eq!(err.status(), Some(ConnectorStatus::Missing));
    }

    #[test]
    fn fpl_auth_http_adapter_parses_connected_and_typed_status_without_debug_leaks() {
        let mut responses = HashMap::new();
        responses.insert(
            "POST /credentials/connector/authorize HTTP/1.1|subject-a".to_owned(),
            json!({
                "status":"connected",
                "connection_id":"gh_1",
                "provider_subject":"42",
                "username":"alice",
                "owner_kind":"user",
                "owner_id":"alice@example.test",
                "scopes":["read:user","repo"],
                "access_token":"gho_fixture_secret"
            }),
        );
        responses.insert(
            "POST /credentials/connector/status HTTP/1.1|subject-b".to_owned(),
            json!({"status":"revoked"}),
        );
        let (base, handle) = fpl_auth_fixture(Arc::new(Mutex::new(responses)));
        let client = FplAuthClient::new(base, "fixture-client-secret");
        let grant = ConnectorGrant {
            provider: "github".into(),
            kind: GrantKind::Personal,
            owner_kind: "user".into(),
            owner_id: "alice@example.test".into(),
            operations: None,
            expires_at: None,
        };
        let ctx = ConnectorContext {
            issuer: "https://idp.example.test".into(),
            subject: "subject-a".into(),
            principal: "alice@example.test".into(),
            tenant: "tenant-a".into(),
            project: None,
            scopes: vec!["mcp:read".into()],
            grants: vec![grant.clone()],
            grants_implicit_personal: false,
            consent: vec![],
            connection_id: None,
        };
        let auth = client
            .authorize(&ctx, "github", &grant, &["repo".to_owned()])
            .unwrap();
        let token = auth.connected_token().unwrap();
        assert_eq!(token.expose_str().unwrap(), "gho_fixture_secret");
        assert!(!format!("{:?}", token).contains("gho_fixture_secret"));
        assert!(!format!("{:?}", client).contains("fixture-client-secret"));

        let mut revoked_ctx = ctx.clone();
        revoked_ctx.subject = "subject-b".into();
        let status = client
            .status(&revoked_ctx, "github", Some(&grant), &[])
            .unwrap();
        assert_eq!(status.status, ConnectorStatus::Revoked);
        let _ = handle;
    }

    #[test]
    fn delegation_signature_audience_issuer_expiry_and_tamper_fail_closed() {
        let source = Arc::new(FixtureSource::new(vec![(
            "https://idp.example.test",
            "subject-a",
            connection("token-a", &["read:user", "repo"]),
        )]));
        let broker = ConnectorBroker::new(Box::new(source))
            .with_delegation_verifier(test_verifier())
            .with_github("http://127.0.0.1:1");
        let valid = test_token("subject-a", "alice@example.test", "tenant-a", &["mcp:read"]);
        assert_eq!(
            broker.list(&valid).unwrap().status,
            ConnectorStatus::Connected
        );

        // Unsigned/forged token, tampered payload, wrong audience, expired token
        // and a broker without a verifier all fail closed.
        let wrong_secret = {
            let body = valid.split('.').next().unwrap();
            let mut mac =
                Hmac::<Sha256>::new_from_slice(b"wrong-secret-32-bytes-minimum-xxxxx").unwrap();
            mac.update(body.as_bytes());
            format!(
                "{body}.{}",
                URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())
            )
        };
        assert_eq!(
            broker.list(&wrong_secret).unwrap_err().status_name(),
            "unauthorized"
        );
        let tampered = format!(
            "{}x.{}",
            &valid[..valid.len() / 2],
            valid.split('.').nth(1).unwrap()
        );
        assert_eq!(
            broker.list(&tampered).unwrap_err().status_name(),
            "unauthorized"
        );
        let wrong_aud = signed(json!({
            "issuer": "https://idp.example.test", "sub": "subject-a",
            "principal": "alice@example.test", "tenant": "tenant-a",
            "scopes": ["mcp:read"], "aud": "https://other/mcp",
            "consent": [{"resource": CONSENT_RESOURCE, "operations": ["*"], "revision": 1}]
        }));
        assert_eq!(
            broker.list(&wrong_aud).unwrap_err().status_name(),
            "unauthorized"
        );
        let expired = signed(json!({
            "issuer": "https://idp.example.test", "sub": "subject-a",
            "principal": "alice@example.test", "tenant": "tenant-a",
            "scopes": ["mcp:read"], "exp": ConnectorBroker::now() - 1,
            "consent": [{"resource": CONSENT_RESOURCE, "operations": ["*"], "revision": 1}]
        }));
        assert_eq!(
            broker.list(&expired).unwrap_err().status_name(),
            "unauthorized"
        );
        let no_verifier = ConnectorBroker::new(Box::new(Arc::new(FixtureSource::new(vec![]))));
        assert_eq!(
            no_verifier.list(&valid).unwrap_err().status_name(),
            "unauthorized"
        );
    }
}
