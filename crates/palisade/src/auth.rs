use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use bytes::Bytes;
use http_body_util::{BodyExt, Empty};
use hyper::header::{AUTHORIZATION, COOKIE, HOST};
use hyper::http::{HeaderMap, HeaderValue};
use hyper::{Request, StatusCode, Uri};
use hyper_util::rt::TokioIo;
use serde::{Deserialize, Serialize};
use std::fmt;
use subtle::ConstantTimeEq;
use tokio::net::TcpStream;
use tracing::{debug, warn};

use crate::origin::{CertificateFingerprint, RequestOrigin, ThyraClient};

#[derive(Clone, Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AuthConfig {
    Basic(BasicAuth),
    Mtls(MtlsAuth),
    Vouch(VouchAuth),
}

pub enum AuthDecision {
    Authorized(Option<VouchIdentity>),
    BasicUnauthorized,
    Unauthorized,
    VouchRedirect(String),
    VouchUnavailable,
}

#[derive(Clone, Deserialize, Serialize)]
pub struct BasicAuth {
    pub username: String,
    pub password: String,
}

impl fmt::Debug for AuthConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AuthConfig::Basic(auth) => f.debug_tuple("Basic").field(auth).finish(),
            AuthConfig::Mtls(auth) => f.debug_tuple("Mtls").field(auth).finish(),
            AuthConfig::Vouch(auth) => f.debug_tuple("Vouch").field(auth).finish(),
        }
    }
}

impl AuthConfig {
    pub fn is_authorized(&self, auth_header: Option<&HeaderValue>) -> bool {
        match self {
            AuthConfig::Basic(config) => config.is_authorized(auth_header),
            AuthConfig::Mtls(_) => false,
            AuthConfig::Vouch(_) => false,
        }
    }

    pub async fn authorize(
        &self,
        headers: &HeaderMap,
        request_host: &str,
        request_path_and_query: &str,
        origin: &RequestOrigin,
    ) -> AuthDecision {
        match self {
            AuthConfig::Basic(config) => {
                if config.is_authorized(headers.get(AUTHORIZATION)) {
                    AuthDecision::Authorized(None)
                } else {
                    AuthDecision::BasicUnauthorized
                }
            }
            AuthConfig::Vouch(config) => match config.is_authorized(headers).await {
                Ok(Some(identity)) => AuthDecision::Authorized(Some(identity)),
                Ok(None) => AuthDecision::VouchRedirect(
                    config.login_redirect(request_host, request_path_and_query),
                ),
                Err(err) => {
                    warn!(?err, "vouch auth check failed");
                    AuthDecision::VouchUnavailable
                }
            },
            AuthConfig::Mtls(config) => {
                if config.is_authorized(origin) {
                    AuthDecision::Authorized(None)
                } else {
                    AuthDecision::Unauthorized
                }
            }
        }
    }

    /// Whether an origin satisfies this route with no header credential.
    ///
    /// Only `mtls` routes can be satisfied by an origin, and a tunnel origin
    /// deliberately names no certificate, so it fails here even though it
    /// carries a node fingerprint for logging.
    pub fn authorizes_origin(&self, origin: &RequestOrigin) -> bool {
        match self {
            AuthConfig::Mtls(config) => config.is_authorized(origin),
            AuthConfig::Basic(_) | AuthConfig::Vouch(_) => false,
        }
    }

    pub fn signed_actor_config(&self) -> Option<&SignedActorConfig> {
        match self {
            AuthConfig::Vouch(config) => config.signed_actor.as_ref(),
            AuthConfig::Basic(_) | AuthConfig::Mtls(_) => None,
        }
    }
}

impl BasicAuth {
    fn expected_token(&self) -> String {
        let credentials = format!("{}:{}", self.username, self.password);
        STANDARD.encode(credentials)
    }

    fn is_authorized(&self, auth_header: Option<&HeaderValue>) -> bool {
        let value = match auth_header.and_then(|header| header.to_str().ok()) {
            Some(v) => v.trim(),
            None => return false,
        };

        let mut parts = value.splitn(2, char::is_whitespace);
        let scheme = parts.next().unwrap_or_default();
        if !scheme.eq_ignore_ascii_case("basic") {
            return false;
        }
        let token = parts.next().unwrap_or_default().trim();
        if token.is_empty() {
            return false;
        }

        // Compare the encoded credentials with the expected token.
        let expected = self.expected_token();
        token.as_bytes().ct_eq(expected.as_bytes()).into()
    }
}

impl fmt::Debug for BasicAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BasicAuth")
            .field("username", &self.username)
            .field("password", &"***")
            .finish()
    }
}

#[derive(Clone, Deserialize, Serialize)]
pub struct VouchAuth {
    pub vouch_url: String,
    pub login_url: String,
    #[serde(default)]
    pub signed_actor: Option<SignedActorConfig>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct SignedActorConfig {
    /// Env var holding the HMAC secret used to sign per-request actor context.
    pub secret_env: String,
    /// Persist the actor assertion into ComfyUI /prompt JSON extra_data.
    #[serde(default)]
    pub inject_comfy_prompt: bool,
}

#[derive(Clone, Default, Deserialize, Serialize)]
pub struct MtlsAuth {
    #[serde(default)]
    pub allowed_fingerprints: Vec<String>,
}

impl MtlsAuth {
    fn is_authorized(&self, origin: &RequestOrigin) -> bool {
        let Some(fingerprint) = self.fingerprint(origin) else {
            return false;
        };

        if self.allowed_fingerprints.is_empty() {
            return true;
        }

        self.allowed_fingerprints
            .iter()
            .any(|fp| fp.eq_ignore_ascii_case(fingerprint.as_str()))
    }

    fn fingerprint<'a>(&self, origin: &'a RequestOrigin) -> Option<&'a CertificateFingerprint> {
        match origin {
            RequestOrigin::Direct { client } => Some(client.fingerprint()),
            RequestOrigin::Thyra {
                client: ThyraClient::Mtls { fingerprint },
            } => Some(fingerprint),
            RequestOrigin::Thyra {
                client: ThyraClient::Anonymous,
            } => None,
            // The tunnel is provenance, not identity: an `mtls` route must not
            // be satisfied by traffic that merely arrived through a connector.
            RequestOrigin::Tunnel { .. } => None,
        }
    }
}

impl fmt::Debug for MtlsAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MtlsAuth")
            .field("allowed_fingerprints", &self.allowed_fingerprints)
            .finish()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VouchIdentity {
    pub email: String,
    pub scopes: Vec<String>,
}

#[derive(Deserialize)]
struct VouchResponse {
    ok: Option<bool>,
    email: Option<String>,
    #[serde(default)]
    scopes: Vec<String>,
}

impl VouchAuth {
    async fn is_authorized(&self, headers: &HeaderMap) -> anyhow::Result<Option<VouchIdentity>> {
        let uri = self.vouch_url.parse::<Uri>()?;
        if uri.scheme_str() != Some("http") {
            anyhow::bail!("vouch_url must be an internal http URL");
        }

        let host = uri
            .host()
            .ok_or_else(|| anyhow::anyhow!("vouch_url has no host"))?;
        let port = uri.port_u16().unwrap_or(80);
        let addr = format!("{host}:{port}");
        let stream = TcpStream::connect(addr).await?;
        let io = TokioIo::new(stream);
        let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await?;
        tokio::task::spawn(async move {
            if let Err(err) = conn.await {
                debug!(?err, "vouch connection ended");
            }
        });

        let path = uri.path_and_query().map(|p| p.as_str()).unwrap_or("/vouch");
        let host_header = match uri.port_u16() {
            Some(port) => format!("{host}:{port}"),
            None => host.to_owned(),
        };
        let mut builder = Request::builder()
            .method("GET")
            .uri(path)
            .header(HOST, host_header);
        if let Some(cookie) = headers.get(COOKIE) {
            builder = builder.header(COOKIE, cookie);
        }
        if let Some(auth) = headers.get(AUTHORIZATION) {
            builder = builder.header(AUTHORIZATION, auth);
        }
        let request = builder.body(Empty::<Bytes>::new())?;
        let response = sender.send_request(request).await?;
        if response.status() != StatusCode::OK {
            return Ok(None);
        }
        let body = response.into_body().collect().await?.to_bytes();
        // A successful vouch response must carry an explicit positive
        // assertion and an identity. An empty or malformed 200 body is not
        // permission to forward the request anonymously.
        Ok(vouch_identity(&body))
    }

    fn login_redirect(&self, request_host: &str, request_path_and_query: &str) -> String {
        let redirect = format!("https://{request_host}{request_path_and_query}");
        let separator = if self.login_url.contains('?') {
            "&"
        } else {
            "?"
        };
        format!(
            "{}{}redirect={}",
            self.login_url,
            separator,
            percent_encode(&redirect)
        )
    }
}

fn vouch_identity(body: &[u8]) -> Option<VouchIdentity> {
    if body.is_empty() {
        return None;
    }
    let response: VouchResponse = serde_json::from_slice(body).ok()?;
    if response.ok != Some(true) {
        return None;
    }
    let email = response.email?.trim().to_ascii_lowercase();
    if email.is_empty() {
        return None;
    }
    Some(VouchIdentity {
        email,
        scopes: response.scopes,
    })
}

impl fmt::Debug for VouchAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VouchAuth")
            .field("vouch_url", &self.vouch_url)
            .field("login_url", &self.login_url)
            .field("signed_actor", &self.signed_actor)
            .finish()
    }
}

fn percent_encode(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut encoded = String::with_capacity(input.len());
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            encoded.push(byte as char);
        } else {
            encoded.push('%');
            encoded.push(HEX[(byte >> 4) as usize] as char);
            encoded.push(HEX[(byte & 0x0f) as usize] as char);
        }
    }
    encoded
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::origin::{CertificateFingerprint, DirectClient, RequestOrigin};
    use hyper::http::HeaderValue;

    fn build_header(encoded: &str) -> HeaderValue {
        HeaderValue::from_str(encoded).expect("valid header")
    }

    fn basic_header(username: &str, password: &str) -> String {
        let credentials = format!("{}:{}", username, password);
        let encoded = STANDARD.encode(credentials);
        format!("Basic {}", encoded)
    }

    #[test]
    fn accepts_correct_basic_credentials() {
        let auth = AuthConfig::Basic(BasicAuth {
            username: "user".to_string(),
            password: "pass".to_string(),
        });

        let header_value = build_header(&basic_header("user", "pass"));
        assert!(auth.is_authorized(Some(&header_value)));
    }

    #[test]
    fn rejects_missing_auth_header() {
        let auth = AuthConfig::Basic(BasicAuth {
            username: "user".to_string(),
            password: "pass".to_string(),
        });
        assert!(!auth.is_authorized(None));
    }

    #[test]
    fn rejects_incorrect_credentials() {
        let auth = AuthConfig::Basic(BasicAuth {
            username: "user".to_string(),
            password: "pass".to_string(),
        });
        let header_value = build_header(&basic_header("user", "wrong"));
        assert!(!auth.is_authorized(Some(&header_value)));
    }

    #[test]
    fn rejects_non_basic_scheme() {
        let auth = AuthConfig::Basic(BasicAuth {
            username: "user".to_string(),
            password: "pass".to_string(),
        });
        let header_value = build_header("Bearer token");
        assert!(!auth.is_authorized(Some(&header_value)));
    }

    #[test]
    fn mtls_accepts_any_client_cert_origin_without_allowlist() {
        let auth = MtlsAuth::default();
        let direct = RequestOrigin::Direct {
            client: DirectClient::new(CertificateFingerprint::from_hex("abc123")),
        };
        let thyra = RequestOrigin::thyra_mtls(CertificateFingerprint::from_hex("def456"));

        assert!(auth.is_authorized(&direct));
        assert!(auth.is_authorized(&thyra));
    }

    #[test]
    fn mtls_rejects_anonymous_origins() {
        let auth = MtlsAuth::default();

        assert!(!auth.is_authorized(&RequestOrigin::thyra_anonymous()));
    }

    #[test]
    fn mtls_honors_allowed_fingerprint_list() {
        let auth = MtlsAuth {
            allowed_fingerprints: vec!["ABC123".to_string()],
        };
        let allowed = RequestOrigin::Direct {
            client: DirectClient::new(CertificateFingerprint::from_hex("abc123")),
        };
        let allowed_forwarded =
            RequestOrigin::thyra_mtls(CertificateFingerprint::from_hex("abc123"));
        let denied = RequestOrigin::thyra_mtls(CertificateFingerprint::from_hex("def456"));

        assert!(auth.is_authorized(&allowed));
        assert!(auth.is_authorized(&allowed_forwarded));
        assert!(!auth.is_authorized(&denied));
    }

    #[test]
    fn vouch_login_redirect_preserves_original_url() {
        let auth = VouchAuth {
            vouch_url: "http://fpl-auth:4000/vouch".to_string(),
            login_url: "https://sso.fpl.dev/login".to_string(),
            signed_actor: None,
        };
        assert_eq!(
            auth.login_redirect("elmers.fpl.dev", "/runs?status=waiting"),
            "https://sso.fpl.dev/login?redirect=https%3A%2F%2Felmers.fpl.dev%2Fruns%3Fstatus%3Dwaiting"
        );
    }

    #[test]
    fn vouch_identity_reads_email_and_scopes() {
        let got = vouch_identity(br#"{"ok":true,"email":" Avery@FPL.DEV ","scopes":["elmers.dashboard","elmers.write"]}"#)
            .expect("identity");
        assert_eq!(got.email, "avery@fpl.dev");
        assert_eq!(got.scopes, ["elmers.dashboard", "elmers.write"]);
    }

    #[test]
    fn vouch_identity_refuses_negative_or_empty_responses() {
        assert!(vouch_identity(br#"{"ok":false,"email":"avery@fpl.dev"}"#).is_none());
        assert!(vouch_identity(br#"{"email":"avery@fpl.dev"}"#).is_none());
        assert!(vouch_identity(br#"{"ok":true}"#).is_none());
        assert!(vouch_identity(br#"{"ok":true,"email":" "}"#).is_none());
        assert!(vouch_identity(b"not json").is_none());
        assert!(vouch_identity(b"").is_none());
    }

    async fn vouch_stub(status: u16, body: &'static str) -> (String, tokio::task::JoinHandle<()>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            let mut buf = [0u8; 512];
            while stream.read(&mut buf).await.unwrap_or(0) > 0 {
                request.extend_from_slice(&buf);
                if request.windows(4).any(|window| window == b"\r\n\r\n") {
                    break;
                }
            }
            let reason = match status {
                200 => "OK",
                403 => "Forbidden",
                _ => "Error",
            };
            let response = format!(
                "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(response.as_bytes()).await;
        });
        (format!("http://{addr}"), task)
    }

    async fn vouch_auth(url: String) -> VouchAuth {
        VouchAuth {
            vouch_url: format!("{url}/vouch?scope=mcp%3Awrite"),
            login_url: "https://sso.example.test/login".into(),
            signed_actor: None,
        }
    }

    #[tokio::test]
    async fn vouch_accepts_positive_identity_and_scope() {
        let (url, task) = vouch_stub(
            200,
            r#"{"ok":true,"email":"avery@fpl.dev","scopes":["mcp:read","mcp:write"]}"#,
        )
        .await;
        let auth = vouch_auth(url).await;
        let identity = auth
            .is_authorized(&HeaderMap::new())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(identity.email, "avery@fpl.dev");
        assert_eq!(identity.scopes, ["mcp:read", "mcp:write"]);
        task.await.unwrap();
    }

    #[tokio::test]
    async fn vouch_denies_ungranted_scope_and_negative_bodies() {
        // FPL Auth answers 403 when the session lacks the requested vouch
        // scope. Palisade must not authorize or inject identity on that reply.
        let (url, task) = vouch_stub(403, "").await;
        let auth = vouch_auth(url).await;
        assert!(auth
            .is_authorized(&HeaderMap::new())
            .await
            .unwrap()
            .is_none());
        task.await.unwrap();

        // A 200 response that explicitly declines is also a denial, never an
        // anonymous pass-through.
        let (url, task) = vouch_stub(
            200,
            r#"{"ok":false,"email":"avery@fpl.dev","scopes":["mcp:write"]}"#,
        )
        .await;
        let auth = vouch_auth(url).await;
        assert!(auth
            .is_authorized(&HeaderMap::new())
            .await
            .unwrap()
            .is_none());
        task.await.unwrap();

        let (url, task) = vouch_stub(200, "not-json").await;
        let auth = vouch_auth(url).await;
        assert!(auth
            .is_authorized(&HeaderMap::new())
            .await
            .unwrap()
            .is_none());
        task.await.unwrap();
    }
}
