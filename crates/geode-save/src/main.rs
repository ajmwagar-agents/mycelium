//! Owner-local secure-save boundary for Geode.
//!
//! Serves a sandboxed hosted-fields page from the Geode origin and accepts one
//! short-lived, capability-signed save request. The host page never sees the
//! secret: it receives only a Geode handle and non-secret metadata. Secrets are
//! forwarded over the owner-only geoded Unix socket; neither request bodies nor
//! secrets are logged.

use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const EMBED_HTML: &str = include_str!("../assets/embed.html");
const EMBED_JS: &str = include_str!("../assets/embed.js");
const HOST_JS: &str = include_str!("../assets/secure-save.js");
const PAGE_HTML: &str = include_str!("../assets/page.html");
const PAGE_JS: &str = include_str!("../assets/page.js");

const PROVIDER_ID: &str = "command-code-goat";
const REFERENCE: &str = "geode://fungos/command-code-goat/key";
const PURPOSE: &str = "commandcode.goat";
const DEFAULT_LABEL: &str = "Command Code GOAT";
const MAX_REQUEST_BODY: usize = 16 * 1024;
const MAX_HEADER_BYTES: usize = 32 * 1024;
const MAX_LABEL: usize = 96;
const MAX_SECRET: usize = 4096;

#[derive(Clone)]
struct Config {
    bind: String,
    geode_socket: PathBuf,
    token_key_file: PathBuf,
    audit_file: PathBuf,
    public_origin: String,
    allowed_ancestors: Vec<String>,
    reload_loki: bool,
    loki_health_url: String,
    /// Origin serving /embed (hosted-fields iframe). Defaults to public_origin.
    embed_origin: String,
    /// Extra Origin values accepted on POST /api/save.
    allowed_origins: Vec<String>,
    profiles_file: PathBuf,
    allow_test_provider: bool,
    /// Dev/test only: mint host-page tokens without an SSO identity header.
    allow_anonymous_host: bool,
    host_label: String,
}

#[derive(Clone, Debug)]
struct Provider {
    id: String,
    label: String,
    reference: String,
    purpose: String,
    reload_loki: bool,
}

fn load_providers(config: &Config) -> Vec<Provider> {
    let mut providers = Vec::new();
    if let Ok(text) = fs::read_to_string(&config.profiles_file) {
        let mut name: Option<String> = None;
        let mut reference = String::new();
        let mut purpose = String::new();
        let mut flush = |name: &Option<String>, reference: &str, purpose: &str, out: &mut Vec<Provider>| {
            if let Some(name) = name {
                if !reference.is_empty() && !purpose.is_empty() {
                    let (id, label, reload) = if name == "commandcode-goat" {
                        (PROVIDER_ID.to_string(), DEFAULT_LABEL.to_string(), true)
                    } else {
                        (name.clone(), name.clone(), false)
                    };
                    out.push(Provider { id, label, reference: reference.to_string(), purpose: purpose.to_string(), reload_loki: reload });
                }
            }
        };
        for line in text.lines() {
            let line = line.trim();
            if let Some(rest) = line.strip_prefix("[profiles.") {
                flush(&name, &reference, &purpose, &mut providers);
                name = Some(rest.trim_end_matches(']').trim().to_string());
                reference.clear();
                purpose.clear();
            } else if let Some((k, v)) = line.split_once('=') {
                let v = v.trim().trim_matches('"').to_string();
                match k.trim() {
                    "reference" => reference = v,
                    "purpose" => purpose = v,
                    _ => {}
                }
            }
        }
        flush(&name, &reference, &purpose, &mut providers);
    }
    if providers.is_empty() {
        providers.push(Provider {
            id: PROVIDER_ID.into(),
            label: DEFAULT_LABEL.into(),
            reference: REFERENCE.into(),
            purpose: PURPOSE.into(),
            reload_loki: true,
        });
    }
    if config.allow_test_provider {
        providers.push(Provider {
            id: "geode-test".into(),
            label: "Geode acceptance test (throwaway)".into(),
            reference: "geode://fungos/geode-test/key".into(),
            purpose: "geode.test".into(),
            reload_loki: false,
        });
    }
    providers
}

fn identity(request: &HttpRequest) -> Option<String> {
    for header in ["x-vouch-email", "x-vouch-user", "x-palisade-user", "remote-user", "x-forwarded-user"] {
        if let Some(value) = request.headers.get(header) {
            let value = value.trim();
            if !value.is_empty() {
                return Some(value.to_string());
            }
        }
    }
    if let Some(value) = request.headers.get("soil:principal") {
        let value = value.trim();
        if value.starts_with("oidc:") {
            return Some(value.to_string());
        }
    }
    None
}

fn mint_token(key: &[u8; 32], sub: &str, provider: &str) -> String {
    let mut nonce_bytes = [0u8; 16];
    if let Ok(mut file) = fs::File::open("/dev/urandom") {
        let _ = file.read_exact(&mut nonce_bytes);
    }
    let nonce: String = nonce_bytes.iter().map(|b| format!("{b:02x}")).collect();
    let claims = TokenClaims {
        sub: sub.to_string(),
        provider: provider.to_string(),
        exp: now_secs() + 600,
        nonce,
    };
    let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap_or_default());
    let signature = URL_SAFE_NO_PAD.encode(hmac_sha256(key, payload.as_bytes()));
    format!("{payload}.{signature}")
}

fn geode_metadata(socket: &Path, reference: &str) -> Option<Value> {
    let request = json!({"op": "metadata", "reference": reference});
    let mut stream = UnixStream::connect(socket).ok()?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    stream.write_all(format!("{request}\n").as_bytes()).ok()?;
    stream.flush().ok()?;
    let mut response = String::new();
    stream.read_to_string(&mut response).ok()?;
    serde_json::from_str(&response).ok()
}

fn host_page(request: &HttpRequest, config: &Config, key: &[u8; 32]) -> HttpResponse {
    let actor = match identity(request) {
        Some(actor) => actor,
        None if config.allow_anonymous_host => "anonymous (dev)".to_string(),
        None => {
            return HttpResponse::text(
                401,
                "text/html; charset=utf-8",
                "<!doctype html><title>Geode</title><p>SSO required. Open this page through the FPL ingress so your identity is vouched.</p>",
            )
        }
    };
    let providers = load_providers(config);
    let mut options = String::new();
    let mut tokens = serde_json::Map::new();
    let mut rows = String::new();
    for provider in &providers {
        options.push_str(&format!(
            "<option value=\"{}\">{}</option>",
            html_attr(&provider.id),
            html_attr(&provider.label)
        ));
        tokens.insert(provider.id.clone(), Value::String(mint_token(key, &actor, &provider.id)));
        let meta = geode_metadata(&config.geode_socket, &provider.reference);
        let (presence, rotated) = match &meta {
            Some(value) if value.get("ok").and_then(Value::as_bool) == Some(true) => {
                let present = value.get("present").and_then(Value::as_bool).unwrap_or(false);
                let rotated = value
                    .get("metadata")
                    .and_then(|m| m.get("rotated_at"))
                    .and_then(Value::as_u64)
                    .map(|ts| ts.to_string())
                    .unwrap_or_else(|| "—".into());
                (present, rotated)
            }
            _ => (false, "unknown".to_string()),
        };
        rows.push_str(&format!(
            "<tr><td>{}</td><td class=\"ref\">{}</td><td>{}</td><td><span class=\"badge {}\">{}</span></td><td>{}</td></tr>",
            html_attr(&provider.label),
            html_attr(&provider.reference),
            html_attr(&provider.purpose),
            if presence { "present" } else { "missing" },
            if presence { "present" } else { "missing" },
            html_attr(&rotated),
        ));
    }
    let embed_origin = if config.embed_origin.is_empty() {
        config.public_origin.clone()
    } else {
        config.embed_origin.clone()
    };
    let html = PAGE_HTML
        .replace("__HOST__", &html_attr(&config.host_label))
        .replace("__ACTOR__", &html_attr(&actor))
        .replace("__PROVIDER_OPTIONS__", &options)
        .replace("__INVENTORY_ROWS__", &rows)
        .replace("__EMBED_ORIGIN__", &html_attr(&embed_origin))
        .replace("__TOKENS_JSON__", &Value::Object(tokens).to_string());
    HttpResponse::text(200, "text/html; charset=utf-8", html).with_header(format!(
        "Content-Security-Policy: default-src 'none'; script-src 'self' 'unsafe-inline'; style-src 'unsafe-inline'; frame-src {embed_origin}; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    ))
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = Config::parse()?;
    let key = read_key_file(&config.token_key_file)?;
    let listener = TcpListener::bind(&config.bind)?;
    eprintln!(
        "geode-save: listening on {} (origin {}, ancestors {})",
        config.bind,
        config.public_origin,
        config.allowed_ancestors.join(",")
    );
    for connection in listener.incoming() {
        match connection {
            Ok(stream) => {
                let config = config.clone();
                let key = key;
                std::thread::spawn(move || {
                    if let Err(error) = handle(stream, &config, &key) {
                        eprintln!("geode-save: connection error: {error}");
                    }
                });
            }
            Err(error) => eprintln!("geode-save: accept error: {error}"),
        }
    }
    Ok(())
}

impl Config {
    fn parse() -> Result<Self, Box<dyn std::error::Error>> {
        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."));
        let mut config = Self {
            bind: "127.0.0.1:8791".into(),
            geode_socket: home.join(".geode/geode.sock"),
            token_key_file: home.join(".config/geode-save/token.key"),
            audit_file: home.join(".local/share/geode-save/audit.jsonl"),
            public_origin: "https://keys.myc".into(),
            allowed_ancestors: vec!["https://hysteresis.myc".into()],
            reload_loki: false,
            loki_health_url: "http://127.0.0.1:4012/health".into(),
            embed_origin: String::new(),
            allowed_origins: Vec::new(),
            profiles_file: home.join(".config/geode/profiles.toml"),
            allow_test_provider: false,
            allow_anonymous_host: false,
            host_label: "this host".into(),
        };
        let mut args = std::env::args().skip(1);
        while let Some(arg) = args.next() {
            let mut value = |flag: &str| -> Result<String, Box<dyn std::error::Error>> {
                args.next()
                    .ok_or_else(|| format!("{flag} needs a value").into())
            };
            match arg.as_str() {
                "--bind" => config.bind = value("--bind")?,
                "--geode-socket" => config.geode_socket = value("--geode-socket")?.into(),
                "--token-key-file" => config.token_key_file = value("--token-key-file")?.into(),
                "--audit-file" => config.audit_file = value("--audit-file")?.into(),
                "--public-origin" => config.public_origin = value("--public-origin")?,
                "--allow-ancestor" => config.allowed_ancestors.push(value("--allow-ancestor")?),
                "--reload-loki" => config.reload_loki = true,
                "--loki-health-url" => config.loki_health_url = value("--loki-health-url")?,
                "--embed-origin" => config.embed_origin = value("--embed-origin")?,
                "--allow-origin" => config.allowed_origins.push(value("--allow-origin")?),
                "--profiles-file" => config.profiles_file = value("--profiles-file")?.into(),
                "--allow-test-provider" => config.allow_test_provider = true,
                "--allow-anonymous-host" => config.allow_anonymous_host = true,
                "--host-label" => config.host_label = value("--host-label")?,
                other => return Err(format!("unknown argument {other}").into()),
            }
        }
        config
            .allowed_ancestors
            .retain(|origin| !origin.trim().is_empty());
        config.allowed_ancestors.sort();
        config.allowed_ancestors.dedup();
        Ok(config)
    }
}

#[derive(Debug)]
struct HttpRequest {
    method: String,
    path: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

#[derive(Debug, Serialize)]
struct HttpResponse {
    status: u16,
    content_type: String,
    body: Vec<u8>,
    extra_headers: Vec<String>,
}

impl HttpResponse {
    fn json(status: u16, value: &Value) -> Self {
        Self {
            status,
            content_type: "application/json; charset=utf-8".into(),
            body: value.to_string().into_bytes(),
            extra_headers: vec![],
        }
    }

    fn text(status: u16, content_type: &str, body: impl Into<Vec<u8>>) -> Self {
        Self {
            status,
            content_type: content_type.into(),
            body: body.into(),
            extra_headers: vec![],
        }
    }

    fn with_header(mut self, header: impl Into<String>) -> Self {
        self.extra_headers.push(header.into());
        self
    }
}

fn handle(
    mut stream: TcpStream,
    config: &Config,
    key: &[u8; 32],
) -> Result<(), Box<dyn std::error::Error>> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let response = match read_request(&mut stream) {
        Ok(request) => route(request, config, key),
        Err(error) => HttpResponse::json(400, &json!({"ok": false, "error": error})),
    };
    write_response(&mut stream, &response)
}

fn route(request: HttpRequest, config: &Config, key: &[u8; 32]) -> HttpResponse {
    match (request.method.as_str(), request.path.as_str()) {
        ("GET", "/health") => HttpResponse::json(
            200,
            &json!({"ok": true, "service": "geode-save", "provider": PROVIDER_ID}),
        ),
        ("GET", "/") | ("GET", "/keys") => host_page(&request, config, key),
        ("GET", "/page.js") => HttpResponse::text(
            200,
            "application/javascript; charset=utf-8",
            PAGE_JS,
        ),
        ("GET", "/embed") => {
            let ancestors = if config.allowed_ancestors.is_empty() {
                "'none'".to_string()
            } else {
                config.allowed_ancestors.join(" ")
            };
            let options: String = load_providers(config)
                .iter()
                .map(|p| format!("<option value=\"{}\">{}</option>", html_attr(&p.id), html_attr(&p.label)))
                .collect();
            let html = EMBED_HTML
                .replace(
                    "__ANCESTORS__",
                    &html_attr(&config.allowed_ancestors.join(" ")),
                )
                .replace("__PROVIDER_OPTIONS__", &options)
                .replace("__DEFAULT_LABEL__", &html_attr(DEFAULT_LABEL));
            HttpResponse::text(200, "text/html; charset=utf-8", html).with_header(format!(
                "Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors {ancestors}"
            ))
        }
        ("GET", "/embed.js") => HttpResponse::text(
            200,
            "application/javascript; charset=utf-8",
            EMBED_JS,
        )
        .with_header(
            "Content-Security-Policy: default-src 'none'; script-src 'self'; connect-src 'self'",
        ),
        ("GET", "/secure-save.js") => {
            HttpResponse::text(200, "application/javascript; charset=utf-8", HOST_JS)
        }
        ("POST", "/api/save") => api_save(request, config, key),
        _ => HttpResponse::json(404, &json!({"ok": false, "error": "not found"})),
    }
}

#[derive(Deserialize)]
struct SaveRequest {
    token: String,
    provider: String,
    #[serde(default)]
    label: Option<String>,
    secret: String,
}

#[derive(Debug, Deserialize, Serialize)]
struct TokenClaims {
    sub: String,
    provider: String,
    exp: u64,
    nonce: String,
}

fn api_save(request: HttpRequest, config: &Config, key: &[u8; 32]) -> HttpResponse {
    if let Some(origin) = request.headers.get("origin") {
        let allowed = origin == &config.public_origin
            || origin == &config.embed_origin
            || config.allowed_origins.iter().any(|o| o == origin);
        if !allowed {
            return deny(config, None, "origin is not the Geode save origin");
        }
    }
    let body: SaveRequest = match serde_json::from_slice(&request.body) {
        Ok(body) => body,
        Err(_) => return deny(config, None, "invalid request body"),
    };
    let claims = match verify_token(&body.token, key, &body.provider, now_secs()) {
        Ok(claims) => claims,
        Err(reason) => return deny(config, None, reason),
    };
    let providers = load_providers(config);
    let Some(provider) = providers.iter().find(|p| p.id == body.provider) else {
        return deny(config, Some(&claims.sub), "provider is not enabled");
    };
    let provider = provider.clone();
    let label = body
        .label
        .as_deref()
        .map(str::trim)
        .filter(|label| !label.is_empty())
        .unwrap_or(&provider.label);
    if label.len() > MAX_LABEL || label.chars().any(|c| c.is_control()) {
        return deny(config, Some(&claims.sub), "label is invalid");
    }
    if body.secret.is_empty() {
        return deny(config, Some(&claims.sub), "secret is empty");
    }
    if body.secret.len() > MAX_SECRET {
        return deny(config, Some(&claims.sub), "secret exceeds the bound");
    }
    if body.secret.chars().any(|c| c.is_control()) {
        return deny(
            config,
            Some(&claims.sub),
            "secret contains control characters",
        );
    }

    let stored = match geode_store(
        &config.geode_socket,
        &provider.reference,
        &provider.purpose,
        label,
        &body.secret,
    ) {
        Ok(stored) => stored,
        Err(reason) => {
            audit(
                config,
                json!({
                    "at": now_secs(),
                    "actor": claims.sub,
                    "action": "save",
                    "provider": provider.id,
                    "reference": provider.reference,
                    "label": label,
                    "outcome": "error",
                    "detail": reason,
                }),
            );
            return HttpResponse::json(502, &json!({"ok": false, "error": reason}));
        }
    };

    let action = if stored.rotated { "rotate" } else { "add" };
    let mut loki_present = None;
    if config.reload_loki && provider.reload_loki {
        loki_present = reload_loki(&config.loki_health_url);
    }
    let metadata = json!({
        "provider": provider.id,
        "reference": provider.reference,
        "purpose": provider.purpose,
        "label": label,
        "action": action,
        "rotated": stored.rotated,
        "created_at": stored.metadata.get("created_at"),
        "rotated_at": stored.metadata.get("rotated_at"),
        "loki_credential_present": loki_present,
    });
    audit(
        config,
        json!({
            "at": now_secs(),
            "actor": claims.sub,
            "action": action,
            "provider": provider.id,
            "reference": provider.reference,
            "label": label,
            "outcome": "ok",
            "rotated": stored.rotated,
            "loki_credential_present": loki_present,
            "nonce": claims.nonce,
        }),
    );
    HttpResponse::json(
        200,
        &json!({
            "ok": true,
            "handle": stored.handle,
            "metadata": metadata,
        }),
    )
}

fn deny(config: &Config, actor: Option<&str>, reason: &str) -> HttpResponse {
    audit(
        config,
        json!({
            "at": now_secs(),
            "actor": actor.unwrap_or("unknown"),
            "action": "save",
            "provider": PROVIDER_ID,
            "reference": REFERENCE,
            "outcome": "denied",
            "detail": reason,
        }),
    );
    HttpResponse::json(403, &json!({"ok": false, "error": reason}))
}

struct GeodeStoreResponse {
    handle: String,
    rotated: bool,
    metadata: Value,
}

fn geode_store(
    socket: &Path,
    reference: &str,
    purpose: &str,
    label: &str,
    secret: &str,
) -> Result<GeodeStoreResponse, String> {
    let request = json!({
        "op": "store",
        "reference": reference,
        "purpose": purpose,
        "secret_b64": STANDARD.encode(secret.as_bytes()),
        "label": label,
    });
    let mut stream =
        UnixStream::connect(socket).map_err(|error| format!("connect Geode socket: {error}"))?;
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .map_err(|error| format!("set Geode timeout: {error}"))?;
    stream
        .write_all(format!("{request}\n").as_bytes())
        .map_err(|error| format!("write Geode request: {error}"))?;
    stream
        .flush()
        .map_err(|error| format!("flush Geode request: {error}"))?;
    let mut response = String::new();
    stream
        .read_to_string(&mut response)
        .map_err(|error| format!("read Geode response: {error}"))?;
    let value: Value = serde_json::from_str(&response)
        .map_err(|error| format!("decode Geode response: {error}"))?;
    if value.get("ok").and_then(Value::as_bool) != Some(true) {
        return Err(value
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("Geode refused the store")
            .to_string());
    }
    let handle = value
        .get("handle")
        .and_then(Value::as_str)
        .ok_or_else(|| "Geode response omitted handle".to_string())?
        .to_string();
    Ok(GeodeStoreResponse {
        handle,
        rotated: value
            .get("rotated")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        metadata: value.get("metadata").cloned().unwrap_or_else(|| json!({})),
    })
}

fn reload_loki(health_url: &str) -> Option<bool> {
    let reloaded = Command::new("systemctl")
        .args([
            "--user",
            "restart",
            "loki-commandcode.service",
            "bifrost.service",
        ])
        .status()
        .map(|status| status.success())
        .unwrap_or(false);
    if !reloaded {
        return Some(false);
    }
    for _ in 0..12 {
        std::thread::sleep(Duration::from_millis(500));
        if let Some(present) = loki_credential_present(health_url) {
            if present {
                return Some(true);
            }
        }
    }
    Some(false)
}

fn loki_credential_present(health_url: &str) -> Option<bool> {
    let without_scheme = health_url.strip_prefix("http://")?;
    let (authority, path) = match without_scheme.split_once('/') {
        Some((authority, path)) => (authority, format!("/{path}")),
        None => (without_scheme, "/".to_string()),
    };
    let mut stream = TcpStream::connect(authority).ok()?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let request = format!("GET {path} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).ok()?;
    let mut response = String::new();
    stream.read_to_string(&mut response).ok()?;
    let body = response.split_once("\r\n\r\n")?.1;
    let value: Value = serde_json::from_str(body).ok()?;
    let accounts = value.get("accounts")?.as_array()?;
    for pool in accounts {
        for account in pool.get("accounts")?.as_array()? {
            if account.get("alias").and_then(Value::as_str) == Some("goat") {
                return account.get("credential_present").and_then(Value::as_bool);
            }
        }
    }
    None
}

fn verify_token(
    token: &str,
    key: &[u8; 32],
    provider: &str,
    now: u64,
) -> Result<TokenClaims, &'static str> {
    let (payload_b64, signature_b64) = token.split_once('.').ok_or("malformed token")?;
    let signature = URL_SAFE_NO_PAD
        .decode(signature_b64)
        .map_err(|_| "invalid token signature")?;
    let expected = hmac_sha256(key, payload_b64.as_bytes());
    if !constant_time_eq(&signature, &expected) {
        return Err("invalid token signature");
    }
    let payload = URL_SAFE_NO_PAD
        .decode(payload_b64)
        .map_err(|_| "invalid token payload")?;
    let claims: TokenClaims =
        serde_json::from_slice(&payload).map_err(|_| "invalid token claims")?;
    if claims.exp <= now {
        return Err("token expired");
    }
    if claims.provider != provider {
        return Err("token provider mismatch");
    }
    if claims.sub.trim().is_empty() {
        return Err("token has no actor");
    }
    Ok(claims)
}

fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        let digest = Sha256::digest(key);
        block[..32].copy_from_slice(&digest);
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut inner_pad = [0u8; 64];
    let mut outer_pad = [0u8; 64];
    for index in 0..64 {
        inner_pad[index] = block[index] ^ 0x36;
        outer_pad[index] = block[index] ^ 0x5c;
    }
    let mut inner = Sha256::new();
    inner.update(inner_pad);
    inner.update(message);
    let inner_digest = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(outer_pad);
    outer.update(inner_digest);
    let digest = outer.finalize();
    let mut output = [0u8; 32];
    output.copy_from_slice(&digest);
    output
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in left.iter().zip(right) {
        diff |= a ^ b;
    }
    diff == 0
}

fn read_key_file(path: &Path) -> Result<[u8; 32], Box<dyn std::error::Error>> {
    let metadata = fs::metadata(path)
        .map_err(|error| format!("cannot read token key {}: {error}", path.display()))?;
    if metadata.permissions().mode() & 0o077 != 0 {
        return Err(format!("token key {} must be 0600", path.display()).into());
    }
    let bytes = fs::read(path)?;
    if bytes.len() == 32 {
        let mut key = [0u8; 32];
        key.copy_from_slice(&bytes);
        return Ok(key);
    }
    let text = String::from_utf8(bytes)?.trim().to_string();
    if text.len() != 64 {
        return Err("token key must be 32 raw bytes or 64 hex characters".into());
    }
    let mut key = [0u8; 32];
    for (index, byte) in key.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[index * 2..index * 2 + 2], 16)?;
    }
    Ok(key)
}

fn read_request(stream: &mut TcpStream) -> Result<HttpRequest, String> {
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        if let Some(position) = find_header_end(&buffer) {
            break position;
        }
        if buffer.len() > MAX_HEADER_BYTES {
            return Err("request headers exceed the bound".into());
        }
        let read = stream
            .read(&mut chunk)
            .map_err(|error| format!("read request: {error}"))?;
        if read == 0 {
            return Err("incomplete request".into());
        }
        buffer.extend_from_slice(&chunk[..read]);
    };
    let header_text = std::str::from_utf8(&buffer[..header_end])
        .map_err(|_| "request headers are not UTF-8".to_string())?;
    let mut lines = header_text.split("\r\n");
    let request_line = lines.next().ok_or("missing request line")?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next().ok_or("missing method")?.to_string();
    let target = parts.next().ok_or("missing target")?;
    let path = target.split('?').next().unwrap_or(target).to_string();
    let mut headers = HashMap::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_string());
        }
    }
    let content_length = headers
        .get("content-length")
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(0);
    if content_length > MAX_REQUEST_BODY {
        return Err("request body exceeds the bound".into());
    }
    let body_start = header_end + 4;
    let mut body = buffer[body_start..].to_vec();
    while body.len() < content_length {
        let read = stream
            .read(&mut chunk)
            .map_err(|error| format!("read body: {error}"))?;
        if read == 0 {
            return Err("incomplete request body".into());
        }
        body.extend_from_slice(&chunk[..read]);
    }
    body.truncate(content_length);
    Ok(HttpRequest {
        method,
        path,
        headers,
        body,
    })
}

fn find_header_end(buffer: &[u8]) -> Option<usize> {
    buffer.windows(4).position(|window| window == b"\r\n\r\n")
}

fn write_response(
    stream: &mut TcpStream,
    response: &HttpResponse,
) -> Result<(), Box<dyn std::error::Error>> {
    let reason = match response.status {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        502 => "Bad Gateway",
        _ => "Error",
    };
    let mut head = format!(
        "HTTP/1.1 {} {reason}\r\n\
         Content-Type: {}\r\n\
         Content-Length: {}\r\n\
         Cache-Control: no-store\r\n\
         X-Content-Type-Options: nosniff\r\n\
         Referrer-Policy: no-referrer\r\n\
         Connection: close\r\n",
        response.status,
        response.content_type,
        response.body.len()
    );
    for header in &response.extra_headers {
        head.push_str(header);
        head.push_str("\r\n");
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes())?;
    stream.write_all(&response.body)?;
    stream.flush()?;
    Ok(())
}

fn audit(config: &Config, entry: Value) {
    if let Some(parent) = config.audit_file.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let mut options = OpenOptions::new();
    options.create(true).append(true);
    if let Ok(mut file) = options.open(&config.audit_file) {
        let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
        let line = format!("{}\n", entry);
        let _ = file.write_all(line.as_bytes());
        let _ = file.flush();
    }
    if let Some(actor) = entry.get("actor").and_then(Value::as_str) {
        if let Some(outcome) = entry.get("outcome").and_then(Value::as_str) {
            if let Some(reference) = entry.get("reference").and_then(Value::as_str) {
                eprintln!(
                    "geode-save: audit actor={actor} outcome={outcome} reference={reference}"
                );
            }
        }
    }
}

fn html_attr(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::BufRead;

    fn token(key: &[u8; 32], claims: &TokenClaims) -> String {
        let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).unwrap());
        let signature = URL_SAFE_NO_PAD.encode(hmac_sha256(key, payload.as_bytes()));
        format!("{payload}.{signature}")
    }

    #[test]
    fn token_roundtrip_and_rejections() {
        let key = [9u8; 32];
        let claims = TokenClaims {
            sub: "avery@fpl.dev".into(),
            provider: PROVIDER_ID.into(),
            exp: 100,
            nonce: "n1".into(),
        };
        let signed = token(&key, &claims);
        let verified = verify_token(&signed, &key, PROVIDER_ID, 99).unwrap();
        assert_eq!(verified.sub, "avery@fpl.dev");
        assert!(verify_token(&signed, &key, PROVIDER_ID, 101).is_err());
        assert!(verify_token(&signed, &[8u8; 32], PROVIDER_ID, 99).is_err());
        assert!(verify_token(&signed, &key, "other", 99).is_err());
        assert!(verify_token("bad", &key, PROVIDER_ID, 99).is_err());
    }

    #[test]
    fn embed_html_escapes_config_and_never_contains_secret() {
        let html = EMBED_HTML
            .replace("__ANCESTORS__", &html_attr("https://hysteresis.myc"))
            .replace("__DEFAULT_LABEL__", &html_attr(DEFAULT_LABEL));
        assert!(html.contains("data-ancestors=\"https://hysteresis.myc\""));
        assert!(html.contains("type=\"password\""));
        assert!(html.contains("src=\"/embed.js\""));
        assert!(!EMBED_JS.contains("console.log"));
    }

    #[test]
    fn geode_store_roundtrip_over_unix_socket() {
        // Exercise the exact JSON protocol against a small mock server.
        let dir = std::env::temp_dir().join(format!("geode-save-test-{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let socket = dir.join("geode.sock");
        let _ = fs::remove_file(&socket);
        let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        let thread = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut line = String::new();
            std::io::BufReader::new(stream.try_clone().unwrap())
                .read_line(&mut line)
                .unwrap();
            let request: Value = serde_json::from_str(line.trim()).unwrap();
            assert_eq!(request["op"], "store");
            assert_eq!(request["reference"], REFERENCE);
            assert_eq!(request["purpose"], PURPOSE);
            assert_eq!(request["label"], DEFAULT_LABEL);
            assert_eq!(
                request["secret_b64"].as_str().unwrap(),
                STANDARD.encode(b"test-value")
            );
            stream
                .write_all(b"{\"ok\":true,\"handle\":\"geode://fungos/command-code-goat/key\",\"rotated\":false,\"metadata\":{\"created_at\":1,\"rotated_at\":1}}\n")
                .unwrap();
        });
        let response =
            geode_store(&socket, REFERENCE, PURPOSE, DEFAULT_LABEL, "test-value").unwrap();
        assert_eq!(response.handle, REFERENCE);
        assert!(!response.rotated);
        thread.join().unwrap();
        let _ = fs::remove_dir_all(&dir);
    }
}
