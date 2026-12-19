use crate::config::{Location, PalisadeConfig, Server};
use crate::config_manager::ConfigManager;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{header::AUTHORIZATION, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use subtle::ConstantTimeEq;
use tokio::net::TcpStream;

type BoxBody = http_body_util::combinators::BoxBody<Bytes, hyper::Error>;
pub const PUBLICATION_PATH: &str = "/deploy/routes";
pub const LEGACY_PUBLICATION_PATH: &str = "/shroud/routes";

pub fn is_receiver_path(path: &str) -> bool {
    [PUBLICATION_PATH, LEGACY_PUBLICATION_PATH]
        .iter()
        .any(|base| {
            path == *base
                || path == format!("{base}/capabilities")
                || path == format!("{base}/drain")
        })
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Route {
    pub source_name: String,
    pub route_host: String,
    pub vm: String,
    pub service_id: String,
    pub service_name: String,
    pub domain: String,
    pub path: String,
    pub addr: String,
    #[serde(default)]
    pub use_tls: bool,
    #[serde(default)]
    pub tls_domain_override: Option<String>,
    /// Owner-declared origin check, performed through the exact proposed addr.
    /// Absent only for legacy publishers; upgraded controllers require the
    /// httpUpstreamReadiness capability before publishing these contracts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub readiness: Option<HttpReadiness>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpReadiness {
    pub path: String,
    pub expected_status: u16,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RouteSet {
    pub source: String,
    pub source_name: String,
    pub route_host: String,
    pub generation: u64,
    pub routes: Vec<Route>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct Accepted {
    generation: u64,
    digest: String,
    routes: RouteSet,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
struct DurableState {
    #[serde(default)]
    sources: BTreeMap<String, Accepted>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DrainRequest {
    source_name: String,
    generation: u64,
    addr: String,
}

#[derive(Clone)]
pub struct RouteReceiver {
    token: Arc<String>,
    source_name: Arc<String>,
    state_path: PathBuf,
    state: Arc<Mutex<DurableState>>,
    config: Arc<ConfigManager>,
}

impl RouteReceiver {
    pub fn new(
        config: Arc<ConfigManager>,
        state_path: impl Into<PathBuf>,
        token: String,
        source_name: String,
    ) -> Result<Self, String> {
        if token.is_empty() {
            return Err("route publication bearer token must not be empty".into());
        }
        if source_name.is_empty() {
            return Err("route publication source name must not be empty".into());
        }
        let state_path = state_path.into();
        let state = if state_path.exists() {
            let bytes = std::fs::read(&state_path).map_err(|e| e.to_string())?;
            serde_json::from_slice(&bytes).map_err(|e| format!("invalid route state: {e}"))?
        } else {
            DurableState::default()
        };
        let receiver = Self {
            token: Arc::new(token),
            source_name: Arc::new(source_name),
            state_path,
            state: Arc::new(Mutex::new(state)),
            config,
        };
        receiver.activate(&receiver.state.lock().unwrap())?;
        Ok(receiver)
    }

    pub async fn handle(
        &self,
        req: Request<hyper::body::Incoming>,
    ) -> Result<Response<BoxBody>, std::convert::Infallible> {
        let path = req.uri().path();
        if !is_receiver_path(path) {
            return Ok(response(
                StatusCode::NOT_FOUND,
                serde_json::json!({"error":"not found"}),
            ));
        }
        if !self.authorized(&req) {
            return Ok(response(
                StatusCode::UNAUTHORIZED,
                serde_json::json!({"error":"unauthorized"}),
            ));
        }
        if req.method() == hyper::Method::GET && path.ends_with("/capabilities") {
            return Ok(response(
                StatusCode::OK,
                serde_json::json!({
                    "protocol":"shroud.routes.v1", "generationAck":true,
                    "upstreamReadiness":true, "httpUpstreamReadiness":true, "drainAck":true
                }),
            ));
        }
        if req.method() == hyper::Method::POST && path.ends_with("/drain") {
            let body = match req.collect().await {
                Ok(body) => body.to_bytes(),
                Err(e) => {
                    return Ok(response(
                        StatusCode::BAD_REQUEST,
                        serde_json::json!({"error":e.to_string()}),
                    ))
                }
            };
            let drain: DrainRequest = match serde_json::from_slice(&body) {
                Ok(drain) => drain,
                Err(e) => {
                    return Ok(response(
                        StatusCode::BAD_REQUEST,
                        serde_json::json!({"error":format!("invalid drain request: {e}")}),
                    ))
                }
            };
            if drain.source_name != *self.source_name {
                return Ok(response(
                    StatusCode::FORBIDDEN,
                    serde_json::json!({"error":"token is not authorized for sourceName"}),
                ));
            }
            if let Err(e) = self.drain(&drain).await {
                return Ok(response(
                    StatusCode::CONFLICT,
                    serde_json::json!({"error":e}),
                ));
            }
            return Ok(response(
                StatusCode::OK,
                serde_json::json!({
                    "sourceName":drain.source_name, "generation":drain.generation,
                    "addr":drain.addr, "drained":true
                }),
            ));
        }
        let publication_base = path == PUBLICATION_PATH || path == LEGACY_PUBLICATION_PATH;
        if (req.method() != hyper::Method::POST && req.method() != hyper::Method::PUT)
            || !publication_base
        {
            return Ok(response(
                StatusCode::METHOD_NOT_ALLOWED,
                serde_json::json!({"error":"method not allowed"}),
            ));
        }
        let body = match req.collect().await {
            Ok(body) => body.to_bytes(),
            Err(e) => {
                return Ok(response(
                    StatusCode::BAD_REQUEST,
                    serde_json::json!({"error":e.to_string()}),
                ))
            }
        };
        let routes: RouteSet = match serde_json::from_slice(&body) {
            Ok(routes) => routes,
            Err(e) => {
                return Ok(response(
                    StatusCode::BAD_REQUEST,
                    serde_json::json!({"error":format!("invalid route set: {e}")}),
                ))
            }
        };
        if let Err(e) = validate(&routes) {
            return Ok(response(
                StatusCode::BAD_REQUEST,
                serde_json::json!({"error":e}),
            ));
        }
        if routes.source_name != *self.source_name {
            return Ok(response(
                StatusCode::FORBIDDEN,
                serde_json::json!({"error":"token is not authorized for sourceName"}),
            ));
        }
        match self.replay_status(&routes) {
            Ok(true) => {
                return Ok(response(
                    StatusCode::OK,
                    serde_json::json!({
                        "sourceName":routes.source_name, "generation":routes.generation, "applied":true
                    }),
                ))
            }
            Ok(false) => {}
            Err(e) => {
                return Ok(response(
                    StatusCode::CONFLICT,
                    serde_json::json!({"error":e}),
                ))
            }
        }
        if let Err(error) = self.check_upstreams(&routes).await {
            return Ok(response(
                StatusCode::SERVICE_UNAVAILABLE,
                serde_json::json!({"error":error}),
            ));
        }
        match self.apply(routes) {
            Ok((source, generation)) => Ok(response(
                StatusCode::OK,
                serde_json::json!({
                    "sourceName":source, "generation":generation, "applied":true
                }),
            )),
            Err(ApplyError::Conflict(e)) => Ok(response(
                StatusCode::CONFLICT,
                serde_json::json!({"error":e}),
            )),
            Err(ApplyError::Internal(e)) => Ok(response(
                StatusCode::INTERNAL_SERVER_ERROR,
                serde_json::json!({"error":e}),
            )),
        }
    }

    pub fn reconcile(&self) -> Result<(), String> {
        let state = self
            .state
            .lock()
            .map_err(|_| "route state lock poisoned".to_string())?;
        self.activate(&state)
    }

    async fn check_upstreams(&self, routes: &RouteSet) -> Result<(), String> {
        validate(routes)?;
        for route in &routes.routes {
            let probe = async {
                let stream = TcpStream::connect(&route.addr)
                    .await
                    .map_err(|_| "TCP connection failed".to_string())?;
                let Some(readiness) = &route.readiness else {
                    return Ok(());
                };
                let status = if route.use_tls {
                    // Match the proxy's trust roots and SNI; never weaken TLS
                    // or replace an IP-pinned transport check with public DNS.
                    let (_, roots) = self
                        .config
                        .load()
                        .get_cert_resolver_and_root_store()
                        .map_err(|_| "upstream TLS trust configuration failed".to_string())?;
                    let config = rustls::ClientConfig::builder()
                        .with_root_certificates(roots)
                        .with_no_client_auth();
                    let name = route
                        .tls_domain_override
                        .as_ref()
                        .unwrap_or(&route.domain)
                        .clone();
                    let name = rustls::pki_types::ServerName::try_from(name)
                        .map_err(|_| "invalid upstream TLS name".to_string())?;
                    let stream = tokio_rustls::TlsConnector::from(Arc::new(config))
                        .connect(name, stream)
                        .await
                        .map_err(|_| "upstream TLS handshake failed".to_string())?;
                    probe_http(stream, route, readiness).await?
                } else {
                    probe_http(stream, route, readiness).await?
                };
                if status.as_u16() != readiness.expected_status {
                    return Err(format!(
                        "HTTP readiness returned {}; expected {}",
                        status.as_u16(),
                        readiness.expected_status
                    ));
                }
                Ok(())
            };
            match tokio::time::timeout(Duration::from_secs(2), probe).await {
                Ok(Ok(())) => {}
                Ok(Err(error)) => {
                    return Err(format!("upstream {} readiness failed: {error}", route.addr))
                }
                Err(_) => return Err(format!("upstream {} readiness timed out", route.addr)),
            }
        }
        Ok(())
    }

    fn authorized<B>(&self, req: &Request<B>) -> bool {
        let Some(value) = req
            .headers()
            .get(AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
        else {
            return false;
        };
        let Some(value) = value.strip_prefix("Bearer ") else {
            return false;
        };
        value.as_bytes().ct_eq(self.token.as_bytes()).into()
    }

    fn replay_status(&self, routes: &RouteSet) -> Result<bool, String> {
        let encoded = serde_json::to_vec(routes).map_err(|e| e.to_string())?;
        let digest = format!("{:x}", Sha256::digest(encoded));
        let state = self
            .state
            .lock()
            .map_err(|_| "route state lock poisoned".to_string())?;
        let Some(old) = state.sources.get(&routes.source_name) else {
            return Ok(false);
        };
        if routes.generation < old.generation {
            return Err("stale route generation".into());
        }
        if routes.generation == old.generation {
            return if digest == old.digest {
                Ok(true)
            } else {
                Err("generation reused with different route content".into())
            };
        }
        Ok(false)
    }

    fn validate_drain(&self, drain: &DrainRequest) -> Result<(), String> {
        let addr = drain
            .addr
            .parse::<std::net::SocketAddr>()
            .map_err(|_| "drain addr must be an IP socket address")?;
        let state = self
            .state
            .lock()
            .map_err(|_| "route state lock poisoned".to_string())?;
        let accepted = state
            .sources
            .get(&drain.source_name)
            .ok_or("route source has no accepted generation")?;
        if accepted.generation != drain.generation {
            return Err("drain generation is not the accepted generation".into());
        }
        if state.sources.values().any(|source| {
            source
                .routes
                .routes
                .iter()
                .any(|route| route.addr.parse::<std::net::SocketAddr>().ok() == Some(addr))
        }) {
            return Err("endpoint is still present in the accepted route set".into());
        }
        // Static routes are also owners. Never fence a shared endpoint away
        // from a live route maintained outside this dynamic source.
        let static_config = self.base_config(&state)?;
        if static_config
            .server
            .values()
            .flat_map(|server| &server.location)
            .any(|location| {
                location
                    .resolved_upstreams()
                    .iter()
                    .any(|upstream| upstream.addr == addr)
            })
        {
            return Err("endpoint is still present in static routes".into());
        }
        // Serialize admission fencing against route publication. A stale
        // routing snapshot cannot connect after a successful drain.
        crate::backend_activity::fence(addr);
        Ok(())
    }

    async fn drain(&self, drain: &DrainRequest) -> Result<(), String> {
        tokio::time::timeout(Duration::from_secs(8), self.drain_endpoint(drain))
            .await
            .map_err(|_| "endpoint drain verification timed out".to_string())?
    }

    async fn drain_endpoint(&self, drain: &DrainRequest) -> Result<(), String> {
        self.reject_static_alias(drain).await?;
        self.validate_drain(drain)?;
        let addr = drain.addr.parse().map_err(|_| "invalid drain address")?;
        // Shroud's request budget is ten seconds. Return a retryable conflict
        // within that budget rather than timing out the transport.
        tokio::time::timeout(Duration::from_secs(5), async {
            while !crate::backend_activity::is_drained(addr) {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .map_err(|_| "upstream endpoint has not drained".to_string())?;
        // Publication may have advanced while waiting. Never acknowledge an
        // old generation, or an endpoint which was republished meanwhile.
        self.reject_static_alias(drain).await?;
        self.validate_drain(drain)
    }

    async fn reject_static_alias(&self, drain: &DrainRequest) -> Result<(), String> {
        let addr = drain
            .addr
            .parse::<std::net::SocketAddr>()
            .map_err(|_| "invalid drain address")?;
        let config = {
            let state = self.state.lock().map_err(|_| "route state lock poisoned")?;
            self.base_config(&state)?
        };
        for location in config.server.values().flat_map(|server| &server.location) {
            for raw in std::iter::once(&location.addr).chain(
                location
                    .upstream
                    .iter()
                    .filter(|upstream| upstream.weight > 0)
                    .map(|upstream| &upstream.addr),
            ) {
                if raw.is_empty() {
                    continue;
                }
                if let Ok(candidate) = raw.parse::<std::net::SocketAddr>() {
                    if candidate == addr {
                        return Err("endpoint is still present in static routes".into());
                    }
                    continue; // Numeric addresses were checked under the publication lock.
                }
                let addresses =
                    tokio::time::timeout(Duration::from_secs(1), tokio::net::lookup_host(raw))
                        .await
                        .map_err(|_| "static upstream resolution timed out")?
                        .map_err(|e| format!("cannot verify static upstream ownership: {e}"))?;
                if addresses.into_iter().any(|candidate| candidate == addr) {
                    return Err("endpoint is still present in static routes".into());
                }
            }
        }
        Ok(())
    }

    fn apply(&self, routes: RouteSet) -> Result<(String, u64), ApplyError> {
        let encoded =
            serde_json::to_vec(&routes).map_err(|e| ApplyError::Internal(e.to_string()))?;
        let digest = format!("{:x}", Sha256::digest(encoded));
        let mut state = self
            .state
            .lock()
            .map_err(|_| ApplyError::Internal("route state lock poisoned".into()))?;
        if let Some(old) = state.sources.get(&routes.source_name) {
            if routes.generation < old.generation {
                return Err(ApplyError::Conflict("stale route generation".into()));
            }
            if routes.generation == old.generation {
                if digest != old.digest {
                    return Err(ApplyError::Conflict(
                        "generation reused with different route content".into(),
                    ));
                }
                return Ok((routes.source_name, routes.generation));
            }
        }
        let old_state = state.clone();
        state.sources.insert(
            routes.source_name.clone(),
            Accepted {
                generation: routes.generation,
                digest,
                routes: routes.clone(),
            },
        );
        persist(&self.state_path, &state).map_err(ApplyError::Internal)?;
        if let Err(e) = self.activate(&state) {
            *state = old_state;
            let _ = persist(&self.state_path, &state);
            return Err(ApplyError::Internal(e));
        }
        Ok((routes.source_name, routes.generation))
    }

    fn base_config(&self, state: &DurableState) -> Result<PalisadeConfig, String> {
        let text = std::fs::read_to_string(self.config.path()).map_err(|e| e.to_string())?;
        let mut live: PalisadeConfig = toml::from_str(&text).map_err(|e| e.to_string())?;
        // Older admin config snapshots persisted generated routes. Accepted
        // receiver state, not those stale entries, owns this namespace. Remove
        // them even when a later publication contains fewer or zero routes.
        let owned_prefixes: Vec<_> = state
            .sources
            .keys()
            .map(String::as_str)
            .chain(std::iter::once(self.source_name.as_str()))
            .map(|source| format!("dynamic.{source}."))
            .collect();
        live.server
            .retain(|name, _| !owned_prefixes.iter().any(|prefix| name.starts_with(prefix)));
        Ok(live)
    }

    fn activate(&self, state: &DurableState) -> Result<(), String> {
        let mut live = self.base_config(state)?;
        for (source, accepted) in &state.sources {
            for (index, route) in accepted.routes.routes.iter().enumerate() {
                live.server.insert(
                    format!("dynamic.{source}.{index}"),
                    Server {
                        domain: route.domain.clone(),
                        location: vec![Location {
                            path: Some(route.path.clone()),
                            dest_path: None,
                            addr: route.addr.clone(),
                            use_tls: route.use_tls,
                            tls_domain_override: route.tls_domain_override.clone(),
                            auth: None,
                            strip_path: true,
                            upstream: Vec::new(),
                            service_kind: None,
                            discovery_priority: 0,
                            health: None,
                            failover: crate::config::LocationFailover::default(),
                        }],
                    },
                );
            }
        }
        for server in live.server.values() {
            for location in &server.location {
                if let Ok(addr) = location.addr.parse() {
                    crate::backend_activity::publish(addr);
                }
            }
        }
        self.config.replace_live(live);
        Ok(())
    }
}

#[derive(Debug)]
enum ApplyError {
    Conflict(String),
    Internal(String),
}

fn validate(set: &RouteSet) -> Result<(), String> {
    // `native` is a first-class source: a validated Soil manifest activates
    // through the host runtime directly, with no Fab/CI producer in the path.
    if !matches!(set.source.as_str(), "native" | "fab-deploy" | "shroud") {
        return Err("unsupported source protocol".into());
    }
    if set.source_name.is_empty() || set.source_name.len() > 128 {
        return Err("invalid sourceName".into());
    }
    if set.generation == 0 {
        return Err("generation must be positive".into());
    }
    if set.routes.len() > 10_000 {
        return Err("too many routes".into());
    }
    let mut keys = HashSet::new();
    for route in &set.routes {
        if route.source_name != set.source_name || route.route_host != set.route_host {
            return Err("route ownership does not match route set".into());
        }
        if route.domain.is_empty()
            || route.domain.len() > 253
            || route.domain.contains('/')
            || route.domain.contains(char::is_whitespace)
        {
            return Err("invalid route domain".into());
        }
        if !route.path.starts_with('/') {
            return Err("route path must start with /".into());
        }
        if let Some(readiness) = &route.readiness {
            let uri: hyper::Uri = readiness
                .path
                .parse()
                .map_err(|_| "invalid HTTP readiness path")?;
            if !readiness.path.starts_with('/')
                || readiness.path.starts_with("//")
                || uri.scheme().is_some()
                || uri.authority().is_some()
                || readiness.path.contains('#')
                || !(200..400).contains(&readiness.expected_status)
            {
                return Err(
                    "HTTP readiness requires an origin path and valid expected status".into(),
                );
            }
        }
        route
            .addr
            .parse::<std::net::SocketAddr>()
            .map_err(|_| "route addr must be an IP socket address")?;
        if !keys.insert((route.domain.clone(), route.path.clone())) {
            return Err("duplicate domain and path".into());
        }
    }
    Ok(())
}

async fn probe_http<T>(
    stream: T,
    route: &Route,
    readiness: &HttpReadiness,
) -> Result<StatusCode, String>
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .map_err(|_| "HTTP handshake failed".to_string())?;
    let request = Request::builder()
        .uri(&readiness.path)
        .header(hyper::header::HOST, &route.domain)
        .header(hyper::header::CONNECTION, "close")
        .body(Full::new(Bytes::new()))
        .map_err(|_| "invalid HTTP readiness request".to_string())?;
    // Poll the connection in this scope, not a detached task: timeout, reply,
    // or cancellation drops the socket. Redirects are never followed.
    let response = sender.send_request(request);
    tokio::pin!(connection, response);
    tokio::select! {
        response = &mut response => response.map(|response| response.status())
            .map_err(|_| "HTTP readiness response failed".to_string()),
        _ = &mut connection => response.await.map(|response| response.status())
            .map_err(|_| "upstream closed before HTTP readiness response".into()),
    }
}

fn persist(path: &Path, state: &DurableState) -> Result<(), String> {
    let parent = path.parent().ok_or("route state path has no parent")?;
    std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    let tmp = parent.join(format!(
        ".{}.tmp",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("routes")
    ));
    let bytes = serde_json::to_vec_pretty(state).map_err(|e| e.to_string())?;
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(&tmp)
        .map_err(|e| e.to_string())?;
    file.write_all(&bytes).map_err(|e| e.to_string())?;
    file.sync_all().map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, path).map_err(|e| e.to_string())?;
    std::fs::File::open(parent)
        .and_then(|directory| directory.sync_all())
        .map_err(|e| e.to_string())
}

fn response(status: StatusCode, value: serde_json::Value) -> Response<BoxBody> {
    Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .body(
            Full::new(Bytes::from(value.to_string()))
                .map_err(|never| match never {})
                .boxed(),
        )
        .unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "palisade-{name}-{}-{}",
            std::process::id(),
            time::OffsetDateTime::now_utc().unix_timestamp_nanos()
        ));
        std::fs::create_dir_all(&path).unwrap();
        path
    }

    fn receiver(dir: &Path) -> RouteReceiver {
        let config_path = dir.join("config.toml");
        std::fs::write(&config_path, "listen_addr = '127.0.0.1:0'\n").unwrap();
        RouteReceiver::new(
            Arc::new(ConfigManager::new(config_path.to_str().unwrap())),
            dir.join("routes.json"),
            "secret".into(),
            "fab-deploy".into(),
        )
        .unwrap()
    }

    fn route_set(generation: u64, addr: &str) -> RouteSet {
        RouteSet {
            source: "fab-deploy".into(),
            source_name: "fab-deploy".into(),
            route_host: "shroud-guest".into(),
            generation,
            routes: vec![Route {
                source_name: "fab-deploy".into(),
                route_host: "shroud-guest".into(),
                vm: "api-1".into(),
                service_id: "api-1".into(),
                service_name: "http".into(),
                domain: "api.example.test".into(),
                path: "/".into(),
                addr: addr.into(),
                use_tls: false,
                tls_domain_override: None,
                readiness: None,
            }],
        }
    }

    async fn http_origin(status: u16) -> (String, tokio::task::JoinHandle<String>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            loop {
                let byte = stream.read_u8().await.unwrap();
                request.push(byte);
                if request.ends_with(b"\r\n\r\n") {
                    break;
                }
                assert!(request.len() < 8192);
            }
            stream
                .write_all(
                    format!(
                        "HTTP/1.1 {status} Test\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
            String::from_utf8(request).unwrap()
        });
        (addr, task)
    }

    #[tokio::test]
    async fn probes_exact_transport_health_path_host_and_expected_status() {
        let dir = temp_dir("http-ready");
        let receiver = receiver(&dir);
        let (addr, request) = http_origin(204).await;
        let mut set = route_set(1, &addr);
        set.routes[0].readiness = Some(HttpReadiness {
            path: "/healthz".into(),
            expected_status: 204,
        });
        receiver.check_upstreams(&set).await.unwrap();
        let request = request.await.unwrap().to_lowercase();
        assert!(request.starts_with("get /healthz http/1.1\r\n"));
        assert!(request.contains("host: api.example.test\r\n"));
        receiver.apply(set).unwrap();
        assert_eq!(
            receiver.state.lock().unwrap().sources["fab-deploy"].generation,
            1
        );
    }

    #[tokio::test]
    async fn stale_proxy_502_and_redirect_do_not_replace_accepted_route() {
        let dir = temp_dir("http-failed");
        let receiver = receiver(&dir);
        receiver.apply(route_set(1, "127.0.0.1:8080")).unwrap();
        let old_state = std::fs::read(&receiver.state_path).unwrap();
        for status in [502, 302, 401, 200] {
            let (addr, task) = http_origin(status).await;
            let mut candidate = route_set(2, &addr);
            candidate.routes[0].readiness = Some(HttpReadiness {
                path: "/healthz".into(),
                expected_status: 204,
            });
            assert!(receiver
                .check_upstreams(&candidate)
                .await
                .unwrap_err()
                .contains(&format!("returned {status}")));
            task.await.unwrap();
            assert_eq!(std::fs::read(&receiver.state_path).unwrap(), old_state);
            assert_eq!(
                receiver.state.lock().unwrap().sources["fab-deploy"].generation,
                1
            );
        }
    }

    #[tokio::test]
    async fn tcp_only_proxy_is_bounded_and_releases_probe_connection() {
        use tokio::io::AsyncReadExt;
        let dir = temp_dir("http-timeout");
        let receiver = receiver(&dir);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut set = route_set(1, &listener.local_addr().unwrap().to_string());
        set.routes[0].readiness = Some(HttpReadiness {
            path: "/healthz".into(),
            expected_status: 200,
        });
        let task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut bytes = Vec::new();
            stream.read_to_end(&mut bytes).await.unwrap();
        });
        assert!(receiver
            .check_upstreams(&set)
            .await
            .unwrap_err()
            .contains("timed out"));
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .unwrap()
            .unwrap();
        assert!(!receiver.state_path.exists());
    }

    #[test]
    fn readiness_contract_rejects_non_origin_paths_and_invalid_status() {
        for (path, status) in [
            ("https://other.test/healthz", 200),
            ("//other.test/healthz", 200),
            ("/healthz#fragment", 200),
            ("/healthz", 0),
        ] {
            let mut set = route_set(1, "127.0.0.1:8080");
            set.routes[0].readiness = Some(HttpReadiness {
                path: path.into(),
                expected_status: status,
            });
            assert!(validate(&set).is_err());
        }
    }

    #[test]
    fn fences_generations_and_replays_identical_content_after_restart() {
        let dir = temp_dir("generation");
        let first = receiver(&dir);
        first.apply(route_set(1, "127.0.0.1:8080")).unwrap();
        first.apply(route_set(1, "127.0.0.1:8080")).unwrap();
        assert!(matches!(
            first.apply(route_set(1, "127.0.0.1:8081")),
            Err(ApplyError::Conflict(_))
        ));
        assert!(matches!(
            first.apply(route_set(0, "127.0.0.1:8080")),
            Err(ApplyError::Conflict(_))
        ));

        let restarted = receiver(&dir);
        restarted.apply(route_set(1, "127.0.0.1:8080")).unwrap();
        assert_eq!(
            restarted
                .config
                .load()
                .get_addr_from_host_path("api.example.test".into(), "/")
                .unwrap()
                .addr,
            "127.0.0.1:8080".parse().unwrap()
        );
        let mut withdrawn = route_set(2, "127.0.0.1:8080");
        withdrawn.routes.clear();
        restarted.apply(withdrawn).unwrap();
        restarted
            .validate_drain(&DrainRequest {
                source_name: "fab-deploy".into(),
                generation: 2,
                addr: "127.0.0.1:8080".into(),
            })
            .unwrap();
        assert!(restarted
            .validate_drain(&DrainRequest {
                source_name: "fab-deploy".into(),
                generation: 1,
                addr: "127.0.0.1:8080".into(),
            })
            .is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn validates_route_ownership_and_address() {
        let mut routes = route_set(1, "not-an-address");
        assert!(validate(&routes).is_err());
        routes.routes[0].addr = "127.0.0.1:80".into();
        routes.routes[0].source_name = "other".into();
        assert!(validate(&routes).is_err());
    }

    #[test]
    fn canonical_and_legacy_paths_are_supported() {
        for base in [PUBLICATION_PATH, LEGACY_PUBLICATION_PATH] {
            assert!(is_receiver_path(base));
            assert!(is_receiver_path(&format!("{base}/capabilities")));
            assert!(is_receiver_path(&format!("{base}/drain")));
        }
    }

    #[test]
    fn saved_dynamic_routes_are_reconstructed_not_resurrected_or_static_owners() {
        let dir = temp_dir("saved-dynamic");
        let first = receiver(&dir);
        first.apply(route_set(1, "127.0.0.1:29992")).unwrap();
        first.config.write_to_disk().unwrap();
        first.apply(route_set(2, "127.0.0.1:29993")).unwrap();
        first
            .validate_drain(&DrainRequest {
                source_name: "fab-deploy".into(),
                generation: 2,
                addr: "127.0.0.1:29992".into(),
            })
            .unwrap();
        let mut withdrawn = route_set(3, "127.0.0.1:29993");
        withdrawn.routes.clear();
        first.apply(withdrawn).unwrap();
        assert!(first
            .config
            .load()
            .get_addr_from_host_path("api.example.test".into(), "/")
            .is_none());
        let restarted = receiver(&dir);
        assert!(restarted
            .config
            .load()
            .get_addr_from_host_path("api.example.test".into(), "/")
            .is_none());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn genuine_static_owners_still_prevent_draining() {
        let dir = temp_dir("static-owner");
        let receiver = receiver(&dir);
        std::fs::write(receiver.config.path(), "listen_addr='127.0.0.1:0'\n[server.static]\ndomain='static.example.test'\n[[server.static.location]]\naddr='127.0.0.1:29994'\npath='/'\nuse_tls=false\n").unwrap();
        receiver.apply(route_set(1, "127.0.0.1:29995")).unwrap();
        assert!(receiver
            .validate_drain(&DrainRequest {
                source_name: "fab-deploy".into(),
                generation: 1,
                addr: "127.0.0.1:29994".into()
            })
            .unwrap_err()
            .contains("static routes"));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn unrelated_socket_does_not_block_withdrawn_endpoint() {
        let dir = temp_dir("scoped-drain");
        let receiver = receiver(&dir);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let held = crate::backend_activity::connect(addr).await.unwrap();
        receiver.apply(route_set(1, &addr.to_string())).unwrap();
        let withdrawn = DrainRequest {
            source_name: "fab-deploy".into(),
            generation: 1,
            addr: "127.0.0.1:29991".into(),
        };
        tokio::time::timeout(Duration::from_millis(200), receiver.drain(&withdrawn))
            .await
            .unwrap()
            .unwrap();
        drop(held);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn own_socket_blocks_and_republication_invalidates_pending_ack() {
        let dir = temp_dir("republish-drain");
        let receiver = receiver(&dir);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        receiver.apply(route_set(1, &addr.to_string())).unwrap();
        let held = crate::backend_activity::connect(addr).await.unwrap();
        let mut withdrawn = route_set(2, &addr.to_string());
        withdrawn.routes.clear();
        receiver.apply(withdrawn).unwrap();
        let request = DrainRequest {
            source_name: "fab-deploy".into(),
            generation: 2,
            addr: addr.to_string(),
        };
        let pending = receiver.drain(&request);
        tokio::pin!(pending);
        assert!(
            tokio::time::timeout(Duration::from_millis(50), &mut pending)
                .await
                .is_err()
        );
        assert!(crate::backend_activity::connect(addr).await.is_err());
        receiver.apply(route_set(3, &addr.to_string())).unwrap();
        drop(held);
        // Even after socket closure, the withdrawn generation cannot ack.
        assert!(tokio::time::timeout(Duration::from_secs(6), pending)
            .await
            .unwrap()
            .is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }

    // --- Native Soil manifest activation fixture -------------------------
    //
    // Bounded, isolated, deterministic: a declarative manifest compiles to the
    // existing RouteSet and activates through the same generation/digest/
    // readiness/drain mechanisms. The source id is `native`; no Fab or CI
    // producer is in the path.

    #[derive(Deserialize)]
    struct FixtureManifest {
        schema: String,
        activation: FixtureActivation,
        routes: Vec<FixtureRoute>,
    }

    #[derive(Deserialize)]
    struct FixtureActivation {
        generation: u64,
        #[allow(dead_code)]
        drain: String,
        #[allow(dead_code)]
        fail_closed: bool,
    }

    #[derive(Deserialize)]
    struct FixtureRoute {
        source: String,
        source_name: String,
        route_host: String,
        domain: String,
        path: String,
        // Declared for completeness; the fixture binds the origin to a free
        // loopback port at compile time rather than the manifest's 18080.
        #[allow(dead_code)]
        addr: String,
        #[serde(default)]
        readiness_path: Option<String>,
        #[serde(default)]
        readiness_expect: Option<u16>,
    }

    fn compile_fixture(generation: u64, addr: &str) -> RouteSet {
        let text = include_str!("../tests/fixtures/ingress-activation.soil.toml");
        let manifest: FixtureManifest = toml::from_str(text).expect("parse manifest");
        assert_eq!(manifest.schema, "mycelium.ingress.v1");
        assert_eq!(manifest.activation.generation, 1);
        let route = manifest.routes.into_iter().next().expect("one route");
        RouteSet {
            source: route.source,
            source_name: route.source_name.clone(),
            route_host: route.route_host.clone(),
            generation,
            routes: vec![Route {
                source_name: route.source_name,
                route_host: route.route_host,
                vm: "fixture-vm".into(),
                service_id: "fixture-svc".into(),
                service_name: "http".into(),
                domain: route.domain,
                path: route.path,
                addr: addr.to_string(),
                use_tls: false,
                tls_domain_override: None,
                readiness: route.readiness_path.map(|path| HttpReadiness {
                    path,
                    expected_status: route.readiness_expect.unwrap_or(200),
                }),
            }],
        }
    }

    fn native_receiver(dir: &Path) -> RouteReceiver {
        let config_path = dir.join("config.toml");
        std::fs::write(&config_path, "listen_addr = '127.0.0.1:0'\n").unwrap();
        RouteReceiver::new(
            Arc::new(ConfigManager::new(config_path.to_str().unwrap())),
            dir.join("routes.json"),
            "secret".into(),
            "native".into(),
        )
        .unwrap()
    }

    fn route_digest(set: &RouteSet) -> String {
        format!("{:x}", Sha256::digest(serde_json::to_vec(set).unwrap()))
    }

    fn routes_digest(routes: &[Route]) -> String {
        format!("{:x}", Sha256::digest(serde_json::to_vec(routes).unwrap()))
    }

    #[tokio::test]
    async fn native_manifest_validates_and_fences_generations() {
        let dir = temp_dir("native-manifest");
        let receiver = native_receiver(&dir);
        let (addr, origin) = http_origin(204).await;
        let set = compile_fixture(1, &addr);
        validate(&set).expect("native source is accepted");
        assert_eq!(set.source, "native");
        receiver
            .check_upstreams(&set)
            .await
            .expect("readiness passes");
        let digest = route_digest(&set);
        receiver.apply(set.clone()).expect("activate generation 1");
        {
            let state = receiver.state.lock().unwrap();
            assert_eq!(state.sources["native"].generation, 1);
            assert_eq!(state.sources["native"].digest, digest);
        }
        // Identical replay is idempotent; stale/reused generations are fenced.
        receiver.apply(set.clone()).expect("replay generation 1");
        assert!(matches!(
            receiver.apply(compile_fixture(0, &addr)),
            Err(ApplyError::Conflict(_))
        ));
        let mut mutated = set;
        mutated.routes[0].addr = "127.0.0.1:9".into();
        assert!(matches!(
            receiver.apply(mutated),
            Err(ApplyError::Conflict(_))
        ));
        assert_eq!(
            receiver.state.lock().unwrap().sources["native"].generation,
            1
        );
        origin.await.unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn native_manifest_bad_readiness_preserves_last_known_good() {
        let dir = temp_dir("native-lkg");
        let receiver = native_receiver(&dir);
        let (good, good_task) = http_origin(204).await;
        let set1 = compile_fixture(1, &good);
        receiver.check_upstreams(&set1).await.unwrap();
        receiver.apply(set1).unwrap();
        let before = std::fs::read(&receiver.state_path).unwrap();

        let (bad, bad_task) = http_origin(502).await;
        let set2 = compile_fixture(2, &bad);
        assert!(
            receiver.check_upstreams(&set2).await.is_err(),
            "502 must fail readiness"
        );
        // Activation is only attempted after readiness passes, so the accepted
        // generation and the on-disk last-known-good are untouched.
        assert_eq!(std::fs::read(&receiver.state_path).unwrap(), before);
        assert_eq!(
            receiver.state.lock().unwrap().sources["native"].generation,
            1
        );
        assert!(receiver
            .config
            .load()
            .get_addr_from_host_path("fixture.myc".into(), "/")
            .is_some());
        good_task.await.unwrap();
        bad_task.await.unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn native_manifest_drains_and_survives_restart_with_rollback() {
        let dir = temp_dir("native-restart");
        let (addr, origin) = http_origin(204).await;
        let content1;
        {
            let receiver = native_receiver(&dir);
            let set1 = compile_fixture(1, &addr);
            content1 = routes_digest(&set1.routes);
            receiver.check_upstreams(&set1).await.unwrap();
            receiver.apply(set1).unwrap();

            // Withdraw the only route at generation 2, then drain the endpoint.
            let mut withdrawn = compile_fixture(2, &addr);
            withdrawn.routes.clear();
            receiver.check_upstreams(&withdrawn).await.unwrap();
            receiver.apply(withdrawn).unwrap();
            let drain = DrainRequest {
                source_name: "native".into(),
                generation: 2,
                addr: addr.clone(),
            };
            receiver.validate_drain(&drain).unwrap();
            receiver.drain(&drain).await.expect("drain old endpoint");
        }

        // A fresh receiver reconstructs the accepted generation from disk.
        let restarted = native_receiver(&dir);
        assert_eq!(
            restarted.state.lock().unwrap().sources["native"].generation,
            2
        );
        assert!(restarted
            .config
            .load()
            .get_addr_from_host_path("fixture.myc".into(), "/")
            .is_none());

        // Roll back the previous route *content* under a monotonic generation;
        // the generation is part of the receiver digest, so compare the routes.
        let rollback = compile_fixture(3, &addr);
        assert_eq!(routes_digest(&rollback.routes), content1);
        restarted.apply(rollback).unwrap();
        assert_eq!(
            restarted.state.lock().unwrap().sources["native"].generation,
            3
        );
        let live = restarted.config.load();
        assert_eq!(
            live.get_addr_from_host_path("fixture.myc".into(), "/")
                .unwrap()
                .addr,
            addr.parse().unwrap()
        );
        origin.await.unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }
}
