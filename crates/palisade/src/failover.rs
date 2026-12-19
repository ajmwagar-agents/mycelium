//! Active upstream health and single-writer failover.
//!
//! A location may declare an ordered set of upstreams, an active HTTP health
//! probe, and paths pinned to the lowest-priority tier. Health is observed
//! out-of-band; request forwarding never replays a request after bytes were
//! written to an upstream. The module stores only probe outcomes in memory and
//! never persists credentials, response bodies, or tokens.

use crate::config::{
    LocationFailover, LocationHealth, PalisadeConfig, ResolvedRoute, ResolvedUpstream,
};
use crate::config_manager::ConfigManager;
use crate::discovery::DiscoveryState;
use bytes::Bytes;
use http_body_util::{BodyExt, Empty};
use hyper::header::{ACCEPT, CONNECTION, HOST};
use hyper::Request;
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio_rustls::TlsConnector;

const MAX_HEALTH_BODY_BYTES: usize = 64 * 1024;

#[derive(Clone, Debug, Default)]
struct ProbeResult {
    healthy: bool,
    fields: BTreeMap<String, Value>,
}

#[derive(Clone, Default)]
pub struct UpstreamHealth {
    inner: Arc<RwLock<HashMap<String, ProbeResult>>>,
}

impl UpstreamHealth {
    pub fn new() -> Self {
        Self::default()
    }

    fn replace(&self, mut next: HashMap<String, ProbeResult>) {
        let mut inner = self
            .inner
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        // A failed probe has no response schema. Keep the last known schema
        // fields for compatibility comparisons, while the healthy bit remains
        // false so it can never be selected as an origin.
        for (key, result) in next.iter_mut() {
            if !result.healthy && result.fields.is_empty() {
                if let Some(previous) = inner.get(key) {
                    result.fields = previous.fields.clone();
                }
            }
        }
        *inner = next;
    }

    fn probe(&self, key: &str) -> Option<ProbeResult> {
        let inner = self
            .inner
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        inner.get(key).cloned()
    }

    pub fn is_healthy(&self, host: &str, upstream: &ResolvedUpstream) -> bool {
        self.probe(&health_key(host, upstream))
            .is_some_and(|probe| probe.healthy)
    }

    fn is_compatible(
        &self,
        host: &str,
        baseline: &ResolvedUpstream,
        candidate: &ResolvedUpstream,
        fields: &[String],
    ) -> bool {
        let Some(baseline) = self.probe(&health_key(host, baseline)) else {
            return false;
        };
        let Some(candidate) = self.probe(&health_key(host, candidate)) else {
            return false;
        };
        fields.iter().all(
            |field| match (baseline.fields.get(field), candidate.fields.get(field)) {
                (Some(left), Some(right)) => left == right,
                _ => false,
            },
        )
    }

    /// Probe every configured health target once and atomically replace the
    /// last observed outcomes. Removed targets disappear on the next pass.
    pub async fn refresh_once(&self, config: &PalisadeConfig, discovery: &DiscoveryState) {
        if !config.features.mcp_failover {
            self.replace(HashMap::new());
            return;
        }
        let targets = health_targets(config, discovery);
        if targets.is_empty() {
            self.replace(HashMap::new());
            return;
        }

        let tls = if targets.iter().any(|target| target.upstream.use_tls) {
            match config.get_cert_resolver_and_root_store() {
                Ok((_, root_store)) => {
                    let client_config = rustls::ClientConfig::builder()
                        .with_root_certificates(rustls::RootCertStore {
                            roots: root_store.roots.clone(),
                        })
                        .with_no_client_auth();
                    Some(TlsConnector::from(Arc::new(client_config)))
                }
                Err(error) => {
                    tracing::warn!(%error, "health TLS trust configuration failed; TLS upstreams are unhealthy");
                    None
                }
            }
        } else {
            None
        };

        let mut tasks = JoinSet::new();
        for target in targets {
            let key = target.key.clone();
            let tls = tls.clone();
            tasks.spawn(async move {
                let timeout = Duration::from_millis(target.health.timeout_ms.max(1));
                let result = match tokio::time::timeout(timeout, probe_target(&target, tls)).await {
                    Ok(Ok(result)) => result,
                    Ok(Err(error)) => {
                        tracing::debug!(upstream = %key, %error, "upstream health probe failed");
                        ProbeResult::default()
                    }
                    Err(_) => {
                        tracing::debug!(upstream = %key, "upstream health probe timed out");
                        ProbeResult::default()
                    }
                };
                (key, result)
            });
        }

        let mut next = HashMap::new();
        while let Some(result) = tasks.join_next().await {
            if let Ok((key, result)) = result {
                next.insert(key, result);
            }
        }
        self.replace(next);
    }

    /// Refresh on a bounded interval and immediately after configuration
    /// reloads. The caller performs the first pass before accepting requests.
    pub async fn run(
        self: Arc<Self>,
        config_manager: ConfigManager,
        mut changed: watch::Receiver<u64>,
        discovery: Arc<DiscoveryState>,
    ) {
        loop {
            let config = config_manager.load();
            let interval = health_interval(&config);
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_millis(interval)) => {}
                result = changed.changed() => {
                    if result.is_err() {
                        return;
                    }
                }
            }
            let config = config_manager.load();
            self.refresh_once(&config, &discovery).await;
        }
    }
}

/// Build the upstream TLS connector from the configured trust roots. Shared
/// with discovery health probes so configured and discovered candidates agree
/// about which certificates are trusted.
pub(crate) fn tls_connector_for(config: &PalisadeConfig) -> Option<TlsConnector> {
    match config.get_cert_resolver_and_root_store() {
        Ok((_, root_store)) => {
            let client_config = rustls::ClientConfig::builder()
                .with_root_certificates(rustls::RootCertStore {
                    roots: root_store.roots.clone(),
                })
                .with_no_client_auth();
            Some(TlsConnector::from(Arc::new(client_config)))
        }
        Err(error) => {
            tracing::warn!(%error, "health TLS trust configuration failed; TLS upstreams are unhealthy");
            None
        }
    }
}

/// Probe one discovered replica/path using the same dial path traffic uses.
/// A 2xx response marks it healthy; connection/TLS/status failures fail closed
/// for this probe. When the lease publishes no health path, the caller falls
/// back to a bounded TCP/SOCKS handshake.
pub(crate) async fn probe_discovered(
    upstream: &ResolvedUpstream,
    host: &str,
    path: &str,
    tls: Option<TlsConnector>,
) -> bool {
    let stream = match crate::backend_activity::connect_upstream(upstream).await {
        Ok(stream) => stream,
        Err(error) => {
            tracing::debug!(?error, addr = %upstream.addr, "discovered replica connect failed");
            return false;
        }
    };
    let probe = if upstream.use_tls {
        let Some(connector) = tls else {
            return false;
        };
        let name = upstream.tls_domain_override.as_deref().unwrap_or(host);
        let Ok(server_name) = ServerName::try_from(name) else {
            return false;
        };
        match connector.connect(server_name.to_owned(), stream).await {
            Ok(stream) => probe_http(stream, path, host).await,
            Err(error) => {
                tracing::debug!(?error, host, "discovered replica TLS probe failed");
                return false;
            }
        }
    } else {
        probe_http(stream, path, host).await
    };
    match probe {
        Ok((status, _)) => (200..300).contains(&status),
        Err(error) => {
            tracing::debug!(?error, host, path, "discovered replica HTTP probe failed");
            false
        }
    }
}

fn health_interval(config: &PalisadeConfig) -> u64 {
    config
        .server
        .values()
        .flat_map(|server| &server.location)
        .filter_map(|location| location.health.as_ref())
        .map(|health| health.interval_ms)
        .min()
        .unwrap_or(2000)
        .max(100)
}

struct HealthTarget {
    key: String,
    host: String,
    upstream: ResolvedUpstream,
    health: LocationHealth,
}

fn health_targets(config: &PalisadeConfig, discovery: &DiscoveryState) -> Vec<HealthTarget> {
    if !config.features.mcp_failover {
        return Vec::new();
    }
    let mut targets = BTreeMap::new();
    for server in config.server.values() {
        for location in &server.location {
            let Some(health) = location.health.as_ref() else {
                continue;
            };
            let dynamic = if config.features.mycelium_service_discovery {
                location
                    .service_kind
                    .as_deref()
                    .map(|kind| discovery.upstreams(kind))
                    .unwrap_or_default()
            } else {
                Vec::new()
            };
            for upstream in location.resolved_upstreams_with(dynamic) {
                let key = health_key(&server.domain, &upstream);
                targets.entry(key.clone()).or_insert_with(|| HealthTarget {
                    key,
                    host: server.domain.clone(),
                    upstream,
                    health: health.clone(),
                });
            }
        }
    }
    targets.into_values().collect()
}

fn health_key(host: &str, upstream: &ResolvedUpstream) -> String {
    format!(
        "{}|{}|{}|{}|{}",
        host.to_ascii_lowercase(),
        upstream.addr,
        upstream.use_tls,
        upstream.tls_domain_override.as_deref().unwrap_or(""),
        upstream
            .proxy
            .as_ref()
            .map(|proxy| format!("{}|{}|{}", proxy.proxy, proxy.host, proxy.port))
            .unwrap_or_default(),
    )
}

async fn probe_target(
    target: &HealthTarget,
    tls: Option<TlsConnector>,
) -> anyhow::Result<ProbeResult> {
    let stream = crate::backend_activity::connect_upstream(&target.upstream).await?;
    let path = target.health.path.as_str();
    let (status, body) = if target.upstream.use_tls {
        let connector = tls.ok_or_else(|| anyhow::anyhow!("TLS trust is unavailable"))?;
        let name = target
            .upstream
            .tls_domain_override
            .as_deref()
            .unwrap_or(&target.host);
        let server_name = ServerName::try_from(name)?.to_owned();
        let stream = connector.connect(server_name, stream).await?;
        probe_http(stream, path, &target.host).await?
    } else {
        probe_http(stream, path, &target.host).await?
    };

    if status != target.health.expected_status {
        return Ok(ProbeResult::default());
    }

    let needs_json =
        !target.health.require_json.is_empty() || !target.health.compatibility_fields.is_empty();
    if !needs_json {
        return Ok(ProbeResult {
            healthy: true,
            fields: BTreeMap::new(),
        });
    }

    let Ok(value) = serde_json::from_slice::<Value>(&body) else {
        return Ok(ProbeResult::default());
    };
    for (field, expected) in &target.health.require_json {
        if extract_json_field(&value, field) != Some(expected) {
            return Ok(ProbeResult::default());
        }
    }
    let mut fields = BTreeMap::new();
    for field in &target.health.compatibility_fields {
        if let Some(value) = extract_json_field(&value, field) {
            fields.insert(field.clone(), value.clone());
        }
    }
    Ok(ProbeResult {
        healthy: true,
        fields,
    })
}

async fn probe_http<S>(stream: S, path: &str, host: &str) -> anyhow::Result<(u16, Vec<u8>)>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let io = TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let request = Request::builder()
        .method("GET")
        .uri(path)
        .header(HOST, host)
        .header(ACCEPT, "application/json")
        .header(CONNECTION, "close")
        .body(Empty::<Bytes>::new())?;
    let response = sender.send_request(request).await?;
    let status = response.status().as_u16();
    let mut body = response.into_body();
    let mut bytes = Vec::new();
    while let Some(frame) = body.frame().await {
        let frame = frame?;
        if let Some(data) = frame.data_ref() {
            if bytes.len() + data.len() > MAX_HEALTH_BODY_BYTES {
                anyhow::bail!("health response body exceeded limit");
            }
            bytes.extend_from_slice(data);
        }
    }
    Ok((status, bytes))
}

fn extract_json_field<'a>(value: &'a Value, field: &str) -> Option<&'a Value> {
    if let Some(pointer) = field.strip_prefix('/') {
        return value.pointer(&format!("/{pointer}"));
    }
    let mut current = value;
    for part in field.split('.') {
        current = current.get(part)?;
    }
    Some(current)
}

pub fn is_pinned_path(failover: &LocationFailover, path: &str) -> bool {
    failover.pin_paths.iter().any(|pinned| {
        path == pinned || (pinned.ends_with('/') && path.starts_with(pinned.as_str()))
    })
}

/// Choose healthy candidates in priority/weight/config order. When the route
/// is pinned, only the primary (lowest priority number) tier is eligible.
pub fn select_upstreams(
    route: &ResolvedRoute,
    health: &UpstreamHealth,
    pinned: bool,
) -> Vec<ResolvedUpstream> {
    let Some(primary_priority) = route.primary_priority() else {
        return Vec::new();
    };
    let health_enabled = route.health.is_some();
    let mut eligible: Vec<ResolvedUpstream> = route
        .upstreams
        .iter()
        .filter(|upstream| !pinned || upstream.priority == primary_priority)
        .filter(|upstream| !health_enabled || health.is_healthy(&route.host, upstream))
        .cloned()
        .collect();

    if let Some(health_config) = route.health.as_ref() {
        if !health_config.compatibility_fields.is_empty() && !eligible.is_empty() {
            let baseline = route
                .upstreams
                .iter()
                .find(|upstream| upstream.priority == primary_priority);
            if let Some(baseline) = baseline {
                eligible.retain(|upstream| {
                    health.is_compatible(
                        &route.host,
                        baseline,
                        upstream,
                        &health_config.compatibility_fields,
                    )
                });
            }
        }
    }
    eligible
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{LocationFailover, LocationHealth};
    use std::collections::HashMap;
    use std::net::SocketAddr;

    fn upstream(name: &str, port: u16, priority: u32) -> ResolvedUpstream {
        ResolvedUpstream {
            name: Some(name.to_string()),
            addr: format!("127.0.0.1:{port}").parse::<SocketAddr>().unwrap(),
            use_tls: false,
            tls_domain_override: None,
            priority,
            weight: 100,
            index: (port - 3000) as usize,
            proxy: None,
        }
    }

    fn route(upstreams: Vec<ResolvedUpstream>, health: Option<LocationHealth>) -> ResolvedRoute {
        ResolvedRoute {
            host: "mcp.test".to_string(),
            path_to_strip: None,
            auth: None,
            upstreams,
            health,
            failover: LocationFailover::default(),
        }
    }

    fn probe(healthy: bool, fields: BTreeMap<String, Value>) -> ProbeResult {
        ProbeResult { healthy, fields }
    }

    #[test]
    fn pinned_paths_use_exact_matches_or_explicit_slash_prefixes() {
        let failover = LocationFailover {
            pin_paths: vec![
                "/authorize".into(),
                "/oauth/callback".into(),
                "/token".into(),
                "/register/".into(),
            ],
            ..Default::default()
        };
        for path in ["/authorize", "/oauth/callback", "/token", "/register/child"] {
            assert!(is_pinned_path(&failover, path), "{path} should be pinned");
        }
        for path in ["/authorize/child", "/mcp", "/tokenize"] {
            assert!(
                !is_pinned_path(&failover, path),
                "{path} should not be pinned"
            );
        }
    }

    #[test]
    fn unhealthy_primary_fails_over_only_for_unpinned_traffic() {
        let primary = upstream("primary", 3000, 0);
        let standby = upstream("standby", 3001, 10);
        let health_config = LocationHealth {
            path: "/health".into(),
            expected_status: 200,
            interval_ms: 10,
            timeout_ms: 100,
            require_json: BTreeMap::new(),
            compatibility_fields: Vec::new(),
        };
        let route = route(vec![primary.clone(), standby.clone()], Some(health_config));
        let health = UpstreamHealth::new();
        let mut state = HashMap::new();
        state.insert(
            health_key(&route.host, &primary),
            probe(false, BTreeMap::new()),
        );
        state.insert(
            health_key(&route.host, &standby),
            probe(true, BTreeMap::new()),
        );
        health.replace(state);

        let unpinned = select_upstreams(&route, &health, false);
        assert_eq!(unpinned.len(), 1);
        assert_eq!(unpinned[0].label(), "standby");
        assert!(select_upstreams(&route, &health, true).is_empty());
    }

    #[test]
    fn pinned_traffic_never_uses_a_healthy_standby() {
        let primary = upstream("primary", 3000, 0);
        let standby = upstream("standby", 3001, 10);
        let route = route(
            vec![primary.clone(), standby.clone()],
            Some(LocationHealth {
                path: "/health".into(),
                expected_status: 200,
                interval_ms: 10,
                timeout_ms: 100,
                require_json: BTreeMap::new(),
                compatibility_fields: Vec::new(),
            }),
        );
        let health = UpstreamHealth::new();
        let mut state = HashMap::new();
        state.insert(
            health_key(&route.host, &primary),
            probe(true, BTreeMap::new()),
        );
        state.insert(
            health_key(&route.host, &standby),
            probe(true, BTreeMap::new()),
        );
        health.replace(state);

        let pinned = select_upstreams(&route, &health, true);
        assert_eq!(pinned.len(), 1);
        assert_eq!(pinned[0].label(), "primary");
    }

    #[test]
    fn incompatible_service_fields_prevent_failover() {
        let primary = upstream("primary", 3000, 0);
        let standby = upstream("standby", 3001, 10);
        let route = route(
            vec![primary.clone(), standby.clone()],
            Some(LocationHealth {
                path: "/health".into(),
                expected_status: 200,
                interval_ms: 10,
                timeout_ms: 100,
                require_json: BTreeMap::new(),
                compatibility_fields: vec!["service".into(), "protocol".into()],
            }),
        );
        let health = UpstreamHealth::new();
        let mut primary_fields = BTreeMap::new();
        primary_fields.insert("service".to_string(), serde_json::json!("mcp-oauth"));
        primary_fields.insert("protocol".to_string(), serde_json::json!(1));
        let mut standby_fields = primary_fields.clone();
        standby_fields.insert("protocol".to_string(), serde_json::json!(2));

        let mut state = HashMap::new();
        state.insert(
            health_key(&route.host, &primary),
            probe(false, primary_fields),
        );
        state.insert(
            health_key(&route.host, &standby),
            probe(true, standby_fields),
        );
        health.replace(state);

        // Without a healthy primary there is no compatible fallback schema.
        assert!(select_upstreams(&route, &health, false).is_empty());

        let mut state = HashMap::new();
        state.insert(
            health_key(&route.host, &primary),
            probe(
                true,
                BTreeMap::from([
                    ("service".to_string(), serde_json::json!("mcp-oauth")),
                    ("protocol".to_string(), serde_json::json!(1)),
                ]),
            ),
        );
        state.insert(
            health_key(&route.host, &standby),
            probe(true, BTreeMap::new()),
        );
        health.replace(state);
        // A candidate missing a required compatibility field is excluded.
        let healthy_primary = select_upstreams(&route, &health, false);
        assert_eq!(healthy_primary.len(), 1);
        assert_eq!(healthy_primary[0].label(), "primary");
    }
}
