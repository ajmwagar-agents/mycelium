//! Mycelium application service discovery for upstream candidates.
//!
//! This is the runtime side of the `[features] mycelium_service_discovery`
//! flag. It polls the same `mycelium node status --json` and
//! `mycelium services --json` catalog the resolver and local frontdoor consume,
//! then turns fresh application leases into bounded upstream candidates for
//! locations that declare `service_kind` and a host table for catalog-derived
//! `.myc` routes.
//!
//! Hostnames are resolved through the existing Mycelium resolver when one is
//! configured (or discoverable from `dns/active-settings.json`), not through a
//! second DNS policy. Every replica is health-checked when the feature is
//! enabled; a remote hostname endpoint is checked over both its direct DNS
//! path and the native Mycelium SOCKS/iroh service proxy when that proxy is
//! configured. Only healthy replicas enter the routing snapshot, and all
//! healthy replicas remain ordered local-first for failover.

use crate::config::{PalisadeConfig, ResolvedUpstream, SocksTarget};
use crate::config_manager::ConfigManager;
use fpl_resource_observation::ServiceCatalog;
use hickory_resolver::config::{NameServerConfig, ResolverConfig};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::TokioResolver;
use mycelium_dns_policy::service_names::claimed_services;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::process::Command;
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio_rustls::TlsConnector;

const COMMAND_TIMEOUT: Duration = Duration::from_secs(10);
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_OUTPUT_BYTES: usize = 8 * 1024 * 1024;

#[derive(Clone, Default)]
pub struct DiscoveryState {
    snapshot: Arc<RwLock<Snapshot>>,
}

#[derive(Clone, Default)]
struct Snapshot {
    by_kind: BTreeMap<String, Vec<ResolvedUpstream>>,
    /// Exact candidates grouped by the claimed service name. Derived `.myc`
    /// routes use this so two services sharing one kind do not bleed into each
    /// other's logical name.
    by_host: BTreeMap<String, Vec<ResolvedUpstream>>,
    /// Canonical service names from fresh observations to their service kind.
    hosts: BTreeMap<String, String>,
}

impl DiscoveryState {
    pub fn new() -> Self {
        Self::default()
    }

    /// Configured upstream candidates discovered for `kind`, or exact
    /// candidates for a synthetic `host:<name>` key used by derived routes.
    pub fn upstreams(&self, kind: &str) -> Vec<ResolvedUpstream> {
        let snapshot = self
            .snapshot
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(host) = kind.strip_prefix("host:") {
            snapshot.by_host.get(host).cloned().unwrap_or_default()
        } else {
            snapshot.by_kind.get(kind).cloned().unwrap_or_default()
        }
    }

    /// Synthetic lookup key for a claimed host name. Configured kind-based
    /// routes still use real service kinds directly.
    pub fn kind_for_host(&self, host: &str) -> Option<String> {
        let host = normalize_host(host)?;
        self.snapshot
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .hosts
            .get_key_value(&host)
            .map(|(host, _)| format!("host:{host}"))
    }

    pub fn kinds(&self) -> Vec<String> {
        self.snapshot
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .by_kind
            .keys()
            .cloned()
            .collect()
    }

    fn replace(&self, next: Snapshot) {
        *self
            .snapshot
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = next;
    }

    /// Poll the configured Mycelium CLI once. A disabled feature or failed
    /// command clears the discovered set rather than retaining stale routes.
    pub async fn refresh_once(&self, config: &PalisadeConfig) {
        if !config.features.mycelium_service_discovery {
            self.replace(Snapshot::default());
            return;
        }
        let bin = &config.features.mycelium_bin;
        if bin.as_os_str().is_empty() {
            self.replace(Snapshot::default());
            return;
        }
        let node_id = run_json(bin, &["node", "status", "--json"])
            .await
            .ok()
            .and_then(|status| {
                status
                    .pointer("/node/hello/node_id")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
            })
            .unwrap_or_default();
        let catalog = match run_json(bin, &["services", "--json"]).await {
            Ok(catalog) => catalog,
            Err(error) => {
                tracing::warn!(%error, "Mycelium service discovery failed; clearing upstreams");
                self.replace(Snapshot::default());
                return;
            }
        };
        let proxy = match config.features.mycelium_service_proxy.as_deref() {
            Some(raw) => match parse_service_proxy(raw) {
                Ok(proxy) => Some(proxy),
                Err(error) => {
                    tracing::warn!(%error, "Mycelium service proxy is invalid; clearing upstreams");
                    self.replace(Snapshot::default());
                    return;
                }
            },
            None => None,
        };
        let dns_server = match resolve_dns_server(config) {
            Ok(server) => server,
            Err(error) => {
                tracing::warn!(%error, "Mycelium DNS resolver configuration is invalid; clearing upstreams");
                self.replace(Snapshot::default());
                return;
            }
        };
        let resolver = match dns_server {
            Some(server) => match build_resolver(server) {
                Ok(resolver) => Some(resolver),
                Err(error) => {
                    tracing::warn!(%error, %server, "Mycelium DNS resolver setup failed; clearing upstreams");
                    self.replace(Snapshot::default());
                    return;
                }
            },
            None => None,
        };
        let health = if config.features.mycelium_discovery_health_check {
            Some(HealthCheck {
                timeout: Duration::from_millis(
                    config
                        .features
                        .mycelium_discovery_health_timeout_ms
                        .clamp(50, 10_000),
                ),
                tls: crate::failover::tls_connector_for(config),
            })
        } else {
            None
        };
        match parse_catalog_raw(&node_id, &catalog, now_unix()) {
            Ok(raw) => {
                let snapshot =
                    resolve_catalog_with(raw, proxy.as_deref(), resolver.as_ref(), health.as_ref())
                        .await;
                self.replace(snapshot);
            }
            Err(error) => {
                tracing::warn!(%error, "Mycelium service catalog was invalid; clearing upstreams");
                self.replace(Snapshot::default());
            }
        }
    }

    /// Refresh on a bounded interval and immediately after configuration
    /// reloads. The caller performs the first pass before accepting requests.
    pub async fn run(
        self: Arc<Self>,
        config_manager: ConfigManager,
        mut changed: watch::Receiver<u64>,
    ) {
        loop {
            let config = config_manager.load();
            let interval =
                Duration::from_secs(config.features.mycelium_service_refresh_secs.clamp(1, 3600));
            tokio::select! {
                _ = tokio::time::sleep(interval) => {}
                result = changed.changed() => {
                    if result.is_err() {
                        return;
                    }
                }
            }
            let config = config_manager.load();
            self.refresh_once(&config).await;
        }
    }
}

#[derive(Clone)]
struct HealthCheck {
    timeout: Duration,
    tls: Option<TlsConnector>,
}

#[derive(Clone)]
struct Candidate {
    local: bool,
    endpoint: String,
    label: Option<String>,
    names: Vec<String>,
    address: CandidateAddress,
    port: u16,
    use_tls: bool,
    health_path: Option<String>,
}

#[derive(Clone)]
enum CandidateAddress {
    Ip(IpAddr),
    Host(String),
}

struct RawCatalog {
    by_kind: BTreeMap<String, Vec<Candidate>>,
    hosts: BTreeMap<String, String>,
}

struct ResolvedEntry {
    kind: String,
    names: Vec<String>,
    local: bool,
    endpoint: String,
    probe_host: String,
    health_path: Option<String>,
    upstream: ResolvedUpstream,
}

fn parse_catalog_raw(local_node: &str, catalog: &Value, now: u64) -> Result<RawCatalog, String> {
    let catalog: ServiceCatalog =
        serde_json::from_value(catalog.clone()).map_err(|error| error.to_string())?;
    let mut by_kind: BTreeMap<String, Vec<Candidate>> = BTreeMap::new();
    // Use the same name projection as DNS and the local frontdoor. A service
    // observation only becomes a route host when a fresh application-owned
    // lease claims it and the shared naming rule accepts it.
    let mut hosts = BTreeMap::new();
    let mut names_by_service: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for claim in claimed_services(&catalog, now).map_err(|error| error.to_string())? {
        let kind = claim.kind.clone();
        names_by_service.insert(claim.service_id.clone(), claim.names.clone());
        for name in claim.names {
            hosts.insert(name, kind.clone());
        }
    }
    for observation in catalog.observations {
        let kind = observation.value.kind.trim();
        if kind.is_empty() || !observation.is_fresh_at(now) {
            continue;
        }
        let node = observation
            .value
            .attributes
            .get("node_id")
            .map(String::as_str)
            .unwrap_or(observation.provenance.observer.as_str());
        let local = !local_node.is_empty()
            && (node == local_node || observation.provenance.observer == local_node);
        let label = observation
            .value
            .attributes
            .get("node_name")
            .cloned()
            .or_else(|| (!node.is_empty()).then(|| node.to_owned()));
        let names = names_by_service
            .get(&observation.service_id.0)
            .cloned()
            .unwrap_or_default();
        let health_path = observation
            .value
            .attributes
            .get("healthz")
            .or_else(|| observation.value.attributes.get("readyz"))
            .filter(|path| path.starts_with('/'))
            .cloned();
        let mut seen = BTreeSet::new();
        for endpoint in observation.value.endpoints {
            if !seen.insert(endpoint.clone()) {
                continue;
            }
            let Some((address, port, use_tls)) = parse_endpoint(&endpoint, local) else {
                continue;
            };
            by_kind.entry(kind.to_owned()).or_default().push(Candidate {
                local,
                endpoint,
                label: label.clone(),
                names: names.clone(),
                address,
                port,
                use_tls,
                health_path: health_path.clone(),
            });
        }
    }
    Ok(RawCatalog { by_kind, hosts })
}

#[cfg(test)]
async fn resolve_catalog(raw: RawCatalog, proxy: Option<&str>) -> Snapshot {
    resolve_catalog_with(raw, proxy, None, None).await
}

async fn resolve_catalog_with(
    raw: RawCatalog,
    proxy: Option<&str>,
    resolver: Option<&TokioResolver>,
    health: Option<&HealthCheck>,
) -> Snapshot {
    let mut entries = Vec::new();
    for (kind, candidates) in raw.by_kind {
        let mut seen = BTreeSet::new();
        for candidate in candidates {
            let addresses = resolve_candidate(&candidate, resolver).await;
            let probe_host = match &candidate.address {
                CandidateAddress::Host(host) => host.clone(),
                CandidateAddress::Ip(ip) => ip.to_string(),
            };
            let socks = socks_target(&candidate, proxy);

            // Resolve the DNS/overlay path for every address the existing
            // resolver gives us. A remote hostname can have both this path
            // and the native Mycelium iroh proxy path healthy; keep both.
            for addr in &addresses {
                if !candidate.local && addr.ip().is_loopback() {
                    continue;
                }
                let key = format!("{}|{}|direct", addr, candidate.use_tls);
                if !seen.insert(key) {
                    continue;
                }
                entries.push(ResolvedEntry {
                    kind: kind.clone(),
                    names: candidate.names.clone(),
                    local: candidate.local,
                    endpoint: candidate.endpoint.clone(),
                    probe_host: probe_host.clone(),
                    health_path: candidate.health_path.clone(),
                    upstream: ResolvedUpstream {
                        name: candidate.label.clone(),
                        addr: *addr,
                        use_tls: candidate.use_tls,
                        tls_domain_override: None,
                        priority: 0,
                        weight: 100,
                        index: 0,
                        proxy: None,
                    },
                });
            }

            if let Some(target) = socks {
                // Even if DNS could not resolve this hostname, the local
                // SOCKS proxy can route by mesh name. The placeholder only
                // keys routing/drain state; `connect_upstream` dials through
                // the proxy target instead of this socket address.
                let addr = addresses
                    .first()
                    .copied()
                    .unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], candidate.port)));
                let key = format!(
                    "{}|{}|proxy:{}@{}",
                    addr, candidate.use_tls, target.host, target.proxy
                );
                if seen.insert(key) {
                    entries.push(ResolvedEntry {
                        kind: kind.clone(),
                        names: candidate.names.clone(),
                        local: candidate.local,
                        endpoint: candidate.endpoint.clone(),
                        probe_host: probe_host.clone(),
                        health_path: candidate.health_path.clone(),
                        upstream: ResolvedUpstream {
                            name: candidate.label.clone(),
                            addr,
                            use_tls: candidate.use_tls,
                            tls_domain_override: None,
                            priority: 0,
                            weight: 100,
                            index: 0,
                            proxy: Some(target),
                        },
                    });
                }
            }
        }
    }

    let mut healthy = vec![false; entries.len()];
    if let Some(check) = health {
        let mut tasks = JoinSet::new();
        for (index, entry) in entries.iter().enumerate() {
            let upstream = entry.upstream.clone();
            let host = entry.probe_host.clone();
            let health_path = entry.health_path.clone();
            let timeout = check.timeout;
            let tls = check.tls.clone();
            tasks.spawn(async move {
                let ok = if let Some(path) = health_path {
                    matches!(
                        tokio::time::timeout(
                            timeout,
                            crate::failover::probe_discovered(&upstream, &host, &path, tls),
                        )
                        .await,
                        Ok(true)
                    )
                } else {
                    matches!(
                        tokio::time::timeout(
                            timeout,
                            crate::backend_activity::connect_upstream(&upstream),
                        )
                        .await,
                        Ok(Ok(_))
                    )
                };
                (index, ok)
            });
        }
        while let Some(joined) = tasks.join_next().await {
            if let Ok((index, ok)) = joined {
                healthy[index] = ok;
            }
        }
        for (index, entry) in entries.iter().enumerate() {
            if !healthy[index] {
                tracing::debug!(
                    kind = %entry.kind,
                    endpoint = %entry.endpoint,
                    proxy = entry.upstream.proxy.as_ref().map(|p| p.host.as_str()).unwrap_or("direct"),
                    "discovered replica failed health check"
                );
            }
        }
    } else {
        healthy.fill(true);
    }

    let mut grouped: BTreeMap<String, Vec<(bool, String, ResolvedUpstream)>> = BTreeMap::new();
    let mut grouped_hosts: BTreeMap<String, Vec<(bool, String, ResolvedUpstream)>> =
        BTreeMap::new();
    for (index, entry) in entries.into_iter().enumerate() {
        if !healthy[index] {
            continue;
        }
        let item = (entry.local, entry.endpoint, entry.upstream);
        grouped.entry(entry.kind).or_default().push(item.clone());
        for name in entry.names {
            grouped_hosts.entry(name).or_default().push(item.clone());
        }
    }
    fn finish_groups(
        groups: BTreeMap<String, Vec<(bool, String, ResolvedUpstream)>>,
    ) -> BTreeMap<String, Vec<ResolvedUpstream>> {
        let mut out = BTreeMap::new();
        for (key, mut resolved) in groups {
            resolved.sort_by(|left, right| {
                right
                    .0
                    .cmp(&left.0)
                    .then_with(|| left.1.cmp(&right.1))
                    .then_with(|| left.2.addr.to_string().cmp(&right.2.addr.to_string()))
                    .then_with(|| left.2.use_tls.cmp(&right.2.use_tls))
                    .then_with(|| left.2.proxy.is_some().cmp(&right.2.proxy.is_some()))
            });
            let upstreams: Vec<ResolvedUpstream> = resolved
                .into_iter()
                .enumerate()
                .map(|(index, (_, _, mut upstream))| {
                    upstream.index = index;
                    upstream
                })
                .collect();
            if !upstreams.is_empty() {
                out.insert(key, upstreams);
            }
        }
        out
    }
    Snapshot {
        by_kind: finish_groups(grouped),
        by_host: finish_groups(grouped_hosts),
        hosts: raw.hosts,
    }
}

fn socks_target(candidate: &Candidate, proxy: Option<&str>) -> Option<SocksTarget> {
    if candidate.local {
        return None;
    }
    let proxy = proxy?;
    match &candidate.address {
        CandidateAddress::Host(host) => Some(SocksTarget {
            proxy: proxy.to_owned(),
            host: host.clone(),
            port: candidate.port,
        }),
        CandidateAddress::Ip(_) => None,
    }
}

fn resolve_dns_server(config: &PalisadeConfig) -> Result<Option<SocketAddr>, String> {
    if let Some(raw) = &config.features.mycelium_dns_server {
        let server = raw
            .parse()
            .map_err(|error| format!("invalid mycelium_dns_server `{raw}`: {error}"))?;
        return Ok(Some(server));
    }
    Ok(discovered_dns_server(&config.features.mycelium_bin))
}

fn discovered_dns_server(mycelium_bin: &Path) -> Option<SocketAddr> {
    let home = std::env::var_os("MYCELIUM_HOME")
        .map(PathBuf::from)
        .or_else(|| {
            mycelium_bin
                .parent()
                .and_then(Path::parent)
                .map(Path::to_path_buf)
        })?;
    let bytes = std::fs::read(home.join("dns/active-settings.json")).ok()?;
    let value: Value = serde_json::from_slice(&bytes).ok()?;
    value
        .pointer("/resolver/listen/0")
        .and_then(Value::as_str)?
        .parse()
        .ok()
}

fn build_resolver(server: SocketAddr) -> Result<TokioResolver, String> {
    let mut name_server = NameServerConfig::udp_and_tcp(server.ip());
    for connection in &mut name_server.connections {
        connection.port = server.port();
    }
    let config = ResolverConfig::from_parts(None, Vec::new(), vec![name_server]);
    TokioResolver::builder_with_config(config, TokioRuntimeProvider::default())
        .build()
        .map_err(|error| format!("build Mycelium DNS resolver: {error}"))
}

async fn resolve_candidate(
    candidate: &Candidate,
    resolver: Option<&TokioResolver>,
) -> Vec<SocketAddr> {
    match &candidate.address {
        CandidateAddress::Ip(ip) => vec![SocketAddr::new(*ip, candidate.port)],
        CandidateAddress::Host(host) => {
            if !candidate.local
                && (host.eq_ignore_ascii_case("localhost") || host.ends_with(".localhost"))
            {
                return Vec::new();
            }
            let mut out: Vec<SocketAddr> = if let Some(resolver) = resolver {
                match tokio::time::timeout(LOOKUP_TIMEOUT, resolver.lookup_ip(host.clone())).await {
                    Ok(Ok(found)) => found
                        .iter()
                        .map(|ip| SocketAddr::new(ip, candidate.port))
                        .collect(),
                    Ok(Err(error)) => {
                        tracing::debug!(%error, %host, "Mycelium resolver lookup failed");
                        Vec::new()
                    }
                    Err(_) => {
                        tracing::debug!(%host, "Mycelium resolver lookup timed out");
                        Vec::new()
                    }
                }
            } else {
                let lookup = tokio::net::lookup_host((host.as_str(), candidate.port));
                match tokio::time::timeout(LOOKUP_TIMEOUT, lookup).await {
                    Ok(Ok(addrs)) => addrs.collect(),
                    Ok(Err(error)) => {
                        tracing::debug!(%error, %host, "service endpoint hostname lookup failed");
                        Vec::new()
                    }
                    Err(_) => {
                        tracing::debug!(%host, "service endpoint hostname lookup timed out");
                        Vec::new()
                    }
                }
            };
            out.sort();
            out.dedup();
            out.truncate(8);
            out
        }
    }
}

fn parse_endpoint(endpoint: &str, local: bool) -> Option<(CandidateAddress, u16, bool)> {
    let url = reqwest::Url::parse(endpoint).ok()?;
    let use_tls = match url.scheme() {
        "http" => false,
        "https" => true,
        _ => return None,
    };
    if !url.username().is_empty() || url.password().is_some() {
        return None;
    }
    let host = url.host_str()?;
    let host = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host);
    if host.is_empty() {
        return None;
    }
    let address = match host.parse::<IpAddr>() {
        Ok(ip) => {
            if !local && ip.is_loopback() {
                return None;
            }
            CandidateAddress::Ip(ip)
        }
        Err(_) => CandidateAddress::Host(host.to_ascii_lowercase()),
    };
    let port = url
        .port_or_known_default()
        .unwrap_or(if use_tls { 443 } else { 80 });
    Some((address, port, use_tls))
}

fn parse_service_proxy(raw: &str) -> Result<String, String> {
    let url =
        reqwest::Url::parse(raw).map_err(|error| format!("invalid service proxy: {error}"))?;
    if !matches!(url.scheme(), "socks5" | "socks5h") {
        return Err("service proxy must be socks5:// or socks5h://host:port".into());
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("service proxy must not carry credentials".into());
    }
    let host = url
        .host_str()
        .ok_or_else(|| "service proxy has no host".to_string())?;
    let port = url.port().unwrap_or(1080);
    let authority = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    Ok(authority)
}

fn normalize_host(name: &str) -> Option<String> {
    let name = name.trim().trim_end_matches('.').to_ascii_lowercase();
    if name.is_empty() || name.contains('/') || name.contains(char::is_whitespace) {
        return None;
    }
    Some(name)
}

async fn run_json(bin: &std::path::Path, args: &[&str]) -> Result<Value, String> {
    let output = tokio::time::timeout(
        COMMAND_TIMEOUT,
        Command::new(bin).args(args).kill_on_drop(true).output(),
    )
    .await
    .map_err(|_| format!("{} timed out", bin.display()))?
    .map_err(|error| format!("run {}: {error}", bin.display()))?;
    if !output.status.success() {
        return Err(format!(
            "{} {} exited {}",
            bin.display(),
            args.join(" "),
            output.status
        ));
    }
    if output.stdout.len() > MAX_OUTPUT_BYTES {
        return Err(format!("{} output exceeded bound", bin.display()));
    }
    serde_json::from_slice(&output.stdout).map_err(|error| format!("parse output: {error}"))
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn observation(
        id: &str,
        provider: &str,
        observer: &str,
        node: &str,
        expires_at: u64,
        names: serde_json::Value,
        endpoints: serde_json::Value,
    ) -> serde_json::Value {
        json!({
            "schema_version": 1,
            "service_id": format!("service/{id}"),
            "observed_at": 0,
            "expires_at": expires_at,
            "provenance": {"provider": provider, "observer": observer},
            "confidence": "strong",
            "value": {
                "kind": "mcp",
                "names": names,
                "endpoints": endpoints,
                "attributes": {"node_id": node, "node_name": node}
            }
        })
    }

    #[tokio::test]
    async fn local_endpoints_sort_first_and_remote_loopback_is_ignored() {
        let catalog = json!({
            "schema_version": 1,
            "observations": [
                observation(
                    "remote", "mdns", "remote", "remote", 100,
                    json!(["mcp.myc"]),
                    json!(["http://[fd7a:115c:a1f0::2]:18805", "http://127.0.0.1:18805"]),
                ),
                observation(
                    "local", "mycelium-application-owner-lease", "local", "local", 100,
                    json!(["mcp.myc"]), json!(["http://127.0.0.1:18805"]),
                )
            ]
        });
        let parsed = parse_catalog_raw("local", &catalog, 50).unwrap();
        assert_eq!(parsed.hosts.get("mcp.myc").map(String::as_str), Some("mcp"));
        let parsed = resolve_catalog(parsed, None).await;
        let mcp = &parsed.by_kind["mcp"];
        assert_eq!(mcp.len(), 2);
        assert!(mcp[0].addr.ip().is_loopback());
        assert_eq!(mcp[0].name.as_deref(), Some("local"));
        assert_eq!(mcp[1].addr.ip().to_string(), "fd7a:115c:a1f0::2");
        assert_eq!(mcp[1].addr.port(), 18805);
        assert_eq!(mcp[1].name.as_deref(), Some("remote"));
    }

    #[tokio::test]
    async fn stale_invalid_and_credentialed_endpoints_are_skipped() {
        let catalog = json!({
            "schema_version": 1,
            "observations": [
                observation(
                    "stale", "mdns", "local", "local", 49,
                    json!([]), json!(["http://127.0.0.1:18805"]),
                ),
                observation(
                    "remote", "mdns", "remote", "remote", 100,
                    json!(["mcp.myc"]),
                    json!([
                        "https://user:secret@10.0.0.2:18805",
                        "tcp://10.0.0.2:18805",
                        "http://127.0.0.1:18805",
                        "https://10.0.0.2:18805"
                    ]),
                )
            ]
        });
        let parsed = parse_catalog_raw("local", &catalog, 50).unwrap();
        let parsed = resolve_catalog(parsed, None).await;
        let mcp = &parsed.by_kind["mcp"];
        assert_eq!(mcp.len(), 1);
        assert!(mcp[0].use_tls);
        assert_eq!(mcp[0].addr.to_string(), "10.0.0.2:18805");
        // A scanned listener does not own a catalog name.
        assert!(!parsed.hosts.contains_key("mcp.myc"));
    }

    #[test]
    fn only_fresh_application_owner_leases_claim_a_host() {
        let catalog = json!({
            "schema_version": 1,
            "observations": [observation(
                "owner", "mycelium-application-owner-lease", "local", "local", 100,
                json!(["mcp.myc"]), json!(["http://127.0.0.1:18805"]),
            )]
        });
        let parsed = parse_catalog_raw("local", &catalog, 50).unwrap();
        assert_eq!(parsed.hosts.get("mcp.myc").map(String::as_str), Some("mcp"));
        assert!(parse_catalog_raw("local", &catalog, 100)
            .unwrap()
            .hosts
            .is_empty());
    }

    #[tokio::test]
    async fn derived_hosts_keep_only_replicas_claiming_that_name() {
        let catalog = json!({
            "schema_version": 1,
            "observations": [
                observation(
                    "theseus", "mycelium-application-owner-lease", "local", "local", 100,
                    json!(["theseus.myc"]), json!(["http://127.0.0.1:7920"]),
                ),
                observation(
                    "other", "mycelium-application-owner-lease", "local", "local", 100,
                    json!(["other.myc"]), json!(["http://127.0.0.1:8799"]),
                )
            ]
        });
        let raw = parse_catalog_raw("local", &catalog, 50).unwrap();
        let snapshot = resolve_catalog(raw, None).await;
        assert_eq!(snapshot.by_host["theseus.myc"].len(), 1);
        assert_eq!(snapshot.by_host["theseus.myc"][0].addr.port(), 7920);
        assert_eq!(snapshot.by_host["other.myc"][0].addr.port(), 8799);
        assert_eq!(snapshot.by_kind["mcp"].len(), 2);
    }

    #[test]
    fn socks_target_is_only_for_remote_hostname_candidates() {
        let remote_host = Candidate {
            local: false,
            endpoint: "http://batty.myc:4040".into(),
            label: Some("batty".into()),
            names: vec!["ai.myc".into()],
            address: CandidateAddress::Host("batty.myc".into()),
            port: 4040,
            use_tls: false,
            health_path: None,
        };
        let target = socks_target(&remote_host, Some("127.0.0.1:1080")).unwrap();
        assert_eq!(target.proxy, "127.0.0.1:1080");
        assert_eq!(target.host, "batty.myc");
        assert_eq!(target.port, 4040);
        assert!(socks_target(&remote_host, None).is_none());

        let local_host = Candidate {
            local: true,
            ..remote_host.clone()
        };
        assert!(socks_target(&local_host, Some("127.0.0.1:1080")).is_none());
        let remote_ip = Candidate {
            address: CandidateAddress::Ip("fd7a::2".parse().unwrap()),
            ..remote_host
        };
        assert!(socks_target(&remote_ip, Some("127.0.0.1:1080")).is_none());
    }

    #[test]
    fn parses_loopback_service_proxy_without_credentials() {
        assert_eq!(
            parse_service_proxy("socks5h://127.0.0.1:1080").unwrap(),
            "127.0.0.1:1080"
        );
        assert!(parse_service_proxy("http://127.0.0.1:1080").is_err());
        assert!(parse_service_proxy("socks5://user:pw@127.0.0.1:1080").is_err());
    }

    #[tokio::test]
    async fn discovery_health_drops_unhealthy_replica_and_keeps_healthy_one() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        async fn one_health_server(status: &'static str) -> u16 {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            tokio::spawn(async move {
                loop {
                    let Ok((mut stream, _)) = listener.accept().await else {
                        return;
                    };
                    let mut buf = [0u8; 1024];
                    let _ = stream.read(&mut buf).await;
                    let response = format!(
                        "HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    );
                    let _ = stream.write_all(response.as_bytes()).await;
                    let _ = stream.shutdown().await;
                }
            });
            port
        }

        let healthy_port = one_health_server("200 OK").await;
        let unhealthy_port = one_health_server("503 Service Unavailable").await;
        let catalog = json!({
            "schema_version": 1,
            "observations": [
                {
                    "schema_version": 1,
                    "service_id": "service/local/application/mcp",
                    "observed_at": 0,
                    "expires_at": 200,
                    "provenance": {"provider": "mycelium-application-owner-lease", "observer": "local"},
                    "confidence": "strong",
                    "value": {
                        "kind": "mcp",
                        "names": ["mcp.myc"],
                        "endpoints": [
                            format!("http://127.0.0.1:{healthy_port}"),
                            format!("http://127.0.0.1:{unhealthy_port}")
                        ],
                        "attributes": {
                            "node_id": "local",
                            "node_name": "local",
                            "readyz": "/not-ready",
                            "healthz": "/healthz"
                        }
                    }
                }
            ]
        });
        let raw = parse_catalog_raw("local", &catalog, 50).unwrap();
        assert_eq!(
            raw.by_kind["mcp"][0].health_path.as_deref(),
            Some("/healthz")
        );
        let check = HealthCheck {
            timeout: Duration::from_millis(400),
            tls: None,
        };
        let snapshot = resolve_catalog_with(raw, None, None, Some(&check)).await;
        let mcp = &snapshot.by_kind["mcp"];
        assert_eq!(mcp.len(), 1);
        assert_eq!(mcp[0].addr.port(), healthy_port);
    }
}
