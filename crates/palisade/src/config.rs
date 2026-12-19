use crate::auth::AuthConfig;
use crate::certs::{load_certs, load_private_key, Certs, Key};
use crate::resolver::SniCertResolver;
use rcgen::{Certificate, CertificateParams, CertificateSigningRequestParams, KeyPair};
use rustls::crypto::aws_lc_rs::sign::any_supported_type;
use rustls::pki_types::{pem::PemObject, CertificateDer};
use rustls::server::ResolvesServerCert;
use rustls::sign::CertifiedKey;

use serde::{Deserialize, Serialize};
use std::{
    cmp::Reverse,
    collections::{BTreeMap, HashMap},
    fs,
    io::Read,
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    process::Command,
    sync::Arc,
    time::Duration,
};

fn is_seg_prefix(path: &str, prefix: &str) -> bool {
    if prefix == "/" {
        // Root matches everything as a fallback
        return true;
    }
    if !path.starts_with(prefix) {
        return false;
    }
    if path.len() == prefix.len() {
        return true; // exact match
    }
    // Require a path-segment boundary at the join
    let next = path.as_bytes()[prefix.len()];
    prefix.ends_with('/') || next == b'/'
}

#[derive(Default, Debug, Clone, Deserialize, Serialize)]
pub struct CertConfig {
    pub domain: String,
    ca_cert: String,
    pub server_cert: String,
    pub server_key: String,
}

#[derive(Default, Debug, Clone, Deserialize, Serialize)]
pub struct PalisadeConfig {
    #[serde(default)]
    pub certs: Vec<CertConfig>,

    #[serde(default)]
    pub admin: AdminConfig,

    /// Runtime feature flags for staged modernization. Every capability is off
    /// or opt-in by default unless its historical behavior was already active.
    #[serde(default)]
    pub features: FeaturesConfig,

    pub dns: Option<InternalDnsConfig>,

    pub docker: Option<DockerDiscoveryConfig>,

    listen_addr: Option<String>,

    /// Optional env var holding the shared ingress proof emitted as
    /// `x-fpl-ingress-secret`. The value is read once at startup and is never logged.
    #[serde(default)]
    pub ingress_identity_secret_env: Option<String>,

    /// Max timeoute
    upstream_timeout: Option<u64>,

    pub thyra: Option<Thyra>,

    #[serde(default)]
    pub(crate) server: HashMap<String, Server>,
}

#[derive(Deserialize, Serialize, Debug, Clone)]
pub struct Server {
    pub(crate) domain: String,
    pub(crate) location: Vec<Location>,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct AdminConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,

    #[serde(default = "default_admin_listen_addr")]
    pub listen_addr: String,

    pub bearer_token_env: Option<String>,

    #[serde(default)]
    pub allow_mutation: bool,

    #[serde(default)]
    pub allow_raw_config: bool,

    #[serde(default)]
    pub allow_config_write: bool,
}

impl Default for AdminConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            listen_addr: default_admin_listen_addr(),
            bearer_token_env: None,
            allow_mutation: false,
            allow_raw_config: false,
            allow_config_write: false,
        }
    }
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq)]
pub struct FeaturesConfig {
    /// Enable health-gated multi-upstream failover, primary-tier pinning, and
    /// origin-evidence headers. When false, a route uses its first static
    /// upstream exactly as before.
    #[serde(default)]
    pub mcp_failover: bool,

    /// Enable Mycelium service catalog discovery for locations declaring
    /// `service_kind`. When false, service-only locations resolve to no
    /// upstream instead of dialing the mesh.
    #[serde(default)]
    pub mycelium_service_discovery: bool,

    /// Binary used to read `node status` and `services` from myceliumd.
    #[serde(default = "default_mycelium_bin")]
    pub mycelium_bin: PathBuf,

    /// How often discovery polls the service catalog, in seconds.
    #[serde(default = "default_mycelium_service_refresh_secs")]
    pub mycelium_service_refresh_secs: u64,

    /// Optional loopback SOCKS5/HTTP proxy from `myceliumd` (`proxy.json`)
    /// used to reach remote leases over the native `mycelium/service/1` iroh
    /// proxy. Remote hostname endpoints are checked and routed over both the
    /// direct resolved path and this proxy when configured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mycelium_service_proxy: Option<String>,

    /// Existing Mycelium DNS resolver endpoint (for example
    /// `127.0.0.1:5335`). When unset, Palisade reads the configured resolver
    /// listener from the Mycelium DNS active settings beside `mycelium_bin`
    /// and falls back to the host resolver only if none is configured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mycelium_dns_server: Option<String>,

    /// Health-check every discovered replica/path before admitting it to
    /// routing. Failure of one replica removes it from this refresh's
    /// candidate set without hiding the other replicas of the logical service.
    #[serde(default)]
    pub mycelium_discovery_health_check: bool,

    /// Per-probe timeout for discovered replica health checks.
    #[serde(default = "default_mycelium_discovery_health_timeout_ms")]
    pub mycelium_discovery_health_timeout_ms: u64,
}

impl Default for FeaturesConfig {
    fn default() -> Self {
        Self {
            mcp_failover: false,
            mycelium_service_discovery: false,
            mycelium_bin: default_mycelium_bin(),
            mycelium_service_refresh_secs: default_mycelium_service_refresh_secs(),
            mycelium_service_proxy: None,
            mycelium_dns_server: None,
            mycelium_discovery_health_check: false,
            mycelium_discovery_health_timeout_ms: default_mycelium_discovery_health_timeout_ms(),
        }
    }
}

fn default_mycelium_bin() -> PathBuf {
    PathBuf::from("mycelium")
}

fn default_mycelium_discovery_health_timeout_ms() -> u64 {
    500
}

fn default_mycelium_service_refresh_secs() -> u64 {
    15
}

impl PalisadeConfig {
    pub fn listen_addr(&self) -> SocketAddr {
        let in_addr: SocketAddr = self
            .listen_addr
            .clone()
            .and_then(|la| la.parse::<SocketAddr>().ok())
            .unwrap_or(([0, 0, 0, 0], 443).into());

        in_addr
    }

    pub fn upstream_timeout(&self) -> u64 {
        self.upstream_timeout.unwrap_or(30) // 30 second default
    }

    /// Reads the shared ingress proof from the configured env var, once at startup.
    /// An unset, empty, or unnamed variable yields `None`.
    pub fn ingress_identity_secret(&self) -> Option<String> {
        let env_name = self.ingress_identity_secret_env.as_ref()?;
        std::env::var(env_name)
            .ok()
            .filter(|secret| !secret.is_empty())
    }

    pub fn internal_dns_hosts(&self) -> Option<String> {
        self.dns
            .as_ref()
            .filter(|dns| dns.enabled)
            .map(|dns| dns.render_hosts(&self.server))
    }

    pub fn write_internal_dns_hosts(&self) -> anyhow::Result<Option<PathBuf>> {
        let Some(dns) = self.dns.as_ref().filter(|dns| dns.enabled) else {
            return Ok(None);
        };
        let Some(path) = dns.output_path.as_ref() else {
            return Ok(None);
        };

        let path = PathBuf::from(path);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&path, dns.render_hosts(&self.server))?;
        Ok(Some(path))
    }

    pub fn reload_internal_dns(&self) -> anyhow::Result<bool> {
        let Some(dns) = self.dns.as_ref().filter(|dns| dns.enabled) else {
            return Ok(false);
        };
        let Some((program, args)) = dns.reload_command.split_first() else {
            return Ok(false);
        };

        let status = Command::new(program).args(args).status()?;
        if !status.success() {
            anyhow::bail!("DNS reload command failed with status {status}");
        }
        Ok(true)
    }

    /// Locations that silently alias an authenticated origin.
    ///
    /// A location with no auth that strips its prefix and forwards to an
    /// upstream an authenticated sibling also uses is an unauthenticated alias
    /// of that sibling: a longer path match wins and the sibling's auth block
    /// is never consulted. Report this instead of silently tolerating it.
    pub fn unauthenticated_prefix_aliases(&self) -> Vec<String> {
        let mut findings = Vec::new();
        for (name, server) in self.server.iter() {
            for open in server.location.iter() {
                let Some(open_path) = open.path.as_deref() else {
                    continue;
                };
                if open.auth.is_some() || !open.strip_path || open_path == "/" {
                    continue;
                }
                let open_upstreams = open.resolved_upstreams();
                if open_upstreams.is_empty() {
                    continue;
                }
                for guarded in server.location.iter() {
                    if guarded.auth.is_none() {
                        continue;
                    }
                    let guarded_upstreams = guarded.resolved_upstreams();
                    let shared = open_upstreams.iter().find(|open_upstream| {
                        guarded_upstreams
                            .iter()
                            .any(|guarded_upstream| guarded_upstream.addr == open_upstream.addr)
                    });
                    let Some(shared) = shared else {
                        continue;
                    };
                    findings.push(format!(
                        "server '{name}' ({}): location '{open_path}' has no auth, strips its \
                         prefix, and forwards to {} — the same upstream as authenticated \
                         location '{}'. Every route behind that auth is reachable as \
                         '{open_path}/<route>'. Set strip_path = false and narrow the path to \
                         the exact route this location is meant to expose.",
                        server.domain,
                        shared.addr,
                        guarded.path.as_deref().unwrap_or("/"),
                    ));
                    break;
                }
            }
        }
        findings
    }

    pub fn resolve_route(&self, host: &str, path: &str) -> Option<ResolvedRoute> {
        self.resolve_route_with_hosts(host, path, |_| Vec::new(), |_| None)
    }

    /// Resolve a route and, when the discovery feature is enabled, append the
    /// dynamically discovered upstreams for the location's `service_kind`.
    pub fn resolve_route_with<F>(
        &self,
        host: &str,
        path: &str,
        discovered: F,
    ) -> Option<ResolvedRoute>
    where
        F: FnMut(&str) -> Vec<ResolvedUpstream>,
    {
        self.resolve_route_with_hosts(host, path, discovered, |_| None)
    }

    /// Resolve a configured route, or derive a route for a fresh catalog name
    /// when no configured server owns the host. Configured routes always win;
    /// derived routes are path-independent and credential-free, matching the
    /// local frontdoor's catalog behavior.
    pub fn resolve_route_with_hosts<F, H>(
        &self,
        host: &str,
        path: &str,
        mut discovered: F,
        host_kind: H,
    ) -> Option<ResolvedRoute>
    where
        F: FnMut(&str) -> Vec<ResolvedUpstream>,
        H: Fn(&str) -> Option<String>,
    {
        // Longest, segment-boundary prefix match for this host, with "/" as fallback.
        let configured = self
            .server
            .iter()
            .filter(|(_, s)| s.domain.eq_ignore_ascii_case(host))
            .flat_map(|(_, s)| s.location.iter().map(move |l| (s.domain.as_str(), l)))
            .filter_map(|(domain, location)| {
                let prefix = location.path.as_ref()?;
                if is_seg_prefix(path, prefix) {
                    Some((domain, location, prefix.len()))
                } else {
                    None
                }
            })
            .max_by_key(|(_, _, prefix_len)| *prefix_len)
            .map(|(domain, location, _)| (domain, location));

        if let Some((domain, best)) = configured {
            tracing::debug!("Best match {:?}", best);

            let dynamic = if self.features.mycelium_service_discovery {
                best.service_kind
                    .as_deref()
                    .map(&mut discovered)
                    .unwrap_or_default()
            } else {
                Vec::new()
            };
            let upstreams = best.resolved_upstreams_with(dynamic);
            if upstreams.is_empty() {
                return None;
            }
            return Some(ResolvedRoute {
                host: domain.to_string(),
                path_to_strip: best
                    .path
                    .clone()
                    .filter(|p| p != "/")
                    .filter(|_| best.strip_path),
                auth: best.auth.clone(),
                upstreams,
                health: best.health.clone(),
                failover: best.failover.clone(),
            });
        }

        if !self.features.mycelium_service_discovery {
            return None;
        }
        let kind = host_kind(host)?;
        let mut upstreams = discovered(&kind);
        upstreams
            .sort_by_key(|upstream| (upstream.priority, Reverse(upstream.weight), upstream.index));
        // Keep a fresh catalog name even when every discovered replica is
        // unhealthy. The gateway turns the empty upstream set into 503 rather
        // than falsely claiming the name has no app or panicking on `first()`.
        Some(ResolvedRoute {
            host: host.to_string(),
            path_to_strip: None,
            auth: None,
            upstreams,
            health: None,
            failover: LocationFailover::default(),
        })
    }

    pub fn get_addr_from_host_path(&self, host: String, path: &str) -> Option<ResolvedLocation> {
        let route = self.resolve_route(&host, path)?;
        let upstream = route.upstreams.into_iter().next()?;
        Some(ResolvedLocation {
            addr: upstream.addr,
            use_tls: upstream.use_tls,
            // If you want upstream path rewriting, keep returning None for "/" so callers can decide.
            path_to_strip: route.path_to_strip,
            tls_domain_override: upstream.tls_domain_override,
            auth: route.auth,
        })
    }

    #[allow(clippy::type_complexity)]
    pub fn get_cert_resolver_and_root_store(
        &self,
    ) -> Result<
        (Arc<dyn ResolvesServerCert>, Arc<rustls::RootCertStore>),
        Box<dyn std::error::Error + Send + Sync>,
    > {
        let mut resolver_map: HashMap<String, Arc<CertifiedKey>> = HashMap::new();
        let mut root_cert_store = rustls::RootCertStore::empty();

        for cert_cfg in &self.certs {
            // Load server cert and key
            let certs = load_certs(&cert_cfg.server_cert)?;
            let key = load_private_key(&cert_cfg.server_key)?;

            // Create signing key
            let signing_key = any_supported_type(&key).map_err(|e| {
                format!(
                    "Invalid signing key for domain {}: {:?}",
                    cert_cfg.domain, e
                )
            })?;
            let certified_key = CertifiedKey::new(certs, signing_key);

            resolver_map.insert(cert_cfg.domain.clone(), Arc::new(certified_key));

            // Load CA cert into root store (for client auth or upstream validation)
            for ca_cert in CertificateDer::pem_file_iter(&cert_cfg.ca_cert)? {
                root_cert_store.add(ca_cert?)?;
            }
        }

        let cert_resolver = Arc::new(SniCertResolver {
            certs: resolver_map,
        });

        Ok((cert_resolver, Arc::new(root_cert_store)))
    }
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct InternalDnsConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,

    /// IP or socket address for the internal Palisade edge.
    pub palisade_addr: String,

    /// Include every configured public Palisade server domain as a host alias.
    #[serde(default = "default_true")]
    pub include_server_domains: bool,

    /// Optional host-file path written by the admin API.
    pub output_path: Option<String>,

    /// Optional non-shell command run after writing output_path.
    #[serde(default)]
    pub reload_command: Vec<String>,

    #[serde(default)]
    pub records: Vec<InternalDnsRecord>,

    pub cloudflare: Option<CloudflareDnsConfig>,
}

impl Default for InternalDnsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            palisade_addr: String::new(),
            include_server_domains: true,
            output_path: None,
            reload_command: Vec::new(),
            records: Vec::new(),
            cloudflare: None,
        }
    }
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq)]
pub struct InternalDnsRecord {
    pub name: String,
    pub addr: String,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct CloudflareDnsConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,

    pub zone_id: String,

    #[serde(default = "default_cloudflare_token_env")]
    pub api_token_env: String,

    /// Public edge target for synthesized Palisade service domains.
    pub target: String,

    #[serde(rename = "type", default = "default_cloudflare_record_type")]
    pub record_type: String,

    #[serde(default = "default_true")]
    pub proxied: bool,

    #[serde(default = "default_cloudflare_ttl")]
    pub ttl: u32,

    #[serde(default = "default_true")]
    pub include_server_domains: bool,

    #[serde(default)]
    pub exclude_server_domains: Vec<String>,

    #[serde(default)]
    pub records: Vec<CloudflareDnsRecord>,
}

impl Default for CloudflareDnsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            zone_id: String::new(),
            api_token_env: default_cloudflare_token_env(),
            target: String::new(),
            record_type: default_cloudflare_record_type(),
            proxied: true,
            ttl: default_cloudflare_ttl(),
            include_server_domains: true,
            exclude_server_domains: Vec::new(),
            records: Vec::new(),
        }
    }
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq)]
pub struct CloudflareDnsRecord {
    pub name: String,
    #[serde(rename = "type")]
    pub record_type: Option<String>,
    pub content: Option<String>,
    pub proxied: Option<bool>,
    pub ttl: Option<u32>,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct DockerDiscoveryConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,

    #[serde(default = "default_docker_command")]
    pub command: Vec<String>,

    #[serde(default = "default_docker_inspect_command")]
    pub inspect_command: Vec<String>,

    #[serde(default = "default_docker_label_prefix")]
    pub label_prefix: String,

    #[serde(default = "default_docker_host")]
    pub default_host: String,
}

impl Default for DockerDiscoveryConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            command: default_docker_command(),
            inspect_command: default_docker_inspect_command(),
            label_prefix: default_docker_label_prefix(),
            default_host: default_docker_host(),
        }
    }
}

fn default_cloudflare_token_env() -> String {
    "CLOUDFLARE_API_TOKEN".to_string()
}

fn default_cloudflare_record_type() -> String {
    "A".to_string()
}

fn default_cloudflare_ttl() -> u32 {
    1
}

fn default_docker_command() -> Vec<String> {
    vec![
        "docker".to_string(),
        "ps".to_string(),
        "--filter".to_string(),
        "label=dev.fpl.palisade.enable=true".to_string(),
        "--format".to_string(),
        "{{json .}}".to_string(),
    ]
}

fn default_docker_inspect_command() -> Vec<String> {
    vec!["docker".to_string(), "inspect".to_string()]
}

fn default_docker_label_prefix() -> String {
    "dev.fpl.palisade.".to_string()
}

fn default_docker_host() -> String {
    "127.0.0.1".to_string()
}

impl InternalDnsConfig {
    pub fn render_hosts(&self, servers: &HashMap<String, Server>) -> String {
        let mut by_addr: BTreeMap<String, Vec<String>> = BTreeMap::new();

        if self.include_server_domains {
            if let Some(addr) = hosts_addr(&self.palisade_addr) {
                for server in servers.values() {
                    push_host(&mut by_addr, &addr, &server.domain);
                }
            }
        }

        for record in &self.records {
            if let Some(addr) = hosts_addr(&record.addr) {
                push_host(&mut by_addr, &addr, &record.name);
            }
        }

        let mut out = String::from("# Generated by Palisade. Do not edit by hand.\n");
        for (addr, mut names) in by_addr {
            names.sort();
            names.dedup();
            if !names.is_empty() {
                out.push_str(&addr);
                out.push(' ');
                out.push_str(&names.join(" "));
                out.push('\n');
            }
        }
        out
    }
}

fn default_true() -> bool {
    true
}

fn push_host(by_addr: &mut BTreeMap<String, Vec<String>>, addr: &str, name: &str) {
    let name = name.trim().trim_end_matches('.').to_ascii_lowercase();
    if name.is_empty() {
        return;
    }
    by_addr.entry(addr.to_string()).or_default().push(name);
}

fn hosts_addr(value: &str) -> Option<String> {
    let value = value.trim();
    if value.parse::<IpAddr>().is_ok() {
        return Some(value.to_string());
    }
    value
        .parse::<SocketAddr>()
        .ok()
        .map(|addr| addr.ip().to_string())
}

#[derive(Deserialize, Serialize, Debug, Clone)]
pub struct Location {
    /// Defaults to '/'
    pub(crate) path: Option<String>,
    /// Defaults to '/'
    pub(crate) dest_path: Option<String>,
    #[serde(default)]
    pub(crate) addr: String,
    #[serde(default)]
    pub(crate) use_tls: bool,
    pub(crate) tls_domain_override: Option<String>,
    pub(crate) auth: Option<AuthConfig>,
    /// Whether to strip `path` before forwarding. Defaults to true, preserving
    /// historical behaviour. Set false when one unauthenticated location exists
    /// only to expose an exact upstream route.
    #[serde(default = "default_strip_path")]
    pub(crate) strip_path: bool,
    #[serde(default)]
    pub(crate) upstream: Vec<LocationUpstream>,
    /// Mycelium service kind whose fresh application leases supply additional
    /// upstream candidates when `features.mycelium_service_discovery` is on.
    #[serde(default)]
    pub(crate) service_kind: Option<String>,
    /// Priority assigned to discovered candidates. Defaults to the primary tier
    /// so a discovery-only location is immediately eligible; set higher when a
    /// static local upstream should be preferred over anycast peers.
    #[serde(default)]
    pub(crate) discovery_priority: u32,
    /// Optional active health probe used to gate failover.
    #[serde(default)]
    pub(crate) health: Option<LocationHealth>,
    /// Optional single-writer pinning and response labeling.
    #[serde(default)]
    pub(crate) failover: LocationFailover,
}

impl Location {
    pub(crate) fn resolved_upstreams(&self) -> Vec<ResolvedUpstream> {
        self.resolved_upstreams_with(Vec::new())
    }

    pub(crate) fn resolved_upstreams_with(
        &self,
        discovered: Vec<ResolvedUpstream>,
    ) -> Vec<ResolvedUpstream> {
        let mut upstreams = Vec::new();
        if self.upstream.is_empty() {
            if let Ok(addr) = self.addr.parse::<SocketAddr>() {
                upstreams.push(ResolvedUpstream {
                    name: None,
                    addr,
                    use_tls: self.use_tls,
                    tls_domain_override: self.tls_domain_override.clone(),
                    priority: 0,
                    weight: 100,
                    index: 0,
                    proxy: None,
                });
            }
        } else {
            for (index, upstream) in self.upstream.iter().enumerate() {
                if upstream.weight == 0 {
                    continue;
                }
                let Ok(addr) = upstream.addr.parse::<SocketAddr>() else {
                    continue;
                };
                upstreams.push(ResolvedUpstream {
                    name: upstream.name.clone(),
                    addr,
                    use_tls: upstream.use_tls.unwrap_or(self.use_tls),
                    tls_domain_override: upstream
                        .tls_domain_override
                        .clone()
                        .or_else(|| self.tls_domain_override.clone()),
                    priority: upstream.priority,
                    weight: upstream.weight,
                    index,
                    proxy: None,
                });
            }
        }
        let offset = upstreams.len();
        for (index, mut upstream) in discovered.into_iter().enumerate() {
            upstream.priority = self.discovery_priority;
            upstream.index = offset + index;
            upstreams.push(upstream);
        }
        upstreams
            .sort_by_key(|upstream| (upstream.priority, Reverse(upstream.weight), upstream.index));
        upstreams
    }
}

fn default_strip_path() -> bool {
    true
}

#[derive(Deserialize, Serialize, Debug, Clone)]
pub struct LocationUpstream {
    pub(crate) addr: String,
    #[serde(default)]
    pub(crate) name: Option<String>,
    #[serde(default)]
    pub(crate) use_tls: Option<bool>,
    #[serde(default)]
    pub(crate) tls_domain_override: Option<String>,
    #[serde(default = "default_upstream_weight")]
    pub(crate) weight: u32,
    #[serde(default)]
    pub(crate) priority: u32,
}

fn default_upstream_weight() -> u32 {
    100
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
pub struct LocationHealth {
    pub path: String,
    #[serde(default = "default_health_status", alias = "expectedStatus")]
    pub expected_status: u16,
    #[serde(default = "default_health_interval_ms", alias = "intervalMs")]
    pub interval_ms: u64,
    #[serde(default = "default_health_timeout_ms", alias = "timeoutMs")]
    pub timeout_ms: u64,
    #[serde(default, alias = "requireJson")]
    pub require_json: BTreeMap<String, serde_json::Value>,
    #[serde(default, alias = "compatibilityFields")]
    pub compatibility_fields: Vec<String>,
}

fn default_health_status() -> u16 {
    200
}

fn default_health_interval_ms() -> u64 {
    2000
}

fn default_health_timeout_ms() -> u64 {
    1500
}

pub const DEFAULT_PINNED_UNAVAILABLE_BODY: &str = r#"{"error":"primary_unavailable","detail":"stateful OAuth paths are pinned to the primary to avoid a second state writer"}"#;

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
pub struct LocationFailover {
    #[serde(default, alias = "pinPaths")]
    pub pin_paths: Vec<String>,
    #[serde(default = "default_unavailable_status", alias = "unavailableStatus")]
    pub unavailable_status: u16,
    #[serde(default = "default_unavailable_body", alias = "unavailableBody")]
    pub unavailable_body: String,
    #[serde(default)]
    pub header: Option<String>,
}

impl Default for LocationFailover {
    fn default() -> Self {
        Self {
            pin_paths: Vec::new(),
            unavailable_status: 503,
            unavailable_body: DEFAULT_PINNED_UNAVAILABLE_BODY.to_string(),
            header: None,
        }
    }
}

fn default_unavailable_status() -> u16 {
    503
}

fn default_unavailable_body() -> String {
    DEFAULT_PINNED_UNAVAILABLE_BODY.to_string()
}

#[derive(Clone, Debug)]
pub struct ResolvedRoute {
    pub host: String,
    pub path_to_strip: Option<String>,
    pub auth: Option<AuthConfig>,
    pub upstreams: Vec<ResolvedUpstream>,
    pub health: Option<LocationHealth>,
    pub failover: LocationFailover,
}

impl ResolvedRoute {
    pub fn primary_priority(&self) -> Option<u32> {
        self.upstreams.first().map(|upstream| upstream.priority)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SocksTarget {
    /// Resolver:port of the local Mycelium service proxy (for example
    /// `127.0.0.1:1080`) or an explicit route `service_proxy`.
    pub proxy: String,
    /// Hostname the SOCKS proxy should resolve through the mesh, e.g.
    /// `batty.myc`.
    pub host: String,
    pub port: u16,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedUpstream {
    pub name: Option<String>,
    pub addr: SocketAddr,
    pub use_tls: bool,
    pub tls_domain_override: Option<String>,
    pub priority: u32,
    pub weight: u32,
    pub index: usize,
    /// When present, dial this target through the local Mycelium SOCKS proxy
    /// instead of connecting directly to `addr`.
    pub proxy: Option<SocksTarget>,
}

impl ResolvedUpstream {
    pub fn label(&self) -> String {
        self.name.clone().unwrap_or_else(|| {
            if self.priority == 0 {
                "primary".to_string()
            } else {
                format!("priority-{}", self.priority)
            }
        })
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ResolvedLocation {
    pub addr: SocketAddr,
    pub use_tls: bool,
    pub path_to_strip: Option<String>,
    pub tls_domain_override: Option<String>,
    pub auth: Option<AuthConfig>,
}

/// How a thyra listens, which decides what it can claim about a caller.
#[derive(Debug, Default, Deserialize, Serialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ThyraMode {
    /// Loopback listener for the tunnel connector on this host. The caller is
    /// Cloudflare's, so a session is tagged as tunnel provenance and carries no
    /// identity.
    Edge,
    /// Browser-facing listener on the LAN: TLS with a certificate the browser
    /// trusts, and an optional client certificate for real identity.
    #[default]
    Lan,
}

#[derive(Deserialize, Serialize, Debug, Clone)]
pub struct Thyra {
    pub palisade_addr: String,

    #[serde(default)]
    pub mode: ThyraMode,

    /// Overrides the listener address. `edge` defaults to loopback; `lan`
    /// defaults to the top-level `listen_addr`.
    #[serde(default)]
    pub listen_addr: Option<String>,

    /// Path to intermediate CA cert
    intermediate_ca_cert: String,

    intermediate_ca_key: String,

    #[serde(default = "default_duration")]
    duration: u64,

    pub oidc: OidcConfig,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct OidcConfig {
    pub issuer: String,                     // OIDC issuer URL
    pub client_id: String,                  // Client ID for Thyra
    pub client_secret: String,              // Client secret for Thyra
    pub redirect_uris: Vec<String>,         // Allowed redirect URIs
    pub passthrough_endpoints: Vec<String>, // Endpoints to bypass auth checks (like /authorize, /token)
    #[serde(default)]
    pub use_mtls: bool, // Use mTLS (if OIDC is behind palisade)
}

fn default_duration() -> u64 {
    25
}

fn default_admin_listen_addr() -> String {
    "127.0.0.1:9443".to_string()
}

impl Thyra {
    pub fn get_certs_and_keys(
        &self,
    ) -> Result<(Key, Certs), Box<dyn std::error::Error + Send + Sync>> {
        tracing::trace!("{:?}", self);

        let certs = load_certs(&self.intermediate_ca_cert)?;

        let key = load_private_key(&self.intermediate_ca_key)?;

        Ok((key, certs))
    }

    pub fn generate_mtls_cert(
        &self,
        ca_cert: &CertificateDer,
        ca_key: &Key,
    ) -> Result<(Certificate, KeyPair), Box<dyn std::error::Error + Sync + Send>> {
        let ca_params = rcgen::CertificateParams::from_ca_cert_der(ca_cert)?;
        let ca_key: KeyPair = ca_key.try_into()?;

        let issuer_cert = ca_params.self_signed(&ca_key)?;

        let key_pair = KeyPair::generate()?;
        let mut new_cert_params = CertificateParams::default();
        new_cert_params.not_after =
            time::OffsetDateTime::now_utc() + Duration::from_secs(60 * self.duration);

        tracing::info!("Cert expiring: {:?}", new_cert_params.not_after);

        let csr = new_cert_params.serialize_request(&key_pair)?;

        let csr_params = CertificateSigningRequestParams::from_der(csr.der())?;

        let new_cert = csr_params.signed_by(&issuer_cert, &ca_key)?;

        Ok((new_cert, key_pair))
    }
}

pub fn load_config(filename: &str) -> Arc<PalisadeConfig> {
    Arc::new(load_config_result(filename).expect("Failed to load config. Exitting."))
}

/// Read and parse a config without deciding what to do about a failure.
///
/// Startup treats a bad file as fatal; a reload must not, because a typo in a
/// rollout would otherwise take a live ingress down.
pub fn load_config_result(filename: &str) -> Result<PalisadeConfig, String> {
    let mut configfile =
        fs::File::open(filename).map_err(|error| format!("open {filename}: {error}"))?;
    let mut buf = String::new();
    configfile
        .read_to_string(&mut buf)
        .map_err(|error| format!("read {filename}: {error}"))?;
    toml::de::from_str(&buf).map_err(|error| format!("parse {filename}: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ingress_identity_secret_env_defaults_to_absent() {
        let config: PalisadeConfig = toml::de::from_str("").unwrap();
        assert!(config.ingress_identity_secret_env.is_none());
    }

    #[test]
    fn ingress_identity_secret_env_deserializes() {
        let config: PalisadeConfig = toml::de::from_str(
            r#"ingress_identity_secret_env = "PALISADE_INGRESS_IDENTITY_SECRET""#,
        )
        .unwrap();
        assert_eq!(
            config.ingress_identity_secret_env.as_deref(),
            Some("PALISADE_INGRESS_IDENTITY_SECRET")
        );
    }
}

#[cfg(test)]
mod internal_dns_tests {
    use super::*;

    fn server(domain: &str) -> Server {
        Server {
            domain: domain.to_string(),
            location: vec![Location {
                path: Some("/".to_string()),
                dest_path: None,
                addr: "127.0.0.1:8080".to_string(),
                use_tls: false,
                tls_domain_override: None,
                auth: None,
                strip_path: true,
                upstream: Vec::new(),
                service_kind: None,
                discovery_priority: 0,
                health: None,
                failover: LocationFailover::default(),
            }],
        }
    }

    fn route_location(addr: &str) -> Location {
        Location {
            path: Some("/".to_string()),
            dest_path: None,
            addr: addr.to_string(),
            use_tls: false,
            tls_domain_override: None,
            auth: None,
            strip_path: true,
            upstream: Vec::new(),
            service_kind: None,
            discovery_priority: 0,
            health: None,
            failover: LocationFailover::default(),
        }
    }

    #[test]
    fn renders_server_domains_to_internal_palisade_addr() {
        let mut servers = HashMap::new();
        servers.insert("ai".to_string(), server("ai.fpl.dev"));
        servers.insert("heimdall".to_string(), server("heimdall.fpl.dev"));

        let dns = InternalDnsConfig {
            palisade_addr: "100.80.85.10:443".to_string(),
            ..Default::default()
        };

        let rendered = dns.render_hosts(&servers);

        assert_eq!(
            rendered,
            "# Generated by Palisade. Do not edit by hand.\n100.80.85.10 ai.fpl.dev heimdall.fpl.dev\n"
        );
    }

    #[test]
    fn explicit_records_can_target_backends() {
        let dns = InternalDnsConfig {
            palisade_addr: "100.80.85.10".to_string(),
            include_server_domains: false,
            records: vec![InternalDnsRecord {
                name: "bifrost.svc.fpl.dev.".to_string(),
                addr: "192.168.1.40:4040".to_string(),
            }],
            ..Default::default()
        };

        assert_eq!(
            dns.render_hosts(&HashMap::new()),
            "# Generated by Palisade. Do not edit by hand.\n192.168.1.40 bifrost.svc.fpl.dev\n"
        );
    }

    #[test]
    fn disabled_dns_does_not_render() {
        let cfg = PalisadeConfig {
            dns: Some(InternalDnsConfig {
                enabled: false,
                palisade_addr: "100.80.85.10".to_string(),
                ..Default::default()
            }),
            ..Default::default()
        };

        assert!(cfg.internal_dns_hosts().is_none());
    }

    #[test]
    fn parses_dns_config_from_toml() {
        let cfg: PalisadeConfig = toml::from_str(
            r#"
            [dns]
            palisade_addr = "100.80.85.10"
            output_path = "/etc/coredns/fpl.hosts"
            reload_command = ["docker", "kill", "-s", "HUP", "coredns"]

            [[dns.records]]
            name = "bifrost.svc.fpl.dev"
            addr = "192.168.1.40"

            [dns.cloudflare]
            zone_id = "zone"
            api_token_env = "CF_TOKEN"
            target = "203.0.113.10"
            type = "A"
            proxied = true
            ttl = 1
            exclude_server_domains = ["admin.fpl.dev"]

            [[dns.cloudflare.records]]
            name = "registry.fpl.dev"
            type = "CNAME"
            content = "public-palisade.fpl.dev"
            proxied = false
            ttl = 120
            "#,
        )
        .unwrap();

        let dns = cfg.dns.unwrap();
        assert!(dns.enabled);
        assert!(dns.include_server_domains);
        assert_eq!(
            dns.reload_command,
            ["docker", "kill", "-s", "HUP", "coredns"]
        );
        assert_eq!(
            dns.records,
            vec![InternalDnsRecord {
                name: "bifrost.svc.fpl.dev".to_string(),
                addr: "192.168.1.40".to_string(),
            }]
        );
        let cloudflare = dns.cloudflare.unwrap();
        assert_eq!(cloudflare.zone_id, "zone");
        assert_eq!(cloudflare.api_token_env, "CF_TOKEN");
        assert_eq!(cloudflare.record_type, "A");
        assert_eq!(cloudflare.exclude_server_domains, ["admin.fpl.dev"]);
        assert_eq!(
            cloudflare.records,
            vec![CloudflareDnsRecord {
                name: "registry.fpl.dev".to_string(),
                record_type: Some("CNAME".to_string()),
                content: Some("public-palisade.fpl.dev".to_string()),
                proxied: Some(false),
                ttl: Some(120),
            }]
        );
    }

    #[test]
    fn resolves_existing_single_addr_location() {
        let mut servers = HashMap::new();
        servers.insert(
            "heimdall".to_string(),
            Server {
                domain: "heimdall.fpl.dev".to_string(),
                location: vec![route_location("127.0.0.1:3000")],
            },
        );
        let cfg = PalisadeConfig {
            server: servers,
            ..Default::default()
        };

        let resolved = cfg
            .get_addr_from_host_path("heimdall.fpl.dev".to_string(), "/")
            .unwrap();

        assert_eq!(resolved.addr, "127.0.0.1:3000".parse().unwrap());
        assert!(!resolved.use_tls);
    }

    #[test]
    fn multi_upstream_selects_priority_then_weight_then_order() {
        let cfg: PalisadeConfig = toml::from_str(
            r#"
            [server.mcp]
            domain = "mcp.fpl.dev"

            [[server.mcp.location]]
            path = "/"

            [[server.mcp.location.upstream]]
            name = "standby"
            addr = "127.0.0.1:3002"
            priority = 10
            weight = 100

            [[server.mcp.location.upstream]]
            name = "primary-b"
            addr = "127.0.0.1:3001"
            priority = 0
            weight = 50

            [[server.mcp.location.upstream]]
            name = "primary-a"
            addr = "127.0.0.1:3000"
            priority = 0
            weight = 50

            [[server.mcp.location.upstream]]
            name = "disabled"
            addr = "127.0.0.1:3999"
            priority = 0
            weight = 0
            "#,
        )
        .unwrap();
        let route = cfg.resolve_route("MCP.FPL.DEV", "/mcp").unwrap();
        assert_eq!(route.host, "mcp.fpl.dev");
        assert_eq!(
            route
                .upstreams
                .iter()
                .map(|upstream| upstream.label())
                .collect::<Vec<_>>(),
            ["primary-b", "primary-a", "standby"]
        );
        assert_eq!(route.primary_priority(), Some(0));
    }

    #[test]
    fn multi_upstream_honors_zero_weight_and_health_contract_fields() {
        let cfg: PalisadeConfig = toml::from_str(
            r#"
            [server.mcp]
            domain = "mcp.fpl.dev"

            [[server.mcp.location]]
            path = "/"
            strip_path = false

            [[server.mcp.location.upstream]]
            name = "primary"
            addr = "127.0.0.1:3000"
            priority = 0
            weight = 0

            [[server.mcp.location.upstream]]
            name = "standby"
            addr = "127.0.0.1:3001"
            priority = 10
            weight = 1

            [server.mcp.location.health]
            path = "/health"
            expected_status = 200
            interval_ms = 250
            timeout_ms = 100
            compatibility_fields = ["service", "protocol"]

            [server.mcp.location.health.require_json]
            ok = true

            [server.mcp.location.failover]
            pin_paths = ["/authorize", "/token"]
            header = "x-fpl-mcp-failover"
            "#,
        )
        .unwrap();
        let route = cfg.resolve_route("mcp.fpl.dev", "/token").unwrap();
        assert!(route.path_to_strip.is_none());
        assert_eq!(route.upstreams.len(), 1);
        assert_eq!(route.upstreams[0].label(), "standby");
        let health = route.health.unwrap();
        assert_eq!(
            health.require_json.get("ok"),
            Some(&serde_json::json!(true))
        );
        assert_eq!(health.compatibility_fields, ["service", "protocol"]);
        assert_eq!(route.failover.pin_paths, ["/authorize", "/token"]);
        assert_eq!(route.failover.unavailable_status, 503);
        assert!(route
            .failover
            .unavailable_body
            .contains("primary_unavailable"));
    }

    #[test]
    fn strip_path_defaults_true_and_can_be_disabled() {
        let cfg: PalisadeConfig = toml::from_str(
            r#"
            [server.mcp]
            domain = "mcp.fpl.dev"

            [[server.mcp.location]]
            path = "/mcp"
            addr = "127.0.0.1:3000"

            [[server.mcp.location]]
            path = "/authorize"
            addr = "127.0.0.1:3000"
            strip_path = false
            "#,
        )
        .unwrap();
        assert_eq!(
            cfg.resolve_route("mcp.fpl.dev", "/mcp/x")
                .unwrap()
                .path_to_strip
                .as_deref(),
            Some("/mcp")
        );
        assert!(cfg
            .resolve_route("mcp.fpl.dev", "/authorize")
            .unwrap()
            .path_to_strip
            .is_none());
    }

    #[test]
    fn unauthenticated_prefix_alias_is_reported_and_strip_path_false_is_safe() {
        let vulnerable: PalisadeConfig = toml::from_str(
            r#"
            [server.fab]
            domain = "fab.fpl.dev"

            [[server.fab.location]]
            path = "/"
            addr = "172.22.0.1:7788"
            use_tls = false
            [server.fab.location.auth]
            type = "vouch"
            vouch_url = "http://fpl-auth:4000/vouch?scope=oidc%3Afab"
            login_url = "https://sso.fpl.dev/login"

            [[server.fab.location]]
            path = "/v1/webhooks"
            addr = "172.22.0.1:7788"
            use_tls = false
            "#,
        )
        .unwrap();
        let findings = vulnerable.unauthenticated_prefix_aliases();
        assert_eq!(findings.len(), 1);
        assert!(findings[0].contains("/v1/webhooks"));

        let safe: PalisadeConfig = toml::from_str(
            r#"
            [server.fab]
            domain = "fab.fpl.dev"

            [[server.fab.location]]
            path = "/"
            addr = "172.22.0.1:7788"
            [server.fab.location.auth]
            type = "vouch"
            vouch_url = "http://fpl-auth:4000/vouch?scope=oidc%3Afab"
            login_url = "https://sso.fpl.dev/login"

            [[server.fab.location]]
            path = "/v1/webhooks/github"
            addr = "172.22.0.1:7788"
            strip_path = false
            "#,
        )
        .unwrap();
        assert!(safe.unauthenticated_prefix_aliases().is_empty());
    }

    #[test]
    fn derived_catalog_hosts_route_without_a_static_server_and_config_wins() {
        let cfg: PalisadeConfig = toml::from_str(
            r#"
            [features]
            mycelium_service_discovery = true

            [server.override]
            domain = "override.myc"
            [[server.override.location]]
            path = "/"
            addr = "127.0.0.1:19999"
            "#,
        )
        .unwrap();
        let dynamic = |kind: &str| {
            assert_eq!(kind, "mcp");
            vec![ResolvedUpstream {
                name: Some("discovered".into()),
                addr: "10.0.0.2:18805".parse().unwrap(),
                use_tls: false,
                tls_domain_override: None,
                priority: 0,
                weight: 100,
                index: 0,
                proxy: None,
            }]
        };
        let derived = cfg
            .resolve_route_with_hosts("mcp.myc", "/mcp", dynamic, |host| {
                (host == "mcp.myc").then(|| "mcp".to_string())
            })
            .expect("derived host route");
        assert!(!derived.host.is_empty());
        assert_eq!(derived.upstreams.len(), 1);
        assert_eq!(derived.upstreams[0].addr.to_string(), "10.0.0.2:18805");
        assert!(derived.auth.is_none());

        // A configured server owns its host, so the derived kind is not used.
        let configured = cfg
            .resolve_route_with_hosts("override.myc", "/", |_| Vec::new(), |_| Some("mcp".into()))
            .expect("configured route");
        assert_eq!(configured.upstreams[0].addr.to_string(), "127.0.0.1:19999");
    }

    #[test]
    fn feature_flags_default_off_and_decode_explicitly() {
        let cfg: PalisadeConfig = toml::from_str("").unwrap();
        assert!(!cfg.features.mcp_failover);
        assert!(!cfg.features.mycelium_service_discovery);
        assert_eq!(cfg.features.mycelium_service_refresh_secs, 15);
        let cfg: PalisadeConfig = toml::from_str(
            r#"
            [features]
            mcp_failover = true
            mycelium_service_discovery = true
            mycelium_bin = "/opt/bin/mycelium"
            mycelium_service_refresh_secs = 30
            "#,
        )
        .unwrap();
        assert!(cfg.features.mcp_failover);
        assert!(cfg.features.mycelium_service_discovery);
        assert_eq!(
            cfg.features.mycelium_bin,
            std::path::PathBuf::from("/opt/bin/mycelium")
        );
        assert_eq!(cfg.features.mycelium_service_refresh_secs, 30);
    }

    #[test]
    fn service_kind_location_requires_discovery_flag_and_merges_dynamic_upstreams() {
        let cfg: PalisadeConfig = toml::from_str(
            r#"
            [server.mcp]
            domain = "mcp.myc"

            [[server.mcp.location]]
            path = "/"
            service_kind = "mcp"

            [[server.mcp.location.upstream]]
            name = "local"
            addr = "127.0.0.1:18805"
            priority = 0
            weight = 100
            "#,
        )
        .unwrap();
        assert!(cfg.resolve_route("mcp.myc", "/mcp").is_some());
        // With the feature disabled, a location that only has service_kind has no route.
        let service_only: PalisadeConfig = toml::from_str(
            r#"
            [server.mcp]
            domain = "mcp.myc"
            [[server.mcp.location]]
            path = "/"
            service_kind = "mcp"
            "#,
        )
        .unwrap();
        assert!(service_only.resolve_route("mcp.myc", "/mcp").is_none());
        assert!(service_only
            .resolve_route_with("mcp.myc", "/mcp", |_| vec![ResolvedUpstream {
                name: Some("remote".into()),
                addr: "10.0.0.2:18805".parse().unwrap(),
                use_tls: false,
                tls_domain_override: None,
                priority: 0,
                weight: 100,
                index: 0,
                proxy: None,
            }])
            .is_none());
    }
}
