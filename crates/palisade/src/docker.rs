use crate::config::{DockerDiscoveryConfig, PalisadeConfig};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::process::Command;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct DockerRouteProposal {
    pub container_id: String,
    pub container_name: String,
    pub domain: String,
    pub path: String,
    pub addr: Option<String>,
    pub use_tls: bool,
    pub tls_domain_override: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Deserialize)]
struct DockerPsRow {
    #[serde(rename = "ID")]
    id: String,
}

#[derive(Debug, Deserialize)]
struct DockerInspectContainer {
    #[serde(rename = "Id")]
    id: String,

    #[serde(rename = "Name", default)]
    name: String,

    #[serde(rename = "Config", default)]
    config: Option<DockerInspectConfig>,

    #[serde(rename = "NetworkSettings", default)]
    network_settings: Option<DockerNetworkSettings>,
}

#[derive(Debug, Deserialize)]
struct DockerInspectConfig {
    #[serde(rename = "Labels", default)]
    labels: Option<HashMap<String, String>>,

    #[serde(rename = "ExposedPorts", default)]
    exposed_ports: Option<HashMap<String, Value>>,
}

#[derive(Debug, Deserialize)]
struct DockerNetworkSettings {
    #[serde(rename = "Ports", default)]
    ports: Option<HashMap<String, Value>>,
}

impl PalisadeConfig {
    pub fn docker_route_proposals(&self) -> anyhow::Result<Option<Vec<DockerRouteProposal>>> {
        let Some(docker) = self.docker.as_ref().filter(|docker| docker.enabled) else {
            return Ok(None);
        };

        docker.discover_route_proposals().map(Some)
    }
}

impl DockerDiscoveryConfig {
    pub fn discover_route_proposals(&self) -> anyhow::Result<Vec<DockerRouteProposal>> {
        let Some((program, args)) = self.command.split_first() else {
            anyhow::bail!("Docker discovery command is empty");
        };

        let output = Command::new(program).args(args).output()?;
        if !output.status.success() {
            anyhow::bail!(
                "Docker discovery command failed with status {}: {}",
                output.status,
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }

        let ids = self.parse_docker_ps_json_lines(&String::from_utf8(output.stdout)?)?;
        if ids.is_empty() {
            return Ok(Vec::new());
        }

        let Some((program, args)) = self.inspect_command.split_first() else {
            anyhow::bail!("Docker inspect command is empty");
        };

        let output = Command::new(program).args(args).args(ids).output()?;
        if !output.status.success() {
            anyhow::bail!(
                "Docker inspect command failed with status {}: {}",
                output.status,
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }

        self.parse_docker_inspect_json(&String::from_utf8(output.stdout)?)
    }

    pub fn parse_docker_ps_json_lines(&self, output: &str) -> anyhow::Result<Vec<String>> {
        let mut ids = Vec::new();

        for (index, line) in output.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }

            let row: DockerPsRow = serde_json::from_str(line).map_err(|err| {
                anyhow::anyhow!("Failed to parse docker ps JSON line {}: {}", index + 1, err)
            })?;
            ids.push(row.id);
        }

        Ok(ids)
    }

    pub fn parse_docker_inspect_json(
        &self,
        output: &str,
    ) -> anyhow::Result<Vec<DockerRouteProposal>> {
        let containers: Vec<DockerInspectContainer> = serde_json::from_str(output)
            .map_err(|err| anyhow::anyhow!("Failed to parse docker inspect JSON: {}", err))?;
        let mut proposals: Vec<_> = containers
            .iter()
            .filter_map(|container| self.proposal_from_container(container))
            .collect();

        proposals.sort_by(|a, b| {
            a.domain
                .cmp(&b.domain)
                .then(a.path.cmp(&b.path))
                .then(a.container_name.cmp(&b.container_name))
        });
        Ok(proposals)
    }

    fn proposal_from_container(
        &self,
        container: &DockerInspectContainer,
    ) -> Option<DockerRouteProposal> {
        let labels = container
            .config
            .as_ref()
            .and_then(|config| config.labels.as_ref());
        let labels = labels?;

        if self.label(labels, "enable") != Some("true") {
            return None;
        }

        let domain = match self.label(labels, "domain") {
            Some(domain) if !domain.trim().is_empty() => {
                domain.trim().trim_end_matches('.').to_ascii_lowercase()
            }
            _ => {
                return Some(self.error_proposal(
                    container,
                    format!("missing {} label", self.label_name("domain")),
                ));
            }
        };
        let path = self
            .label(labels, "path")
            .filter(|path| !path.trim().is_empty())
            .unwrap_or("/")
            .to_string();
        let (addr, error) = self.upstream_addr(container, labels);

        Some(DockerRouteProposal {
            container_id: container.id.clone(),
            container_name: container_name(container),
            domain,
            path,
            addr,
            use_tls: self
                .label(labels, "use_tls")
                .map(|value| value == "true" || value == "1")
                .unwrap_or(false),
            tls_domain_override: self
                .label(labels, "tls_domain_override")
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(str::to_string),
            error,
        })
    }

    fn upstream_addr(
        &self,
        container: &DockerInspectContainer,
        labels: &HashMap<String, String>,
    ) -> (Option<String>, Option<String>) {
        if let Some(addr) = self
            .label(labels, "addr")
            .map(str::trim)
            .filter(|addr| !addr.is_empty())
        {
            return (Some(addr.to_string()), None);
        }

        let host = self
            .label(labels, "host")
            .map(str::trim)
            .filter(|host| !host.is_empty())
            .unwrap_or(&self.default_host);

        if let Some(port) = self
            .label(labels, "port")
            .map(str::trim)
            .filter(|port| !port.is_empty())
        {
            return (Some(format!("{host}:{port}")), None);
        }

        let port_label = self.label_name("port");
        match infer_private_tcp_port(container, &port_label) {
            Ok(port) => (Some(format!("{host}:{port}")), None),
            Err(err) => (None, Some(err)),
        }
    }

    fn error_proposal(
        &self,
        container: &DockerInspectContainer,
        error: String,
    ) -> DockerRouteProposal {
        DockerRouteProposal {
            container_id: container.id.clone(),
            container_name: container_name(container),
            domain: String::new(),
            path: "/".to_string(),
            addr: None,
            use_tls: false,
            tls_domain_override: None,
            error: Some(error),
        }
    }

    fn label<'a>(&self, labels: &'a HashMap<String, String>, key: &str) -> Option<&'a str> {
        labels
            .get(&self.label_name(key))
            .map(String::as_str)
            .map(str::trim)
    }

    fn label_name(&self, key: &str) -> String {
        format!("{}{}", self.label_prefix, key)
    }
}

fn infer_private_tcp_port(
    container: &DockerInspectContainer,
    port_label: &str,
) -> Result<u16, String> {
    let mut candidates = Vec::new();
    candidates.extend(
        container
            .config
            .as_ref()
            .and_then(|config| config.exposed_ports.as_ref())
            .map(private_tcp_ports_from_keys)
            .unwrap_or_default(),
    );
    candidates.extend(
        container
            .network_settings
            .as_ref()
            .and_then(|settings| settings.ports.as_ref())
            .map(private_tcp_ports_from_keys)
            .unwrap_or_default(),
    );
    candidates.sort_unstable();
    candidates.dedup();

    if candidates.len() == 1 {
        return Ok(candidates[0]);
    }
    if candidates.len() > 1 {
        return Err(format!(
            "ambiguous Docker TCP ports {}; set {port_label}",
            join_ports(&candidates),
        ));
    }

    Err(format!("could not infer TCP port; set {port_label}"))
}

fn private_tcp_ports_from_keys(ports: &HashMap<String, Value>) -> Vec<u16> {
    let mut ports: Vec<_> = ports
        .keys()
        .filter_map(|key| private_tcp_port(key))
        .collect();
    ports.sort_unstable();
    ports.dedup();
    ports
}

fn private_tcp_port(raw: &str) -> Option<u16> {
    let (port, protocol) = raw.trim().split_once('/')?;
    if protocol != "tcp" || port.contains('-') {
        return None;
    }
    port.parse().ok()
}

fn join_ports(ports: &[u16]) -> String {
    ports
        .iter()
        .map(u16::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

fn container_name(container: &DockerInspectContainer) -> String {
    let name = container.name.trim_start_matches('/');
    if name.is_empty() {
        return container.id.chars().take(12).collect();
    }
    name.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inspect_json(labels: &str, exposed_ports: &str, published_ports: &str) -> String {
        format!(
            r#"[{{
                "Id": "abc123",
                "Name": "/heimdall",
                "Config": {{
                    "Labels": {labels},
                    "ExposedPorts": {exposed_ports}
                }},
                "NetworkSettings": {{
                    "Ports": {published_ports}
                }}
            }}]"#
        )
    }

    #[test]
    fn parses_ps_rows_into_container_ids() {
        let docker = DockerDiscoveryConfig::default();
        let output = r#"{"ID":"abc123","Names":"heimdall","Labels":"ignored"}"#;

        assert_eq!(
            docker.parse_docker_ps_json_lines(output).unwrap(),
            vec!["abc123".to_string()]
        );
    }

    #[test]
    fn parses_labelled_container_into_route_proposal() {
        let docker = DockerDiscoveryConfig::default();
        let output = inspect_json(
            r#"{
                "dev.fpl.palisade.enable": "true",
                "dev.fpl.palisade.domain": "heimdall.fpl.dev",
                "dev.fpl.palisade.port": "3000"
            }"#,
            "null",
            "null",
        );

        assert_eq!(
            docker.parse_docker_inspect_json(&output).unwrap(),
            vec![DockerRouteProposal {
                container_id: "abc123".to_string(),
                container_name: "heimdall".to_string(),
                domain: "heimdall.fpl.dev".to_string(),
                path: "/".to_string(),
                addr: Some("127.0.0.1:3000".to_string()),
                use_tls: false,
                tls_domain_override: None,
                error: None,
            }]
        );
    }

    #[test]
    fn infers_single_exposed_tcp_port() {
        let docker = DockerDiscoveryConfig::default();
        let output = inspect_json(
            r#"{
                "dev.fpl.palisade.enable": "true",
                "dev.fpl.palisade.domain": "heimdall.fpl.dev"
            }"#,
            r#"{"3000/tcp": {}}"#,
            "null",
        );

        let proposal = docker
            .parse_docker_inspect_json(&output)
            .unwrap()
            .pop()
            .unwrap();

        assert_eq!(proposal.addr, Some("127.0.0.1:3000".to_string()));
        assert_eq!(proposal.error, None);
    }

    #[test]
    fn infers_single_published_private_tcp_port() {
        let docker = DockerDiscoveryConfig::default();
        let output = inspect_json(
            r#"{
                "dev.fpl.palisade.enable": "true",
                "dev.fpl.palisade.domain": "heimdall.fpl.dev"
            }"#,
            "null",
            r#"{"3000/tcp": [{"HostIp": "0.0.0.0", "HostPort": "8080"}]}"#,
        );

        let proposal = docker
            .parse_docker_inspect_json(&output)
            .unwrap()
            .pop()
            .unwrap();

        assert_eq!(proposal.addr, Some("127.0.0.1:3000".to_string()));
        assert_eq!(proposal.error, None);
    }

    #[test]
    fn dedupes_exposed_tcp_ports() {
        let docker = DockerDiscoveryConfig::default();
        let output = inspect_json(
            r#"{
                "dev.fpl.palisade.enable": "true",
                "dev.fpl.palisade.domain": "heimdall.fpl.dev"
            }"#,
            r#"{"3000/tcp": {}, "3000/udp": {}}"#,
            r#"{"3000/tcp": [{"HostIp": "0.0.0.0", "HostPort": "8080"}]}"#,
        );

        let proposal = docker
            .parse_docker_inspect_json(&output)
            .unwrap()
            .pop()
            .unwrap();

        assert_eq!(proposal.addr, Some("127.0.0.1:3000".to_string()));
        assert_eq!(proposal.error, None);
    }

    #[test]
    fn reports_ambiguous_exposed_tcp_ports() {
        let docker = DockerDiscoveryConfig::default();
        let output = inspect_json(
            r#"{
                "dev.fpl.palisade.enable": "true",
                "dev.fpl.palisade.domain": "heimdall.fpl.dev"
            }"#,
            r#"{"3000/tcp": {}, "9090/tcp": {}}"#,
            "null",
        );

        let proposal = docker
            .parse_docker_inspect_json(&output)
            .unwrap()
            .pop()
            .unwrap();

        assert_eq!(proposal.addr, None);
        assert_eq!(
            proposal.error,
            Some("ambiguous Docker TCP ports 3000,9090; set dev.fpl.palisade.port".to_string())
        );
    }

    #[test]
    fn reports_mismatched_exposed_and_published_tcp_ports() {
        let docker = DockerDiscoveryConfig::default();
        let output = inspect_json(
            r#"{
                "dev.fpl.palisade.enable": "true",
                "dev.fpl.palisade.domain": "heimdall.fpl.dev"
            }"#,
            r#"{"3000/tcp": {}}"#,
            r#"{"9090/tcp": [{"HostIp": "0.0.0.0", "HostPort": "8080"}]}"#,
        );

        let proposal = docker
            .parse_docker_inspect_json(&output)
            .unwrap()
            .pop()
            .unwrap();

        assert_eq!(proposal.addr, None);
        assert_eq!(
            proposal.error,
            Some("ambiguous Docker TCP ports 3000,9090; set dev.fpl.palisade.port".to_string())
        );
    }

    #[test]
    fn ignores_udp_only_port() {
        let docker = DockerDiscoveryConfig::default();
        let output = inspect_json(
            r#"{
                "dev.fpl.palisade.enable": "true",
                "dev.fpl.palisade.domain": "heimdall.fpl.dev"
            }"#,
            r#"{"3000/udp": {}}"#,
            "null",
        );

        let proposal = docker
            .parse_docker_inspect_json(&output)
            .unwrap()
            .pop()
            .unwrap();

        assert_eq!(proposal.addr, None);
        assert_eq!(
            proposal.error,
            Some("could not infer TCP port; set dev.fpl.palisade.port".to_string())
        );
    }

    #[test]
    fn explicit_port_overrides_ambiguous_docker_metadata() {
        let docker = DockerDiscoveryConfig::default();
        let output = inspect_json(
            r#"{
                "dev.fpl.palisade.enable": "true",
                "dev.fpl.palisade.domain": "heimdall.fpl.dev",
                "dev.fpl.palisade.port": "3000"
            }"#,
            r#"{"3000/tcp": {}, "9090/tcp": {}}"#,
            "null",
        );

        let proposal = docker
            .parse_docker_inspect_json(&output)
            .unwrap()
            .pop()
            .unwrap();

        assert_eq!(proposal.addr, Some("127.0.0.1:3000".to_string()));
        assert_eq!(proposal.error, None);
    }

    #[test]
    fn structured_labels_handle_comma_values() {
        let docker = DockerDiscoveryConfig::default();
        let output = inspect_json(
            r#"{
                "dev.fpl.palisade.enable": "true",
                "dev.fpl.palisade.domain": "heimdall.fpl.dev",
                "dev.fpl.palisade.port": "3000",
                "com.example.description": "one,two"
            }"#,
            "null",
            "null",
        );

        let proposal = docker
            .parse_docker_inspect_json(&output)
            .unwrap()
            .pop()
            .unwrap();

        assert_eq!(proposal.addr, Some("127.0.0.1:3000".to_string()));
    }

    #[test]
    fn explicit_addr_overrides_default_host_and_port() {
        let docker = DockerDiscoveryConfig::default();
        let output = inspect_json(
            r#"{
                "dev.fpl.palisade.enable": "true",
                "dev.fpl.palisade.domain": "ai.fpl.dev",
                "dev.fpl.palisade.path": "/v1",
                "dev.fpl.palisade.addr": "192.168.1.40:4040",
                "dev.fpl.palisade.use_tls": "false"
            }"#,
            "null",
            "null",
        );

        let proposal = docker
            .parse_docker_inspect_json(&output)
            .unwrap()
            .pop()
            .unwrap();

        assert_eq!(proposal.addr, Some("192.168.1.40:4040".to_string()));
        assert_eq!(proposal.path, "/v1");
    }

    #[test]
    fn ignores_unlabelled_containers() {
        let docker = DockerDiscoveryConfig::default();
        let output = inspect_json(r#"{"com.docker.compose.service": "db"}"#, "null", "null");

        assert!(docker
            .parse_docker_inspect_json(&output)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn parses_docker_config_from_toml() {
        let cfg: PalisadeConfig = toml::from_str(
            r#"
            [docker]
            default_host = "172.17.0.1"
            label_prefix = "dev.fpl.palisade."
            command = ["docker", "ps", "--format", "{{json .}}"]
            inspect_command = ["docker", "inspect"]
            "#,
        )
        .unwrap();

        let docker = cfg.docker.unwrap();
        assert!(docker.enabled);
        assert_eq!(docker.default_host, "172.17.0.1");
        assert_eq!(docker.command, ["docker", "ps", "--format", "{{json .}}"]);
        assert_eq!(docker.inspect_command, ["docker", "inspect"]);
    }
}
