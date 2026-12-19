use crate::config::{CloudflareDnsConfig, CloudflareDnsRecord, PalisadeConfig, Server};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};

const CLOUDFLARE_API_BASE: &str = "https://api.cloudflare.com/client/v4";

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct DesiredDnsRecord {
    #[serde(rename = "type")]
    pub record_type: String,
    pub name: String,
    pub content: String,
    pub proxied: bool,
    pub ttl: u32,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct CloudflareRecord {
    pub id: String,
    #[serde(rename = "type")]
    pub record_type: String,
    pub name: String,
    pub content: String,
    #[serde(default)]
    pub proxied: bool,
    pub ttl: u32,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CloudflareSyncAction {
    Created {
        name: String,
        record_type: String,
        content: String,
    },
    Updated {
        id: String,
        name: String,
        record_type: String,
        content: String,
    },
    Unchanged {
        id: String,
        name: String,
        record_type: String,
    },
}

#[derive(Debug, Serialize)]
pub struct CloudflareSyncReport {
    pub desired: Vec<DesiredDnsRecord>,
    pub actions: Vec<CloudflareSyncAction>,
}

#[derive(Debug, Deserialize)]
struct CloudflareListResponse {
    success: bool,
    #[serde(default)]
    errors: Vec<CloudflareError>,
    result: Vec<CloudflareRecord>,
}

#[derive(Debug, Deserialize)]
struct CloudflareWriteResponse {
    success: bool,
    #[serde(default)]
    errors: Vec<CloudflareError>,
}

#[derive(Debug, Deserialize)]
struct CloudflareError {
    code: Option<u64>,
    message: String,
}

#[derive(Serialize)]
struct CloudflareRecordPayload<'a> {
    #[serde(rename = "type")]
    record_type: &'a str,
    name: &'a str,
    content: &'a str,
    proxied: bool,
    ttl: u32,
}

impl DesiredDnsRecord {
    fn differs_from(&self, actual: &CloudflareRecord) -> bool {
        self.content != actual.content || self.proxied != actual.proxied || self.ttl != actual.ttl
    }
}

impl PalisadeConfig {
    pub fn cloudflare_desired_records(&self) -> Option<Vec<DesiredDnsRecord>> {
        self.dns
            .as_ref()
            .and_then(|dns| dns.cloudflare.as_ref())
            .filter(|cloudflare| cloudflare.enabled)
            .map(|cloudflare| cloudflare.desired_records(&self.server))
    }

    pub async fn sync_cloudflare_dns(&self) -> anyhow::Result<CloudflareSyncReport> {
        let Some(cloudflare) = self
            .dns
            .as_ref()
            .and_then(|dns| dns.cloudflare.as_ref())
            .filter(|cloudflare| cloudflare.enabled)
        else {
            anyhow::bail!("Cloudflare DNS is not configured or is disabled");
        };

        let token = std::env::var(&cloudflare.api_token_env)
            .map_err(|_| anyhow::anyhow!("{} is not set", cloudflare.api_token_env))?;
        let desired = cloudflare.desired_records(&self.server);
        let client = reqwest::Client::new();
        let mut actions = Vec::new();

        for record in &desired {
            let existing = list_record(&client, cloudflare, &token, record).await?;
            if let Some(actual) = existing.into_iter().next() {
                if record.differs_from(&actual) {
                    update_record(&client, cloudflare, &token, &actual.id, record).await?;
                    actions.push(CloudflareSyncAction::Updated {
                        id: actual.id,
                        name: record.name.clone(),
                        record_type: record.record_type.clone(),
                        content: record.content.clone(),
                    });
                } else {
                    actions.push(CloudflareSyncAction::Unchanged {
                        id: actual.id,
                        name: record.name.clone(),
                        record_type: record.record_type.clone(),
                    });
                }
            } else {
                create_record(&client, cloudflare, &token, record).await?;
                actions.push(CloudflareSyncAction::Created {
                    name: record.name.clone(),
                    record_type: record.record_type.clone(),
                    content: record.content.clone(),
                });
            }
        }

        Ok(CloudflareSyncReport { desired, actions })
    }
}

impl CloudflareDnsConfig {
    pub fn desired_records(&self, servers: &HashMap<String, Server>) -> Vec<DesiredDnsRecord> {
        let mut records: BTreeMap<(String, String), DesiredDnsRecord> = BTreeMap::new();
        let excluded: HashSet<_> = self
            .exclude_server_domains
            .iter()
            .map(|domain| normalize_name(domain))
            .collect();

        if self.include_server_domains {
            for server in servers.values() {
                if excluded.contains(&normalize_name(&server.domain)) {
                    continue;
                }
                let record = self.record_for_name(&server.domain);
                records.insert((record.record_type.clone(), record.name.clone()), record);
            }
        }

        for configured in &self.records {
            let record = self.record_for_configured(configured);
            records.insert((record.record_type.clone(), record.name.clone()), record);
        }

        records.into_values().collect()
    }

    fn record_for_name(&self, name: &str) -> DesiredDnsRecord {
        DesiredDnsRecord {
            record_type: self.record_type.to_ascii_uppercase(),
            name: normalize_name(name),
            content: self.target.clone(),
            proxied: self.proxied,
            ttl: self.ttl,
        }
    }

    fn record_for_configured(&self, record: &CloudflareDnsRecord) -> DesiredDnsRecord {
        DesiredDnsRecord {
            record_type: record
                .record_type
                .as_deref()
                .unwrap_or(&self.record_type)
                .to_ascii_uppercase(),
            name: normalize_name(&record.name),
            content: record
                .content
                .clone()
                .unwrap_or_else(|| self.target.clone()),
            proxied: record.proxied.unwrap_or(self.proxied),
            ttl: record.ttl.unwrap_or(self.ttl),
        }
    }
}

fn normalize_name(name: &str) -> String {
    name.trim().trim_end_matches('.').to_ascii_lowercase()
}

async fn list_record(
    client: &reqwest::Client,
    cloudflare: &CloudflareDnsConfig,
    token: &str,
    record: &DesiredDnsRecord,
) -> anyhow::Result<Vec<CloudflareRecord>> {
    let response = client
        .get(format!(
            "{}/zones/{}/dns_records",
            CLOUDFLARE_API_BASE, cloudflare.zone_id
        ))
        .bearer_auth(token)
        .query(&[
            ("type", record.record_type.as_str()),
            ("name", record.name.as_str()),
        ])
        .send()
        .await?;
    decode_cloudflare_response::<CloudflareListResponse>(response)
        .await
        .map(|body| body.result)
}

async fn create_record(
    client: &reqwest::Client,
    cloudflare: &CloudflareDnsConfig,
    token: &str,
    record: &DesiredDnsRecord,
) -> anyhow::Result<()> {
    let payload = payload(record);
    let response = client
        .post(format!(
            "{}/zones/{}/dns_records",
            CLOUDFLARE_API_BASE, cloudflare.zone_id
        ))
        .bearer_auth(token)
        .json(&payload)
        .send()
        .await?;
    decode_cloudflare_response::<CloudflareWriteResponse>(response)
        .await
        .map(|_| ())
}

async fn update_record(
    client: &reqwest::Client,
    cloudflare: &CloudflareDnsConfig,
    token: &str,
    record_id: &str,
    record: &DesiredDnsRecord,
) -> anyhow::Result<()> {
    let payload = payload(record);
    let response = client
        .patch(format!(
            "{}/zones/{}/dns_records/{}",
            CLOUDFLARE_API_BASE, cloudflare.zone_id, record_id
        ))
        .bearer_auth(token)
        .json(&payload)
        .send()
        .await?;
    decode_cloudflare_response::<CloudflareWriteResponse>(response)
        .await
        .map(|_| ())
}

fn payload(record: &DesiredDnsRecord) -> CloudflareRecordPayload<'_> {
    CloudflareRecordPayload {
        record_type: &record.record_type,
        name: &record.name,
        content: &record.content,
        proxied: record.proxied,
        ttl: record.ttl,
    }
}

async fn decode_cloudflare_response<T>(response: reqwest::Response) -> anyhow::Result<T>
where
    T: for<'de> Deserialize<'de> + CloudflareEnvelope,
{
    let status = response.status();
    let text = response.text().await?;
    let body: T = serde_json::from_str(&text).map_err(|err| {
        anyhow::anyhow!("Cloudflare response was not valid JSON ({status}): {err}: {text}")
    })?;
    if !status.is_success() || !body.success() {
        anyhow::bail!(
            "Cloudflare API error ({status}): {}",
            format_errors(body.errors())
        );
    }
    Ok(body)
}

trait CloudflareEnvelope {
    fn success(&self) -> bool;
    fn errors(&self) -> &[CloudflareError];
}

impl CloudflareEnvelope for CloudflareListResponse {
    fn success(&self) -> bool {
        self.success
    }

    fn errors(&self) -> &[CloudflareError] {
        &self.errors
    }
}

impl CloudflareEnvelope for CloudflareWriteResponse {
    fn success(&self) -> bool {
        self.success
    }

    fn errors(&self) -> &[CloudflareError] {
        &self.errors
    }
}

fn format_errors(errors: &[CloudflareError]) -> String {
    if errors.is_empty() {
        return "unknown error".to_string();
    }
    errors
        .iter()
        .map(|err| match err.code {
            Some(code) => format!("{}: {}", code, err.message),
            None => err.message.clone(),
        })
        .collect::<Vec<_>>()
        .join("; ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Location, Server};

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
                failover: crate::config::LocationFailover::default(),
            }],
        }
    }

    #[test]
    fn desired_records_include_server_domains_and_explicit_records() {
        let mut servers = HashMap::new();
        servers.insert("ai".to_string(), server("AI.FPL.DEV."));

        let cloudflare = CloudflareDnsConfig {
            zone_id: "zone".to_string(),
            target: "203.0.113.10".to_string(),
            records: vec![CloudflareDnsRecord {
                name: "registry.fpl.dev".to_string(),
                record_type: Some("CNAME".to_string()),
                content: Some("public-edge.fpl.dev".to_string()),
                proxied: Some(false),
                ttl: Some(120),
            }],
            ..Default::default()
        };

        assert_eq!(
            cloudflare.desired_records(&servers),
            vec![
                DesiredDnsRecord {
                    record_type: "A".to_string(),
                    name: "ai.fpl.dev".to_string(),
                    content: "203.0.113.10".to_string(),
                    proxied: true,
                    ttl: 1,
                },
                DesiredDnsRecord {
                    record_type: "CNAME".to_string(),
                    name: "registry.fpl.dev".to_string(),
                    content: "public-edge.fpl.dev".to_string(),
                    proxied: false,
                    ttl: 120,
                }
            ]
        );
    }

    #[test]
    fn desired_records_exclude_internal_only_server_domains() {
        let mut servers = HashMap::new();
        servers.insert("ai".to_string(), server("ai.fpl.dev"));
        servers.insert("admin".to_string(), server("admin.fpl.dev"));

        let cloudflare = CloudflareDnsConfig {
            target: "203.0.113.10".to_string(),
            exclude_server_domains: vec!["ADMIN.FPL.DEV.".to_string()],
            ..Default::default()
        };

        assert_eq!(
            cloudflare.desired_records(&servers),
            vec![DesiredDnsRecord {
                record_type: "A".to_string(),
                name: "ai.fpl.dev".to_string(),
                content: "203.0.113.10".to_string(),
                proxied: true,
                ttl: 1,
            }]
        );
    }
}
