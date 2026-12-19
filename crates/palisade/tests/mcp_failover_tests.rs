//! Synthetic end-to-end contract for MCP origin failover and existing Vouch.
//!
//! Starts the real Palisade gateway on loopback with generated test
//! certificates and synthetic `.test` origins. No production host, DNS,
//! certificate, credential, or production configuration is touched.

use palisade::config_manager::ConfigManager;
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::task::JoinHandle;

struct Origin {
    addr: SocketAddr,
    healthy: Arc<AtomicBool>,
    task: JoinHandle<()>,
}

async fn spawn_origin(name: &'static str, service: &'static str) -> Origin {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let healthy = Arc::new(AtomicBool::new(true));
    let healthy_task = healthy.clone();
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let healthy = healthy_task.clone();
            tokio::spawn(async move {
                let Some((method, target, headers)) = read_http_request(&mut stream).await else {
                    return;
                };
                let path = target.split('?').next().unwrap_or("/");
                let (status, body) = if path == "/health" {
                    if healthy.load(Ordering::SeqCst) {
                        (
                            200,
                            json!({
                                "ok": true,
                                "service": service,
                                "protocol": 1
                            }),
                        )
                    } else {
                        (503, json!({"ok": false, "service": service}))
                    }
                } else {
                    (
                        200,
                        json!({
                            "origin": name,
                            "method": method,
                            "path": path,
                            "email": headers.get("x-fpl-user-email").cloned().unwrap_or_default(),
                            "scopes": headers.get("x-fpl-user-scopes").cloned().unwrap_or_default(),
                            "failover": headers.get("x-fpl-mcp-failover").cloned().unwrap_or_default(),
                            "host": headers.get("host").cloned().unwrap_or_default(),
                        }),
                    )
                };
                write_http_response(&mut stream, status, &body.to_string()).await;
            });
        }
    });
    Origin {
        addr,
        healthy,
        task,
    }
}

async fn spawn_vouch_stub() -> (SocketAddr, JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let Some((_method, target, headers)) = read_http_request(&mut stream).await else {
                    return;
                };
                let cookie = headers.get("cookie").map(String::as_str).unwrap_or("");
                let allowed_scope =
                    target.contains("scope=mcp%3Awrite") || target.contains("scope=mcp:write");
                if allowed_scope && cookie.split(';').any(|part| part.trim() == "session=good") {
                    write_http_response(
                        &mut stream,
                        200,
                        &json!({
                            "ok": true,
                            "email": "avery@fpl.dev",
                            "scopes": ["mcp:read", "mcp:write"]
                        })
                        .to_string(),
                    )
                    .await;
                } else {
                    // FPL Auth's ungranted-scope response is 403 with no body.
                    write_http_response(&mut stream, 403, "").await;
                }
            });
        }
    });
    (addr, task)
}

async fn read_http_request(
    stream: &mut tokio::net::TcpStream,
) -> Option<(String, String, std::collections::HashMap<String, String>)> {
    let mut bytes = Vec::new();
    let mut buf = [0u8; 1024];
    let header_end = loop {
        let read = stream.read(&mut buf).await.ok()?;
        if read == 0 {
            return None;
        }
        bytes.extend_from_slice(&buf[..read]);
        if let Some(pos) = bytes.windows(4).position(|window| window == b"\r\n\r\n") {
            break pos + 4;
        }
        if bytes.len() > 64 * 1024 {
            return None;
        }
    };
    let head = String::from_utf8_lossy(&bytes[..header_end]).to_string();
    let mut lines = head.split("\r\n");
    let request_line = lines.next()?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next()?.to_string();
    let target = parts.next()?.to_string();
    let mut headers = std::collections::HashMap::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_string());
        }
    }
    let length = headers
        .get("content-length")
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(0);
    let mut remaining = length.saturating_sub(bytes.len().saturating_sub(header_end));
    while remaining > 0 {
        let read = stream.read(&mut buf).await.ok()?;
        if read == 0 {
            break;
        }
        remaining = remaining.saturating_sub(read);
    }
    Some((method, target, headers))
}

async fn write_http_response(stream: &mut tokio::net::TcpStream, status: u16, body: &str) {
    let reason = match status {
        200 => "OK",
        403 => "Forbidden",
        503 => "Service Unavailable",
        _ => "Error",
    };
    let response = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(response.as_bytes()).await;
    let _ = stream.shutdown().await;
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn write_test_pki(dir: &Path, domain: &str) {
    use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};

    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_key = KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();

    let leaf_params = CertificateParams::new(vec![domain.to_string()]).unwrap();
    let leaf_key = KeyPair::generate().unwrap();
    let leaf_cert = leaf_params.signed_by(&leaf_key, &ca_cert, &ca_key).unwrap();

    std::fs::write(dir.join("ca.pem"), ca_cert.pem()).unwrap();
    std::fs::write(dir.join("server.pem"), leaf_cert.pem()).unwrap();
    std::fs::write(dir.join("server-key.pem"), leaf_key.serialize_pem()).unwrap();
}

fn temp_dir() -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "palisade-mcp-failover-{}-{}",
        std::process::id(),
        time::OffsetDateTime::now_utc().unix_timestamp_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[tokio::test]
async fn mcp_failover_pins_stateful_paths_and_vouch_denies_ungranted_scope() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let dir = temp_dir();
    let domain = "mcp.test";
    write_test_pki(&dir, domain);

    let primary = spawn_origin("primary", "mycelium-mcp-oauth").await;
    let standby = spawn_origin("standby", "mycelium-mcp-oauth").await;
    let (vouch_addr, vouch_task) = spawn_vouch_stub().await;
    let listen_port = free_port();

    let config = format!(
        r#"
listen_addr = "127.0.0.1:{listen_port}"

[features]
mcp_failover = true

[[certs]]
domain = "{domain}"
ca_cert = "{ca}"
server_cert = "{cert}"
server_key = "{key}"

[server.mcp]
domain = "{domain}"

[[server.mcp.location]]
path = "/"
use_tls = false

[server.mcp.location.auth]
type = "vouch"
vouch_url = "http://{vouch_addr}/vouch?scope=mcp%3Awrite"
login_url = "https://sso.example.test/login"

[[server.mcp.location.upstream]]
name = "primary"
addr = "{primary_addr}"
priority = 0
weight = 100

[[server.mcp.location.upstream]]
name = "standby"
addr = "{standby_addr}"
priority = 10
weight = 100

[server.mcp.location.health]
path = "/health"
expected_status = 200
interval_ms = 50
timeout_ms = 200
compatibility_fields = ["service", "protocol"]

[server.mcp.location.health.require_json]
ok = true

[server.mcp.location.failover]
pin_paths = ["/authorize", "/oauth/callback", "/consent", "/token", "/register", "/revoke"]
header = "x-fpl-mcp-failover"
"#,
        ca = dir.join("ca.pem").display(),
        cert = dir.join("server.pem").display(),
        key = dir.join("server-key.pem").display(),
        primary_addr = primary.addr,
        standby_addr = standby.addr,
    );
    let config_path = dir.join("config.toml");
    std::fs::write(&config_path, config).unwrap();

    let manager = ConfigManager::new(config_path.to_str().unwrap());
    let gateway_task = tokio::spawn(async move {
        let _ = palisade::gateway::gateway(manager).await;
    });

    let client = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .redirect(reqwest::redirect::Policy::none())
        .resolve(domain, SocketAddr::from(([127, 0, 0, 1], listen_port)))
        .build()
        .unwrap();
    let url = format!("https://{domain}:{listen_port}");

    // Wait for the listener and initial health probe.
    let mut ready = false;
    for _ in 0..100 {
        if let Ok(response) = client
            .get(format!("{url}/mcp"))
            .header("cookie", "session=good")
            .send()
            .await
        {
            if response.status() == 200 {
                ready = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(ready, "gateway did not become ready");

    // Healthy primary serves ordinary MCP, replaces forged failover evidence,
    // and carries only the Vouch identity returned for the granted scope.
    let response = client
        .get(format!("{url}/mcp"))
        .header("cookie", "session=good")
        .header("x-fpl-mcp-failover", "spoofed")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(
        response
            .headers()
            .get("x-fpl-mcp-failover")
            .and_then(|v| v.to_str().ok()),
        Some("primary")
    );
    let body: Value = response.json().await.unwrap();
    assert_eq!(body["origin"], "primary");
    assert_eq!(body["email"], "avery@fpl.dev");
    assert_eq!(body["scopes"], "mcp:read mcp:write");
    assert_eq!(body["failover"], "primary");
    assert!(body["host"].as_str().unwrap_or("").starts_with(domain));

    // Missing identity: Vouch redirects to sign-in before any backend dial.
    let response = client.get(format!("{url}/mcp")).send().await.unwrap();
    assert_eq!(response.status(), 302);
    assert!(response
        .headers()
        .get("location")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .starts_with("https://sso.example.test/login?redirect="));

    // Authenticated but ungranted scope: FPL Auth's 403 is a denial, not an
    // anonymous pass-through and not a backend request.
    let response = client
        .get(format!("{url}/mcp"))
        .header("cookie", "session=read")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 302);
    assert!(!response
        .headers()
        .get("location")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .contains("/mcp"));

    // Unhealthy primary: ordinary MCP moves to standby.
    primary.healthy.store(false, Ordering::SeqCst);
    let mut moved = false;
    for _ in 0..100 {
        let response = client
            .get(format!("{url}/mcp"))
            .header("cookie", "session=good")
            .send()
            .await
            .unwrap();
        if response.status() == 200 {
            let value: Value = response.json().await.unwrap();
            if value["origin"] == "standby" {
                moved = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(moved, "ordinary MCP should fail over to healthy standby");

    // Stateful OAuth path stays pinned and refuses instead of writing standby.
    let response = client
        .post(format!("{url}/token"))
        .header("cookie", "session=good")
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 503);
    let body: Value = response.json().await.unwrap();
    assert_eq!(body["error"], "primary_unavailable");

    // Recovery moves ordinary traffic back to the recovered primary.
    primary.healthy.store(true, Ordering::SeqCst);
    let mut recovered = false;
    for _ in 0..100 {
        let response = client
            .get(format!("{url}/mcp"))
            .header("cookie", "session=good")
            .send()
            .await
            .unwrap();
        if response.status() == 200 {
            let value: Value = response.json().await.unwrap();
            if value["origin"] == "primary" {
                recovered = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(recovered, "ordinary MCP should return to recovered primary");

    gateway_task.abort();
    primary.task.abort();
    standby.task.abort();
    vouch_task.abort();
    let _ = std::fs::remove_dir_all(dir);
}
