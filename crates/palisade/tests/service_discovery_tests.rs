//! Synthetic check that Palisade can replace the local frontdoor's catalog
//! routing role: a service_kind location follows `mycelium services --json`,
//! preserves the caller Authorization header, and is gated by the runtime
//! feature flag. No real Mycelium daemon or production config is touched.

use palisade::config_manager::ConfigManager;
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn temp_dir() -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "palisade-discovery-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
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

async fn read_request(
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
    Some((method, target, headers))
}

async fn write_json(stream: &mut tokio::net::TcpStream, status: u16, body: &str) {
    let response = format!(
        "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(response.as_bytes()).await;
    let _ = stream.shutdown().await;
}

fn write_fake_mycelium(dir: &Path, origin_port: u16) -> PathBuf {
    let path = dir.join("fake-mycelium");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let status = json!({"node": {"hello": {"node_id": "local-node"}}}).to_string();
    let services = json!({
        "schema_version": 1,
        "observations": [{
            "schema_version": 1,
            "service_id": "service/local-node/application/mcp",
            "observed_at": now,
            "expires_at": now + 300,
            "provenance": {"provider": "mycelium-application-owner-lease", "observer": "local-node"},
            "confidence": "strong",
            "value": {
                "kind": "mcp",
                "names": ["mcp.myc"],
                "endpoints": [format!("http://127.0.0.1:{origin_port}")],
                "protocols": ["http"],
                "formats": [],
                "attributes": {"node_id": "local-node", "node_name": "local"}
            }
        }]
    })
    .to_string();
    let script = format!(
        "#!/bin/sh\ncase \"$1\" in\n  node) cat <<'JSON'\n{status}\nJSON\n  ;;\n  services) cat <<'JSON'\n{services}\nJSON\n  ;;\n  *) echo '{{}}'; exit 1;;\nesac\n"
    );
    std::fs::write(&path, script).unwrap();
    use std::os::unix::fs::PermissionsExt;
    let mut permissions = std::fs::metadata(&path).unwrap().permissions();
    permissions.set_mode(0o755);
    std::fs::set_permissions(&path, permissions).unwrap();
    path
}

#[tokio::test]
async fn service_kind_uses_discovered_upstream_and_preserves_authorization() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let dir = temp_dir();
    let domain = "mcp.test";
    write_test_pki(&dir, domain);

    let origin_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_port = origin_listener.local_addr().unwrap().port();
    let origin_task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = origin_listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let Some((method, target, headers)) = read_request(&mut stream).await else {
                    return;
                };
                let body = json!({
                    "origin": "discovered",
                    "method": method,
                    "path": target,
                    "authorization": headers.get("authorization").cloned().unwrap_or_default(),
                })
                .to_string();
                write_json(&mut stream, 200, &body).await;
            });
        }
    });

    let mycelium = write_fake_mycelium(&dir, origin_port);
    let listen_port = free_port();
    let config = format!(
        r#"
listen_addr = "127.0.0.1:{listen_port}"

[features]
mycelium_service_discovery = true
mycelium_bin = "{mycelium}"
mycelium_service_refresh_secs = 60

[[certs]]
domain = "{domain}"
ca_cert = "{ca}"
server_cert = "{cert}"
server_key = "{key}"

[server.mcp]
domain = "{domain}"

[[server.mcp.location]]
path = "/"
service_kind = "mcp"
"#,
        mycelium = mycelium.display(),
        ca = dir.join("ca.pem").display(),
        cert = dir.join("server.pem").display(),
        key = dir.join("server-key.pem").display(),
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

    let mut ready = false;
    let mut last_status = None;
    for _ in 0..100 {
        match client
            .get(format!("{url}/mcp"))
            .header("authorization", "Bearer caller-token")
            .send()
            .await
        {
            Ok(response) if response.status() == 200 => {
                let body: Value = response.json().await.unwrap();
                assert_eq!(body["origin"], "discovered");
                assert_eq!(body["path"], "/mcp");
                assert_eq!(body["authorization"], "Bearer caller-token");
                ready = true;
                break;
            }
            Ok(response) => last_status = Some(response.status()),
            Err(_) => {}
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        ready,
        "gateway did not route discovered upstream; last status={last_status:?}"
    );

    gateway_task.abort();
    origin_task.abort();
    let _ = std::fs::remove_dir_all(dir);
}
