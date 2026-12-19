//! Isolated live activation over the real admin HTTP surface.
//!
//! Starts the actual `run_admin_server` on loopback with a temp state file and
//! the `native` route source, then drives `/deploy/routes` and
//! `/deploy/routes/drain` over HTTP. No production ingress, no TLS listener, no
//! Fab: exactly the native activation seam.
//!
//! Proves, end to end over HTTP:
//!   1. a declarative manifest compiles to a validated RouteSet and activates;
//!   2. a live edit advances the generation (CAS);
//!   3. bad readiness is refused and leaves the last-known-good generation;
//!   4. withdrawal + drain succeeds for the retired endpoint;
//!   5. a restart reconstructs the accepted generation from durable state;
//!   6. rollback re-applies prior content under a monotonic generation.

use std::net::TcpListener as StdTcpListener;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use palisade::admin::run_admin_server;
use palisade::config_manager::ConfigManager;
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::task::JoinHandle;

const TOKEN: &str = "isolated-live-activation-token";
const SOURCE: &str = "native";

#[derive(Deserialize)]
struct Manifest {
    schema: String,
    routes: Vec<ManifestRoute>,
}

#[derive(Deserialize)]
struct ManifestRoute {
    source: String,
    source_name: String,
    route_host: String,
    domain: String,
    path: String,
    readiness_path: Option<String>,
    readiness_expect: Option<u16>,
}

fn temp_dir(name: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "palisade-live-{name}-{}-{}",
        std::process::id(),
        time::OffsetDateTime::now_utc().unix_timestamp_nanos()
    ));
    std::fs::create_dir_all(&path).unwrap();
    path
}

fn free_port() -> u16 {
    StdTcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn write_config(dir: &Path) {
    std::fs::write(dir.join("config.toml"), "listen_addr = '127.0.0.1:0'\n").unwrap();
}

fn set_receiver_env(dir: &Path) {
    // SAFETY: this integration binary has one test, so no concurrent reader.
    std::env::set_var("PALISADE_ROUTE_BEARER_TOKEN", TOKEN);
    std::env::set_var("PALISADE_ROUTE_STATE_PATH", dir.join("routes.json"));
    std::env::set_var("PALISADE_ROUTE_SOURCE_NAME", SOURCE);
}

fn spawn_admin(dir: &Path, port: u16) -> JoinHandle<()> {
    let manager = Arc::new(ConfigManager::new(
        dir.join("config.toml").to_str().unwrap(),
    ));
    let addr = format!("127.0.0.1:{port}");
    tokio::spawn(async move {
        let _ = run_admin_server(manager, &addr).await;
    })
}

async fn wait_ready(base: &str) {
    let client = reqwest::Client::new();
    for _ in 0..100 {
        if let Ok(response) = client.get(format!("{base}/health")).send().await {
            if response.status().is_success() {
                return;
            }
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("admin server did not become ready at {base}");
}

/// A minimal origin that answers one HTTP request per connection and closes.
/// It can also answer a fixed status, used to make readiness fail deterministically.
async fn origin(status: u16) -> (String, JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let mut request = Vec::new();
            let mut byte = [0u8; 1];
            while stream.read(&mut byte).await.unwrap_or(0) == 1 {
                request.push(byte[0]);
                if request.ends_with(b"\r\n\r\n") {
                    break;
                }
                if request.len() > 16 * 1024 {
                    return;
                }
            }
            let response = format!(
                "HTTP/1.1 {status} Fixture\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            let _ = stream.write_all(response.as_bytes()).await;
            let _ = stream.shutdown().await;
        }
    });
    (addr, task)
}

fn manifest() -> Manifest {
    toml::from_str(include_str!("fixtures/ingress-live.soil.toml")).expect("parse manifest")
}

/// Compile the declarative manifest to the wire RouteSet the receiver accepts.
fn route_set(generation: u64, addr: &str) -> Value {
    let manifest = manifest();
    assert_eq!(manifest.schema, "mycelium.ingress.v1");
    let route = manifest.routes.into_iter().next().expect("one route");
    assert_eq!(route.source, SOURCE);
    let mut readiness = Value::Null;
    if let Some(path) = route.readiness_path {
        readiness = json!({
            "path": path,
            "expectedStatus": route.readiness_expect.unwrap_or(200),
        });
    }
    json!({
        "source": route.source,
        "sourceName": route.source_name,
        "routeHost": route.route_host,
        "generation": generation,
        "routes": [{
            "sourceName": route.source_name,
            "routeHost": route.route_host,
            "vm": "fixture-vm",
            "serviceId": "fixture-service",
            "serviceName": "http",
            "domain": route.domain,
            "path": route.path,
            "addr": addr,
            "useTls": false,
            "readiness": readiness,
        }]
    })
}

fn withdrawn(generation: u64) -> Value {
    let mut set = route_set(generation, "127.0.0.1:9");
    set["routes"] = json!([]);
    set
}

async fn publish(base: &str, body: &Value) -> (u16, Value) {
    let response = reqwest::Client::new()
        .put(format!("{base}/deploy/routes"))
        .bearer_auth(TOKEN)
        .json(body)
        .send()
        .await
        .expect("publish request");
    let status = response.status().as_u16();
    let value = response.json::<Value>().await.unwrap_or(Value::Null);
    (status, value)
}

async fn drain(base: &str, generation: u64, addr: &str) -> u16 {
    let response = reqwest::Client::new()
        .post(format!("{base}/deploy/routes/drain"))
        .bearer_auth(TOKEN)
        .json(&json!({
            "sourceName": SOURCE,
            "generation": generation,
            "addr": addr,
        }))
        .send()
        .await
        .expect("drain request");
    response.status().as_u16()
}

/// The declarative manifest compiled by the native runtime must equal the
/// live-image output byte-for-byte in meaning. `ingress-live.generated.json` is
/// the exact `(json-encode ...)` result from
/// `tests/fixtures/soil-image` evaluated by `loamd image eval`, so the Soil
/// manifest, the Loam live image and this activation path cannot drift.
#[test]
fn manifest_matches_the_loam_live_image_output() {
    let golden: Value =
        serde_json::from_str(include_str!("fixtures/ingress-live.generated.json")).unwrap();
    assert_eq!(route_set(1, "127.0.0.1:9999"), golden);
}

#[tokio::test]
async fn live_edit_cas_readiness_drain_restart_and_rollback_over_http() {
    let dir = temp_dir("edit");
    write_config(&dir);
    set_receiver_env(&dir);

    let (good, _good_task) = origin(204).await;
    let (good2, _good2_task) = origin(204).await;
    let (bad, _bad_task) = origin(502).await;

    let port = free_port();
    let base = format!("http://127.0.0.1:{port}");
    let server = spawn_admin(&dir, port);
    wait_ready(&base).await;

    // 1. Activate generation 1.
    let (status, body) = publish(&base, &route_set(1, &good)).await;
    assert_eq!(status, 200, "gen1: {body}");
    assert_eq!(body["applied"], true);

    // 2. A live edit advances the generation; readiness passes for the new origin.
    let (status, body) = publish(&base, &route_set(2, &good2)).await;
    assert_eq!(status, 200, "gen2: {body}");
    assert_eq!(body["generation"], 2);

    // 3. A bad candidate (502 where 204 is required) is refused and the accepted
    //    generation is untouched: replaying gen2 is idempotent.
    let (status, body) = publish(&base, &route_set(3, &bad)).await;
    assert_eq!(status, 503, "bad readiness must be refused: {body}");
    let (status, body) = publish(&base, &route_set(2, &good2)).await;
    assert_eq!(status, 200, "last-known-good replay: {body}");
    assert_eq!(body["generation"], 2);

    // 4. Withdraw the route at generation 4 and drain the retired endpoint.
    let (status, body) = publish(&base, &withdrawn(4)).await;
    assert_eq!(status, 200, "withdraw: {body}");
    assert_eq!(drain(&base, 4, &good2).await, 200, "drain retired endpoint");

    // 5. Restart: abort the server and start a fresh one on the same state file.
    server.abort();
    let _ = server.await;
    let port2 = free_port();
    let base2 = format!("http://127.0.0.1:{port2}");
    let server = spawn_admin(&dir, port2);
    wait_ready(&base2).await;

    // Durable: the accepted generation 4 (empty) is reconstructed and replays.
    let (status, body) = publish(&base2, &withdrawn(4)).await;
    assert_eq!(status, 200, "durable restart replay: {body}");
    assert_eq!(body["generation"], 4);

    // 6. Roll back to the generation-1 content under a monotonic generation.
    let (status, body) = publish(&base2, &route_set(5, &good)).await;
    assert_eq!(status, 200, "rollback: {body}");
    assert_eq!(body["generation"], 5);
    // Replaying gen5 proves the rollback content is the accepted generation.
    let (status, body) = publish(&base2, &route_set(5, &good)).await;
    assert_eq!(status, 200, "rollback replay: {body}");
    assert_eq!(body["generation"], 5);

    server.abort();
    let _ = server.await;
    std::fs::remove_dir_all(dir).ok();
}
