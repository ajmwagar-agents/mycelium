use crate::auth::AuthConfig;
use crate::config::{AdminConfig, PalisadeConfig, Server};
use crate::config_manager::ConfigManager;
use crate::route_receiver::RouteReceiver;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{header, service::service_fn, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use serde_json::{json, Value};
use std::convert::Infallible;
use std::sync::Arc;
use subtle::ConstantTimeEq;
use tokio::net::TcpListener;

type BoxBody = http_body_util::combinators::BoxBody<Bytes, hyper::Error>;

fn json_response(status: StatusCode, body: String) -> Response<BoxBody> {
    Response::builder()
        .status(status)
        .header("Content-Type", "application/json")
        .body(
            Full::new(Bytes::from(body))
                .map_err(|never| match never {})
                .boxed(),
        )
        .unwrap()
}

fn plain_response(status: StatusCode, body: String) -> Response<BoxBody> {
    Response::builder()
        .status(status)
        .header("Content-Type", "text/plain")
        .body(
            Full::new(Bytes::from(body))
                .map_err(|never| match never {})
                .boxed(),
        )
        .unwrap()
}

async fn admin_handler(
    req: Request<hyper::body::Incoming>,
    config_manager: Arc<ConfigManager>,
    route_receiver: Option<RouteReceiver>,
) -> Result<Response<BoxBody>, Infallible> {
    let method = req.method();
    let path = req.uri().path();
    let cfg = config_manager.load();

    if path != "/health" {
        if let Some(response) = admin_auth_response(&req, &cfg.admin) {
            return Ok(response);
        }
    }

    if crate::route_receiver::is_receiver_path(path) {
        return match route_receiver {
            Some(receiver) => receiver.handle(req).await,
            None => Ok(json_response(
                StatusCode::SERVICE_UNAVAILABLE,
                r#"{"error":"route receiver is not configured"}"#.into(),
            )),
        };
    }

    match (method, path) {
        (&hyper::Method::GET, "/health") => Ok(json_response(
            StatusCode::OK,
            r#"{"status":"ok"}"#.to_string(),
        )),

        (&hyper::Method::GET, "/admin/capabilities") => Ok(json_response(
            StatusCode::OK,
            json!(admin_capabilities(&cfg)).to_string(),
        )),

        (&hyper::Method::GET, "/config/summary") => Ok(json_response(
            StatusCode::OK,
            json!(config_summary(&cfg, config_manager.path())).to_string(),
        )),

        // A rollout converges on this: two ingresses reporting one revision are
        // running one policy, whatever order their files were written in.
        (&hyper::Method::GET, "/config/revision") => Ok(json_response(
            StatusCode::OK,
            json!({
                "revision": config_manager.revision(),
                "generation": config_manager.generation(),
                "path": config_manager.path(),
            })
            .to_string(),
        )),

        (&hyper::Method::GET, "/config") => {
            if !cfg.admin.allow_raw_config {
                return Ok(json_response(
                    StatusCode::FORBIDDEN,
                    json!({
                        "error": "raw config reads are disabled",
                        "hint": "use /config/summary or set admin.allow_raw_config = true"
                    })
                    .to_string(),
                ));
            }

            match toml::to_string_pretty(&*cfg) {
                Ok(toml_str) => Ok(plain_response(StatusCode::OK, toml_str)),
                Err(e) => Ok(json_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!(r#"{{"error":"Failed to serialize config: {}"}}"#, e),
                )),
            }
        }

        (&hyper::Method::POST, "/reload") => {
            if let Some(response) = mutation_disabled_response(&cfg.admin, "/reload") {
                return Ok(response);
            }

            match config_manager.reload() {
                Ok(_) => match route_receiver
                    .as_ref()
                    .map(RouteReceiver::reconcile)
                    .transpose()
                {
                    Ok(_) => Ok(json_response(
                        StatusCode::OK,
                        r#"{"status":"ok","message":"Config reloaded"}"#.to_string(),
                    )),
                    Err(e) => Ok(json_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        format!(r#"{{"error":"{}"}}"#, e),
                    )),
                },
                Err(e) => Ok(json_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!(r#"{{"error":"{}"}}"#, e),
                )),
            }
        }

        (&hyper::Method::GET, "/dns/hosts") => match cfg.internal_dns_hosts() {
            Some(hosts) => Ok(plain_response(StatusCode::OK, hosts)),
            None => Ok(json_response(
                StatusCode::NOT_FOUND,
                r#"{"error":"Internal DNS is not configured or is disabled"}"#.to_string(),
            )),
        },

        (&hyper::Method::POST, "/dns/apply") => {
            if let Some(response) = mutation_disabled_response(&cfg.admin, "/dns/apply") {
                return Ok(response);
            }

            if cfg.internal_dns_hosts().is_none() {
                return Ok(json_response(
                    StatusCode::NOT_FOUND,
                    r#"{"error":"Internal DNS is not configured or is disabled"}"#.to_string(),
                ));
            }

            let wrote = match cfg.write_internal_dns_hosts() {
                Ok(path) => path,
                Err(e) => {
                    return Ok(json_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        json!({"error": format!("Failed to write internal DNS hosts: {e}")})
                            .to_string(),
                    ));
                }
            };
            let reloaded = match cfg.reload_internal_dns() {
                Ok(reloaded) => reloaded,
                Err(e) => {
                    return Ok(json_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        json!({"error": format!("Failed to reload internal DNS: {e}")}).to_string(),
                    ));
                }
            };

            Ok(json_response(
                StatusCode::OK,
                json!({
                    "status": "ok",
                    "written_path": wrote.map(|path| path.display().to_string()),
                    "reloaded": reloaded,
                })
                .to_string(),
            ))
        }

        (&hyper::Method::GET, "/dns/cloudflare/desired") => {
            match cfg.cloudflare_desired_records() {
                Some(records) => Ok(json_response(StatusCode::OK, json!(records).to_string())),
                None => Ok(json_response(
                    StatusCode::NOT_FOUND,
                    r#"{"error":"Cloudflare DNS is not configured or is disabled"}"#.to_string(),
                )),
            }
        }

        (&hyper::Method::POST, "/dns/cloudflare/sync") => {
            if let Some(response) = mutation_disabled_response(&cfg.admin, "/dns/cloudflare/sync") {
                return Ok(response);
            }

            match cfg.sync_cloudflare_dns().await {
                Ok(report) => Ok(json_response(StatusCode::OK, json!(report).to_string())),
                Err(e) => Ok(json_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    json!({"error": e.to_string()}).to_string(),
                )),
            }
        }

        (&hyper::Method::GET, "/docker/routes") => match cfg.docker_route_proposals() {
            Ok(Some(routes)) => Ok(json_response(StatusCode::OK, json!(routes).to_string())),
            Ok(None) => Ok(json_response(
                StatusCode::NOT_FOUND,
                r#"{"error":"Docker discovery is not configured or is disabled"}"#.to_string(),
            )),
            Err(e) => Ok(json_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({"error": e.to_string()}).to_string(),
            )),
        },

        (&hyper::Method::PUT, "/config") => {
            if !cfg.admin.allow_config_write {
                return Ok(json_response(
                    StatusCode::FORBIDDEN,
                    json!({
                        "error": "raw config writes are disabled",
                        "hint": "set admin.allow_config_write = true for full TOML replacement"
                    })
                    .to_string(),
                ));
            }
            if let Some(response) = mutation_disabled_response(&cfg.admin, "/config") {
                return Ok(response);
            }

            let body_bytes = match req.collect().await {
                Ok(collected) => collected.to_bytes(),
                Err(e) => {
                    return Ok(json_response(
                        StatusCode::BAD_REQUEST,
                        format!(r#"{{"error":"Failed to read body: {}"}}"#, e),
                    ));
                }
            };
            let body_str = match String::from_utf8(body_bytes.to_vec()) {
                Ok(s) => s,
                Err(_) => {
                    return Ok(json_response(
                        StatusCode::BAD_REQUEST,
                        r#"{"error":"Body is not valid UTF-8"}"#.to_string(),
                    ));
                }
            };
            match config_manager.update_from_str(&body_str) {
                Ok(_) => {
                    // Write the updated config to disk so it persists
                    match config_manager.write_to_disk().and_then(|_| {
                        route_receiver
                            .as_ref()
                            .map(RouteReceiver::reconcile)
                            .transpose()
                            .map(|_| ())
                    }) {
                        Ok(()) => Ok(json_response(
                            StatusCode::OK,
                            r#"{"status":"ok","message":"Config updated and persisted"}"#
                                .to_string(),
                        )),
                        Err(e) => Ok(json_response(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            format!(r#"{{"error":"{}"}}"#, e),
                        )),
                    }
                }
                Err(e) => Ok(json_response(
                    StatusCode::BAD_REQUEST,
                    format!(r#"{{"error":"{}"}}"#, e),
                )),
            }
        }

        _ => Ok(json_response(
            StatusCode::NOT_FOUND,
            r#"{"error":"Not found"}"#.to_string(),
        )),
    }
}

fn admin_auth_response(
    req: &Request<hyper::body::Incoming>,
    admin: &AdminConfig,
) -> Option<Response<BoxBody>> {
    let token_env = admin
        .bearer_token_env
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())?;

    let expected = match std::env::var(token_env) {
        Ok(value) if !value.is_empty() => value,
        _ => {
            return Some(json_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({"error": format!("{token_env} is not set")}).to_string(),
            ));
        }
    };

    let Some(actual) = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
    else {
        return Some(
            Response::builder()
                .status(StatusCode::UNAUTHORIZED)
                .header("Content-Type", "application/json")
                .header("WWW-Authenticate", "Bearer")
                .body(
                    Full::new(Bytes::from(r#"{"error":"missing admin bearer token"}"#))
                        .map_err(|never| match never {})
                        .boxed(),
                )
                .unwrap(),
        );
    };

    if actual.as_bytes().ct_eq(expected.as_bytes()).unwrap_u8() != 1 {
        return Some(json_response(
            StatusCode::FORBIDDEN,
            r#"{"error":"invalid admin bearer token"}"#.to_string(),
        ));
    }

    None
}

fn mutation_disabled_response(admin: &AdminConfig, endpoint: &str) -> Option<Response<BoxBody>> {
    if admin.allow_mutation {
        return None;
    }

    Some(json_response(
        StatusCode::FORBIDDEN,
        json!({
            "error": "admin mutations are disabled",
            "endpoint": endpoint,
            "hint": "set admin.allow_mutation = true"
        })
        .to_string(),
    ))
}

fn admin_capabilities(cfg: &PalisadeConfig) -> Value {
    json!({
        "features": {
            "mcp_failover": cfg.features.mcp_failover,
            "mycelium_service_discovery": cfg.features.mycelium_service_discovery,
            "mycelium_bin": cfg.features.mycelium_bin.display().to_string(),
            "mycelium_service_refresh_secs": cfg.features.mycelium_service_refresh_secs,
        },
        "admin": {
            "listen_addr": cfg.admin.listen_addr,
            "bearer_token_env": cfg.admin.bearer_token_env,
            "auth_configured": cfg.admin.bearer_token_env.as_deref()
                .map(|env| std::env::var(env).map(|value| !value.is_empty()).unwrap_or(false))
                .unwrap_or(false),
            "allow_mutation": cfg.admin.allow_mutation,
            "allow_raw_config": cfg.admin.allow_raw_config,
            "allow_config_write": cfg.admin.allow_config_write,
        },
        "endpoints": [
            {"method": "GET", "path": "/health", "mutation": false, "secret_bearing": false},
            {"method": "GET", "path": "/admin/capabilities", "mutation": false, "secret_bearing": false},
            {"method": "GET", "path": "/config/summary", "mutation": false, "secret_bearing": false},
            {"method": "GET", "path": "/config/revision", "mutation": false, "secret_bearing": false},
            {"method": "GET", "path": "/config", "mutation": false, "secret_bearing": true, "enabled": cfg.admin.allow_raw_config},
            {"method": "PUT", "path": "/config", "mutation": true, "secret_bearing": true, "enabled": cfg.admin.allow_config_write && cfg.admin.allow_mutation},
            {"method": "POST", "path": "/reload", "mutation": true, "secret_bearing": false, "enabled": cfg.admin.allow_mutation},
            {"method": "GET", "path": "/dns/hosts", "mutation": false, "secret_bearing": false, "enabled": cfg.dns.as_ref().map(|dns| dns.enabled).unwrap_or(false)},
            {"method": "POST", "path": "/dns/apply", "mutation": true, "secret_bearing": false, "enabled": cfg.admin.allow_mutation && cfg.dns.as_ref().map(|dns| dns.enabled).unwrap_or(false)},
            {"method": "GET", "path": "/dns/cloudflare/desired", "mutation": false, "secret_bearing": false, "enabled": cfg.cloudflare_desired_records().is_some()},
            {"method": "POST", "path": "/dns/cloudflare/sync", "mutation": true, "secret_bearing": false, "enabled": cfg.admin.allow_mutation && cfg.cloudflare_desired_records().is_some()},
            {"method": "GET", "path": "/docker/routes", "mutation": false, "secret_bearing": false, "enabled": cfg.docker.as_ref().map(|docker| docker.enabled).unwrap_or(false)},
        ]
    })
}

fn config_summary(cfg: &PalisadeConfig, config_path: &str) -> Value {
    json!({
        "config_path": config_path,
        "features": cfg.features,
        "servers": summarized_servers(cfg),
        "dns": cfg.dns.as_ref().map(|dns| json!({
            "enabled": dns.enabled,
            "palisade_addr": dns.palisade_addr,
            "include_server_domains": dns.include_server_domains,
            "output_path": dns.output_path,
            "record_count": dns.records.len(),
            "reload_command_configured": !dns.reload_command.is_empty(),
            "cloudflare": dns.cloudflare.as_ref().map(|cloudflare| json!({
                "enabled": cloudflare.enabled,
                "zone_id_configured": !cloudflare.zone_id.is_empty(),
                "api_token_env": cloudflare.api_token_env,
                "target": cloudflare.target,
                "type": cloudflare.record_type,
                "proxied": cloudflare.proxied,
                "ttl": cloudflare.ttl,
                "include_server_domains": cloudflare.include_server_domains,
                "record_count": cloudflare.records.len(),
            })),
        })),
        "docker": cfg.docker.as_ref().map(|docker| json!({
            "enabled": docker.enabled,
            "default_host": docker.default_host,
            "label_prefix": docker.label_prefix,
            "command": docker.command,
            "inspect_command": docker.inspect_command,
        })),
    })
}

fn summarized_servers(cfg: &PalisadeConfig) -> Vec<Value> {
    let mut servers: Vec<_> = cfg
        .server
        .iter()
        .map(|(name, server)| summarized_server(name, server))
        .collect();
    servers.sort_by(|a, b| {
        let left = a.get("name").and_then(Value::as_str).unwrap_or_default();
        let right = b.get("name").and_then(Value::as_str).unwrap_or_default();
        left.cmp(right)
    });
    servers
}

fn summarized_server(name: &str, server: &Server) -> Value {
    json!({
        "name": name,
        "domain": server.domain,
        "locations": server.location.iter().map(|location| json!({
            "path": location.path.as_deref().unwrap_or("/"),
            "dest_path": location.dest_path,
            "addr": location.addr,
            "use_tls": location.use_tls,
            "tls_domain_override": location.tls_domain_override,
            "auth": location.auth.as_ref().map(auth_kind),
        })).collect::<Vec<_>>()
    })
}

fn auth_kind(auth: &AuthConfig) -> &'static str {
    match auth {
        AuthConfig::Basic(_) => "basic",
        AuthConfig::Vouch(_) => "vouch",
        AuthConfig::Mtls(_) => "mtls",
    }
}

pub async fn run_admin_server(
    config_manager: Arc<ConfigManager>,
    addr: &str,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let listener = TcpListener::bind(addr).await?;
    let route_receiver = match std::env::var("PALISADE_ROUTE_BEARER_TOKEN") {
        Ok(token) => Some(
            RouteReceiver::new(
                config_manager.clone(),
                std::env::var("PALISADE_ROUTE_STATE_PATH")
                    .unwrap_or_else(|_| "/var/lib/palisade/routes.json".into()),
                token,
                std::env::var("PALISADE_ROUTE_SOURCE_NAME").unwrap_or_else(|_| "fab-deploy".into()),
            )
            .map_err(std::io::Error::other)?,
        ),
        Err(_) => None,
    };
    tracing::info!("Admin API listening on http://{}", addr);

    loop {
        let (stream, _) = listener.accept().await?;
        let cm = config_manager.clone();
        let route_receiver = route_receiver.clone();

        tokio::task::spawn(async move {
            let service = service_fn(move |req: Request<hyper::body::Incoming>| {
                let cm = cm.clone();
                let route_receiver = route_receiver.clone();
                async move { admin_handler(req, cm, route_receiver).await }
            });

            if let Err(err) =
                hyper_util::server::conn::auto::Builder::new(hyper_util::rt::TokioExecutor::new())
                    .serve_connection_with_upgrades(TokioIo::new(stream), service)
                    .await
            {
                tracing::error!("Admin connection error: {:?}", err);
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::PalisadeConfig;

    #[test]
    fn config_summary_omits_secret_bearing_config_fields() {
        let cfg: PalisadeConfig = toml::from_str(
            r#"
            [server.heimdall]
            domain = "heimdall.fpl.dev"

            [[server.heimdall.location]]
            path = "/"
            addr = "127.0.0.1:3000"
            use_tls = false
            "#,
        )
        .unwrap();

        let summary = config_summary(&cfg, "./config.toml").to_string();

        assert!(summary.contains("heimdall.fpl.dev"));
        assert!(!summary.contains("server_key"));
        assert!(!summary.contains("client_secret"));
    }

    #[test]
    fn admin_defaults_do_not_enable_mutation_or_raw_config() {
        let cfg = PalisadeConfig::default();
        let capabilities = admin_capabilities(&cfg);

        assert_eq!(
            capabilities["admin"]["listen_addr"],
            Value::String("127.0.0.1:9443".to_string())
        );
        assert_eq!(capabilities["admin"]["allow_mutation"], Value::Bool(false));
        assert_eq!(
            capabilities["admin"]["allow_raw_config"],
            Value::Bool(false)
        );
        assert_eq!(
            capabilities["admin"]["allow_config_write"],
            Value::Bool(false)
        );
    }
}
