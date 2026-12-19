use crate::auth::{AuthDecision, VouchIdentity};
use crate::logging::{log_access, AccessEvent};
use crate::metrics::register_metrics;
use crate::metrics_server::run_metrics_server;

use crate::certs::{server_config, thyra_config};
use crate::config::PalisadeConfig;
use crate::config::ThyraMode;
use crate::failover;
use crate::oidc::{is_authed, should_bypass_auth};
use crate::origin::{self, CertificateFingerprint, DirectClient, RequestOrigin};
use arc_swap::ArcSwap;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use hyper::body::{Body, Incoming};
use hyper::header::{
    HeaderName, CONNECTION, CONTENT_LENGTH, CONTENT_TYPE, HOST, LOCATION, UPGRADE, WWW_AUTHENTICATE,
};
use hyper::{http::HeaderValue, service::service_fn};
use hyper::{Request, Response, StatusCode};

use bytes::Bytes;
use hmac::{Hmac, Mac};
use http_body_util::{BodyExt, Full};
use rustls::pki_types::{PrivateKeyDer, ServerName};
use serde_json::{json, Value};
use sha2::Sha256;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::TlsConnector;
use tracing::info;

use hyper_util::rt::{TokioExecutor, TokioIo};

type HmacSha256 = Hmac<Sha256>;
const ACTOR_HEADER: &str = "x-fpl-actor";
const ACTOR_SIGNATURE_HEADER: &str = "x-fpl-actor-signature";
const INGRESS_SECRET_HEADER: &str = "x-fpl-ingress-secret";
const ACTOR_TTL_SECS: u64 = 300;

/// The listen-side TLS policy as one value, so a reload can rebuild it whole:
/// certificates, trust anchors and the verifier all move together.
fn acceptor_for(
    config: &PalisadeConfig,
) -> Result<TlsAcceptor, Box<dyn std::error::Error + Send + Sync>> {
    let (resolver, root_store) = config.get_cert_resolver_and_root_store()?;
    let mut server_config = server_config(resolver, root_store)?;
    server_config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec(), b"http/1.0".to_vec()];
    Ok(TlsAcceptor::from(Arc::new(server_config)))
}

fn thyra_acceptor(
    config: &PalisadeConfig,
) -> Result<TlsAcceptor, Box<dyn std::error::Error + Send + Sync>> {
    let (resolver, root_store) = config.get_cert_resolver_and_root_store()?;
    let mut server_config = thyra_config(resolver, root_store)?;
    server_config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec(), b"http/1.0".to_vec()];
    Ok(TlsAcceptor::from(Arc::new(server_config)))
}

pub async fn thyra(
    config_manager: crate::config_manager::ConfigManager,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let proxy_config = config_manager.load();

    let thyra = proxy_config
        .thyra
        .as_ref()
        .expect("Please add a [thyra] section to your config.")
        .clone();

    let (_, arc_root_store) = proxy_config.get_cert_resolver_and_root_store()?;

    let tls_acceptor = Arc::new(ArcSwap::from_pointee(thyra_acceptor(&proxy_config)?));
    let mut config_changed = config_manager.subscribe();

    let (ica_key, mut ica_certs) = thyra.get_certs_and_keys()?;

    let (client_cert, client_key) =
        thyra.generate_mtls_cert(ica_certs.first().unwrap(), &ica_key)?;

    let cert = client_cert.der().clone();
    // The certificate this thyra presents to palisade is the only identity an
    // edge session can name: the caller behind the connector is Cloudflare's,
    // not ours.
    let node_fingerprint = CertificateFingerprint::from_cert(&cert);
    let key = client_key.serialize_der();
    let pk = PrivateKeyDer::try_from(key)?;

    ica_certs.push(cert);
    ica_certs.reverse();

    let client_config = rustls::ClientConfig::builder()
        .with_root_certificates(arc_root_store)
        .with_client_auth_cert(ica_certs, pk)?;
    //
    let connector = TlsConnector::from(Arc::new(client_config));

    // An edge thyra faces the tunnel connector on this host, so it binds
    // loopback by default. A lan thyra faces browsers, so it keeps the public
    // listener address. An explicit `listen_addr` always wins.
    let in_addr: SocketAddr = match (thyra.listen_addr.as_deref(), thyra.mode) {
        (Some(addr), _) => addr.parse()?,
        (None, ThyraMode::Edge) => "127.0.0.1:8443".parse()?,
        (None, ThyraMode::Lan) => proxy_config.listen_addr(),
    };
    let out_addr = thyra.palisade_addr.parse::<SocketAddr>()?;

    let listener = TcpListener::bind(in_addr).await?;

    info!("Listening on https://{}", in_addr);

    loop {
        let (stream, _) = tokio::select! {
            changed = config_changed.changed() => {
                if changed.is_ok() {
                    let config = config_manager.load();
                    match thyra_acceptor(&config) {
                        Ok(next) => {
                            tls_acceptor.store(Arc::new(next));
                            tracing::info!(
                                generation = config_manager.generation(),
                                revision = %config_manager.revision(),
                                "thyra listener reloaded"
                            );
                        }
                        Err(error) => tracing::error!(
                            %error,
                            "reload refused; keeping the current certificates and policy"
                        ),
                    }
                }
                continue;
            }
            accepted = listener.accept() => accepted?,
        };
        let tls_acceptor = tls_acceptor.load_full();
        let tls_connector = connector.clone();
        let thyra_cfg = thyra.clone();
        let thyra_mode = thyra.mode;
        let node_fingerprint = node_fingerprint.clone();

        tokio::task::spawn(async move {
            let peer_ip = stream
                .peer_addr()
                .map(|p| p.to_string())
                .unwrap_or_else(|_| "unknown".to_string());
            let tls_stream = match tls_acceptor.accept(stream).await {
                Ok(tls_stream) => tls_stream,
                Err(err) => {
                    tracing::error!(
                        "Failed to perform tls handshake: {err:#} {peer}",
                        peer = peer_ip.as_str()
                    );
                    return;
                }
            };

            let origin = match thyra_mode {
                ThyraMode::Edge => RequestOrigin::tunnel(Some(node_fingerprint.clone())),
                ThyraMode::Lan => origin::peer_fingerprint(tls_stream.get_ref().1)
                    .map(RequestOrigin::thyra_mtls)
                    .unwrap_or_else(RequestOrigin::thyra_anonymous),
            };
            let origin = Arc::new(origin);
            let service_origin = origin.clone();
            let thyra_cfg = Arc::new(thyra_cfg.clone());
            let connector = tls_connector.clone();

            let service = service_fn(move |mut req| {
                let origin = service_origin.clone();
                let connector = connector.clone();
                let thyra_cfg = thyra_cfg.clone();
                let peer_ip = peer_ip.clone();

                async move {
                    let start = Instant::now();
                    let method = req.method().to_string();
                    let req_host = req
                        .uri()
                        .host()
                        .map(|h| h.to_string())
                        .or_else(|| {
                            req.headers()
                                .get(HOST)
                                .and_then(|v| v.to_str().ok())
                                .map(|h| h.split(':').next().unwrap_or(h).to_string())
                        })
                        .expect("request has no host in URI or Host header");
                    let path = req
                        .uri()
                        .path_and_query()
                        .map(|x| x.as_str().to_string())
                        .unwrap_or_else(|| "/".to_string());
                    let forwarded_for = req
                        .headers()
                        .get(X_FORWARDED_FOR)
                        .and_then(|value| value.to_str().ok())
                        .unwrap_or("")
                        .to_string();
                    let has_forwarded = !forwarded_for.trim().is_empty();
                    if !has_forwarded {
                        crate::metrics::record_direct_access("thyra");
                    }
                    let log_message = if has_forwarded {
                        "access".to_string()
                    } else {
                        "access (direct)".to_string()
                    };
                    let origin_label = origin.metric_label().to_string();

                    let uri_string = format!("https://{}{}", out_addr, path);
                    let dest_uri: hyper::Uri = uri_string.parse().unwrap();

                    if !is_authed(&req)
                        && !should_bypass_auth(
                            &uri_string,
                            &thyra_cfg.oidc.issuer,
                            &thyra_cfg.oidc.passthrough_endpoints,
                        )
                    {
                        // Redirect to authorize if needed.
                    }

                    tracing::debug!("Thyra forwarding to {:?}", dest_uri);

                    let host = dest_uri.host().expect("uri has no host").to_string();
                    let port = dest_uri.port_u16().unwrap_or(80);
                    let addr = format!("{}:{}", host, port);

                    origin::apply_origin_headers(req.headers_mut(), &origin);
                    insert_headers(&mut req, &req_host);

                    let make_error = |status: hyper::StatusCode, msg: &'static [u8]| {
                        let body = Full::new(Bytes::from_static(msg))
                            .map_err(|never| match never {})
                            .boxed();
                        hyper::Response::builder()
                            .status(status)
                            .body(body)
                            .unwrap()
                    };

                    // Helper to connect + TLS to Palisade upstream
                    macro_rules! thyra_tls_connect {
                        ($addr:expr, $req_host:expr, $connector:expr) => {{
                            let client_stream = match crate::backend_activity::connect(&$addr).await
                            {
                                Ok(stream) => stream,
                                Err(err) => {
                                    tracing::error!("Thyra upstream connect error: {:?}", err);
                                    let status = hyper::StatusCode::BAD_GATEWAY;
                                    let duration = start.elapsed();
                                    log_access(AccessEvent {
                                        origin: origin_label.clone(),
                                        method: method.clone(),
                                        host: $req_host.clone(),
                                        path: path.clone(),
                                        status: status.as_u16(),
                                        duration,
                                        forwarded_for: forwarded_for.clone(),
                                        peer_ip: peer_ip.clone(),
                                        message: log_message.clone(),
                                    });
                                    return Ok::<_, hyper::Error>(make_error(
                                        status,
                                        b"502 Bad Gateway: upstream unreachable",
                                    ));
                                }
                            };

                            let domain = match ServerName::try_from($req_host.as_str()) {
                                Ok(domain) => domain.to_owned(),
                                Err(err) => {
                                    tracing::error!("Invalid upstream domain: {:?}", err);
                                    let status = hyper::StatusCode::BAD_REQUEST;
                                    let duration = start.elapsed();
                                    log_access(AccessEvent {
                                        origin: origin_label.clone(),
                                        method: method.clone(),
                                        host: $req_host.clone(),
                                        path: path.clone(),
                                        status: status.as_u16(),
                                        duration,
                                        forwarded_for: forwarded_for.clone(),
                                        peer_ip: peer_ip.clone(),
                                        message: log_message.clone(),
                                    });
                                    return Ok::<_, hyper::Error>(make_error(
                                        status,
                                        b"400 Bad Request: invalid upstream host",
                                    ));
                                }
                            };

                            match $connector.connect(domain, client_stream).await {
                                Ok(stream) => TokioIo::new(stream),
                                Err(err) => {
                                    tracing::error!("Thyra TLS connect error: {:?}", err);
                                    let status = hyper::StatusCode::BAD_GATEWAY;
                                    let duration = start.elapsed();
                                    log_access(AccessEvent {
                                        origin: origin_label.clone(),
                                        method: method.clone(),
                                        host: $req_host.clone(),
                                        path: path.clone(),
                                        status: status.as_u16(),
                                        duration,
                                        forwarded_for: forwarded_for.clone(),
                                        peer_ip: peer_ip.clone(),
                                        message: log_message.clone(),
                                    });
                                    return Ok::<_, hyper::Error>(make_error(
                                        status,
                                        b"502 Bad Gateway: TLS failure to upstream",
                                    ));
                                }
                            }
                        }};
                    }

                    // --- Thyra h2 Extended CONNECT WebSocket (RFC 8441) ---
                    if is_h2_extended_connect_ws(&req) {
                        let client_upgrade = hyper::upgrade::on(&mut req);
                        let io = thyra_tls_connect!(addr, req_host, connector);

                        match h2_ws_relay(req, client_upgrade, io).await {
                            Ok(response) => {
                                let status = response.status().as_u16();
                                let duration = start.elapsed();
                                let suffix = if status == 200 {
                                    "h2 ws connect"
                                } else {
                                    "h2 ws rejected"
                                };
                                log_access(AccessEvent {
                                    origin: origin_label.clone(),
                                    method: method.clone(),
                                    host: req_host.clone(),
                                    path: path.clone(),
                                    status,
                                    duration,
                                    forwarded_for: forwarded_for.clone(),
                                    peer_ip: peer_ip.clone(),
                                    message: format!("{} ({})", log_message, suffix),
                                });
                                return Ok::<_, hyper::Error>(response);
                            }
                            Err(err) => {
                                tracing::error!("Thyra h2 WS relay error: {:?}", err);
                                let status = hyper::StatusCode::BAD_GATEWAY;
                                let duration = start.elapsed();
                                log_access(AccessEvent {
                                    origin: origin_label.clone(),
                                    method: method.clone(),
                                    host: req_host.clone(),
                                    path: path.clone(),
                                    status: status.as_u16(),
                                    duration,
                                    forwarded_for: forwarded_for.clone(),
                                    peer_ip: peer_ip.clone(),
                                    message: format!("{} (h2 ws failed)", log_message),
                                });
                                return Ok::<_, hyper::Error>(make_error(
                                    status,
                                    b"502 Bad Gateway: h2 WebSocket relay failed",
                                ));
                            }
                        }
                    }

                    // --- Thyra WebSocket upgrade ---
                    if is_websocket_upgrade(&req) {
                        let client_upgrade = hyper::upgrade::on(&mut req);

                        let io = thyra_tls_connect!(addr, req_host, connector);

                        let (mut sender, conn) =
                            match hyper::client::conn::http1::handshake(io).await {
                                Ok(parts) => parts,
                                Err(err) => {
                                    tracing::error!("Thyra WS handshake error: {:?}", err);
                                    let status = hyper::StatusCode::BAD_GATEWAY;
                                    let duration = start.elapsed();
                                    log_access(AccessEvent {
                                        origin: origin_label.clone(),
                                        method: method.clone(),
                                        host: req_host.clone(),
                                        path: path.clone(),
                                        status: status.as_u16(),
                                        duration,
                                        forwarded_for: forwarded_for.clone(),
                                        peer_ip: peer_ip.clone(),
                                        message: log_message.clone(),
                                    });
                                    return Ok::<_, hyper::Error>(make_error(
                                        status,
                                        b"502 Bad Gateway: upstream handshake failed",
                                    ));
                                }
                            };

                        tokio::task::spawn(async move {
                            if let Err(err) = conn.with_upgrades().await {
                                tracing::debug!("Thyra WS upstream conn ended: {:?}", err);
                            }
                        });

                        match ws_relay(&mut sender, req, client_upgrade).await {
                            Ok(response) => {
                                let status = response.status().as_u16();
                                let duration = start.elapsed();
                                let suffix = if status == 101 {
                                    "ws upgrade"
                                } else {
                                    "ws rejected"
                                };
                                log_access(AccessEvent {
                                    origin: origin_label.clone(),
                                    method: method.clone(),
                                    host: req_host.clone(),
                                    path: path.clone(),
                                    status,
                                    duration,
                                    forwarded_for: forwarded_for.clone(),
                                    peer_ip: peer_ip.clone(),
                                    message: format!("{} ({})", log_message, suffix),
                                });
                                return Ok::<_, hyper::Error>(response);
                            }
                            Err(err) => {
                                tracing::error!("Thyra WS upstream send error: {:?}", err);
                                let status = hyper::StatusCode::BAD_GATEWAY;
                                let duration = start.elapsed();
                                log_access(AccessEvent {
                                    origin: origin_label.clone(),
                                    method: method.clone(),
                                    host: req_host.clone(),
                                    path: path.clone(),
                                    status: status.as_u16(),
                                    duration,
                                    forwarded_for: forwarded_for.clone(),
                                    peer_ip: peer_ip.clone(),
                                    message: format!("{} (ws send failed)", log_message),
                                });
                                return Ok::<_, hyper::Error>(make_error(
                                    status,
                                    b"502 Bad Gateway: upstream send failed",
                                ));
                            }
                        }
                    }

                    // --- Normal Thyra forwarding ---
                    let io = thyra_tls_connect!(addr, req_host, connector);

                    let (mut sender, conn) = match hyper::client::conn::http1::handshake(io).await {
                        Ok(parts) => parts,
                        Err(err) => {
                            tracing::error!("Thyra handshake error: {:?}", err);
                            let status = hyper::StatusCode::BAD_GATEWAY;
                            let duration = start.elapsed();
                            log_access(AccessEvent {
                                origin: origin_label.clone(),
                                method: method.clone(),
                                host: req_host.clone(),
                                path: path.clone(),
                                status: status.as_u16(),
                                duration,
                                forwarded_for: forwarded_for.clone(),
                                peer_ip: peer_ip.clone(),
                                message: log_message.clone(),
                            });
                            return Ok::<_, hyper::Error>(make_error(
                                status,
                                b"502 Bad Gateway: upstream handshake failed",
                            ));
                        }
                    };

                    tokio::task::spawn(async move {
                        if let Err(err) = conn.await {
                            tracing::error!("Connection failed: {:?}", err);
                        }
                    });

                    match sender.send_request(req).await {
                        Ok(res) => {
                            let status = res.status();
                            let duration = start.elapsed();
                            log_access(AccessEvent {
                                origin: origin_label.clone(),
                                method: method.clone(),
                                host: req_host.clone(),
                                path: path.clone(),
                                status: status.as_u16(),
                                duration,
                                forwarded_for: forwarded_for.clone(),
                                peer_ip: peer_ip.clone(),
                                message: log_message.clone(),
                            });
                            Ok(res.map(|b| b.map_err(std::io::Error::other).boxed()))
                        }
                        Err(err) => {
                            tracing::error!("Thyra upstream send error: {:?}", err);
                            let status = hyper::StatusCode::BAD_GATEWAY;
                            let duration = start.elapsed();
                            log_access(AccessEvent {
                                origin: origin_label.clone(),
                                method: method.clone(),
                                host: req_host.clone(),
                                path: path.clone(),
                                status: status.as_u16(),
                                duration,
                                forwarded_for: forwarded_for.clone(),
                                peer_ip: peer_ip.clone(),
                                message: log_message.clone(),
                            });
                            Ok(make_error(status, b"502 Bad Gateway: upstream send failed"))
                        }
                    }
                }
            });

            let mut builder = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new());
            builder.http2().enable_connect_protocol();
            if let Err(err) = builder
                .serve_connection_with_upgrades(TokioIo::new(tls_stream), service)
                .await
            {
                tracing::error!("Failed to serve the connection: {:?}", err);
            }
        });
    }
}

pub async fn gateway(
    config_manager: crate::config_manager::ConfigManager,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    // --- Prometheus setup ---
    register_metrics();
    tokio::spawn(async {
        if let Err(e) = run_metrics_server().await {
            tracing::error!("Metrics server failed: {:?}", e);
        }
    });

    let proxy_config = config_manager.load();
    let arc_root_store = proxy_config.get_cert_resolver_and_root_store()?.1;

    // Certificates, trust anchors and the verifier are one value, swapped
    // whole on reload. Changing a file is not enough: the acceptor captured at
    // startup would keep serving the old certificates.
    let tls_acceptor = Arc::new(ArcSwap::from_pointee(acceptor_for(&proxy_config)?));
    let mut config_changed = config_manager.subscribe();

    // Observe the same reload stream as the listener. The initial discovery
    // pass runs before health probes so dynamic service_kind upstreams are
    // probed on the first pass, and both tasks run before the listener binds.
    let discovery = Arc::new(crate::discovery::DiscoveryState::new());
    discovery.refresh_once(&proxy_config).await;
    let health = Arc::new(failover::UpstreamHealth::new());
    health.refresh_once(&proxy_config, &discovery).await;
    let health_config = config_manager.clone();
    let health_changes = config_manager.subscribe();
    let _health_monitor = tokio::spawn(health.clone().run(
        health_config,
        health_changes,
        discovery.clone(),
    ));
    let discovery_config = config_manager.clone();
    let discovery_changes = config_manager.subscribe();
    let _discovery_monitor =
        tokio::spawn(discovery.clone().run(discovery_config, discovery_changes));

    let client_config = rustls::ClientConfig::builder()
        .with_root_certificates(arc_root_store)
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(client_config));

    let timeout = proxy_config.upstream_timeout();
    let in_addr = proxy_config.listen_addr();
    let ingress_identity_secret = proxy_config
        .ingress_identity_secret()
        .and_then(|secret| match HeaderValue::from_str(&secret) {
            Ok(secret) => Some(secret),
            Err(_) => {
                tracing::warn!(
                    env = proxy_config
                        .ingress_identity_secret_env
                        .as_deref()
                        .unwrap_or(""),
                    "ingress identity secret is not a valid header value; header will not be emitted"
                );
                None
            }
        });
    let listener = TcpListener::bind(in_addr).await?;
    info!("Listening on https://{}", in_addr);

    loop {
        // A reload is applied here, before the next connection, so the listener
        // never serves a configuration it did not report in `/config/revision`.
        let (stream, _) = tokio::select! {
            changed = config_changed.changed() => {
                if changed.is_ok() {
                    let config = config_manager.load();
                    match acceptor_for(&config) {
                        Ok(next) => {
                            tls_acceptor.store(Arc::new(next));
                            tracing::info!(
                                generation = config_manager.generation(),
                                revision = %config_manager.revision(),
                                "TLS listener reloaded"
                            );
                        }
                        Err(error) => tracing::error!(
                            %error,
                            "reload refused; keeping the current certificates and policy"
                        ),
                    }
                }
                continue;
            }
            accepted = listener.accept() => accepted?,
        };
        let tls_acceptor = tls_acceptor.load_full();
        let tls_connector = connector.clone();
        let config_manager = config_manager.clone();
        let ingress_identity_secret = ingress_identity_secret.clone();

        crate::metrics::ACTIVE_CONNS.inc();

        let health = health.clone();
        let discovery = discovery.clone();
        tokio::task::spawn(async move {
            let peer_ip = stream
                .peer_addr()
                .map(|p| p.to_string())
                .unwrap_or_else(|_| "unknown".to_string());
            let tls_stream = match tls_acceptor.accept(stream).await {
                Ok(tls_stream) => tls_stream,
                Err(err) => {
                    tracing::error!(
                        "Failed to perform tls handshake: {err:#} {peer}",
                        peer = peer_ip.as_str()
                    );
                    crate::metrics::ACTIVE_CONNS.dec();
                    return;
                }
            };

            let direct_client =
                origin::peer_fingerprint(tls_stream.get_ref().1).map(DirectClient::new);
            let connection_client = direct_client.clone();
            let config_manager = config_manager.clone();
            let service_connector = tls_connector.clone();
            let service_health = health.clone();
            let service_discovery = discovery.clone();
            let peer_ip = peer_ip.clone();

            let service = service_fn(move |mut req| {
                let ingress_identity_secret = ingress_identity_secret.clone();
                let health = service_health.clone();
                let discovery = service_discovery.clone();
                let config_manager = config_manager.clone();
                let peer_ip = peer_ip.clone();
                let start = Instant::now();
                let req_host = req
                    .uri()
                    .host()
                    .map(|h| h.to_string())
                    .or_else(|| {
                        req.headers()
                            .get(HOST)
                            .and_then(|v| v.to_str().ok())
                            .map(|h| h.split(':').next().unwrap_or(h).to_string())
                    })
                    .expect("request has no host in URI or Host header");
                let req_path = req.uri().path().to_string();
                let req_path_and_query = req
                    .uri()
                    .path_and_query()
                    .map(|x| x.as_str().to_string())
                    .unwrap_or_else(|| "/".to_string());
                let method = req.method().as_str().to_string();
                let timer = crate::metrics::RequestTimer::start(&method, &req_host);
                let origin =
                    origin::take_request_origin(req.headers_mut(), connection_client.clone());
                let origin_label = origin.metric_label().to_string();
                crate::metrics::record_request_origin(origin.metric_label());
                req.extensions_mut().insert(origin.clone());

                let forwarded_for = req
                    .headers()
                    .get(X_FORWARDED_FOR)
                    .and_then(|value| value.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                let has_forwarded = !forwarded_for.trim().is_empty();
                if !has_forwarded {
                    crate::metrics::record_direct_access("gateway");
                }
                let log_message = if has_forwarded {
                    "access".to_string()
                } else {
                    "access (direct)".to_string()
                };

                let connector = service_connector.clone();

                async move {
                    // --- Helper closure for synthetic responses ---
                    let make_error = |status: hyper::StatusCode, msg: &'static [u8]| {
                        let body = Full::new(Bytes::from_static(msg))
                            .map_err(|never| match never {})
                            .boxed();
                        hyper::Response::builder()
                            .status(status)
                            .body(body)
                            .unwrap()
                    };

                    let live_config = config_manager.load();
                    let failover_enabled = live_config.features.mcp_failover;
                    let route = match live_config.resolve_route_with_hosts(
                        req_host.as_str(),
                        req_path.as_str(),
                        |kind| discovery.upstreams(kind),
                        |host| discovery.kind_for_host(host),
                    ) {
                        Some(route) => route,
                        None => {
                            eprintln!("palisade: no route for host={} path={}", req_host, req_path);
                            return Ok::<_, hyper::Error>(make_error(
                                StatusCode::NOT_FOUND,
                                b"No app is registered at this name.",
                            ));
                        }
                    };
                    if route.upstreams.is_empty() {
                        return Ok::<_, hyper::Error>(make_error(
                            StatusCode::SERVICE_UNAVAILABLE,
                            b"503 Service Unavailable: no healthy upstream replica",
                        ));
                    }
                    let path_prefix = route.path_to_strip.clone().unwrap_or_default();
                    let out_addr = route
                        .upstreams
                        .first()
                        .expect("route has no enabled upstream")
                        .addr;
                    let auth = route.auth.clone();

                    tracing::trace!(
                        "Routing to {:?} (route tls: {}) Stripping: {:?} origin: {}",
                        out_addr,
                        route.upstreams.first().map(|u| u.use_tls).unwrap_or(false),
                        path_prefix,
                        origin_label
                    );
                    let path_and_query = req
                        .uri()
                        .path_and_query()
                        .map(|x| {
                            x.as_str()
                                .strip_prefix(&path_prefix)
                                .unwrap_or(x.as_str())
                                .to_string()
                        })
                        .unwrap_or_else(|| "/".to_string());

                    let uri_string = format!("http://{}{}", out_addr, path_and_query);
                    let dest_uri: hyper::Uri = uri_string.parse().unwrap();
                    tracing::debug!("dest_uri: {:?}", dest_uri);

                    let path_for_log = path_and_query.clone();
                    let uri = path_and_query.parse().unwrap();
                    *req.uri_mut() = uri;

                    insert_headers(&mut req, &req_host);

                    let failover_header = if failover_enabled {
                        route
                            .failover
                            .header
                            .as_deref()
                            .and_then(|name| HeaderName::from_bytes(name.as_bytes()).ok())
                    } else {
                        None
                    };
                    // Never let a caller spoof the origin-evidence header.
                    if let Some(name) = &failover_header {
                        req.headers_mut().remove(name);
                    }

                    let mut vouch_identity = None;
                    if let Some(auth_config) = auth.as_ref() {
                        match auth_config
                            .authorize(req.headers(), &req_host, &req_path_and_query, &origin)
                            .await
                        {
                            AuthDecision::Authorized(identity) => {
                                insert_identity_headers(
                                    &mut req,
                                    identity.as_ref(),
                                    ingress_identity_secret.as_ref(),
                                );
                                vouch_identity = identity;
                            }
                            AuthDecision::BasicUnauthorized => {
                                let status = hyper::StatusCode::UNAUTHORIZED;
                                timer.observe(false, status.as_str());
                                crate::metrics::REQUEST_FAILURES
                                    .with_label_values(&[&method, &req_host, status.as_str()])
                                    .inc();
                                let duration = start.elapsed();
                                let mut response = make_error(status, b"401 Unauthorized");
                                response.headers_mut().insert(
                                    WWW_AUTHENTICATE,
                                    HeaderValue::from_static("Basic realm=\"Restricted\""),
                                );
                                log_access(AccessEvent {
                                    origin: origin_label.clone(),
                                    method: method.clone(),
                                    host: req_host.clone(),
                                    path: path_for_log.clone(),
                                    status: status.as_u16(),
                                    duration,
                                    forwarded_for: forwarded_for.clone(),
                                    peer_ip: peer_ip.clone(),
                                    message: format!("{} (unauthorized)", log_message),
                                });
                                return Ok::<_, hyper::Error>(response);
                            }
                            AuthDecision::Unauthorized => {
                                let status = hyper::StatusCode::UNAUTHORIZED;
                                timer.observe(false, status.as_str());
                                crate::metrics::REQUEST_FAILURES
                                    .with_label_values(&[&method, &req_host, status.as_str()])
                                    .inc();
                                let duration = start.elapsed();
                                let response = make_error(status, b"401 Unauthorized");
                                log_access(AccessEvent {
                                    origin: origin_label.clone(),
                                    method: method.clone(),
                                    host: req_host.clone(),
                                    path: path_for_log.clone(),
                                    status: status.as_u16(),
                                    duration,
                                    forwarded_for: forwarded_for.clone(),
                                    peer_ip: peer_ip.clone(),
                                    message: format!("{} (unauthorized)", log_message),
                                });
                                return Ok::<_, hyper::Error>(response);
                            }
                            AuthDecision::VouchRedirect(location) => {
                                let status = hyper::StatusCode::FOUND;
                                timer.observe(false, status.as_str());
                                crate::metrics::REQUEST_FAILURES
                                    .with_label_values(&[&method, &req_host, status.as_str()])
                                    .inc();
                                let duration = start.elapsed();
                                let mut response =
                                    make_error(status, b"302 Found: redirecting to sign in");
                                if let Ok(location) = HeaderValue::from_str(&location) {
                                    response.headers_mut().insert(LOCATION, location);
                                }
                                log_access(AccessEvent {
                                    origin: origin_label.clone(),
                                    method: method.clone(),
                                    host: req_host.clone(),
                                    path: path_for_log.clone(),
                                    status: status.as_u16(),
                                    duration,
                                    forwarded_for: forwarded_for.clone(),
                                    peer_ip: peer_ip.clone(),
                                    message: format!("{} (sso redirect)", log_message),
                                });
                                return Ok::<_, hyper::Error>(response);
                            }
                            AuthDecision::VouchUnavailable => {
                                let status = hyper::StatusCode::BAD_GATEWAY;
                                timer.observe(false, status.as_str());
                                crate::metrics::REQUEST_FAILURES
                                    .with_label_values(&[&method, &req_host, status.as_str()])
                                    .inc();
                                let duration = start.elapsed();
                                log_access(AccessEvent {
                                    origin: origin_label.clone(),
                                    method: method.clone(),
                                    host: req_host.clone(),
                                    path: path_for_log.clone(),
                                    status: status.as_u16(),
                                    duration,
                                    forwarded_for: forwarded_for.clone(),
                                    peer_ip: peer_ip.clone(),
                                    message: format!("{} (sso unavailable)", log_message),
                                });
                                return Ok::<_, hyper::Error>(make_error(
                                    status,
                                    b"502 Bad Gateway: auth service unavailable",
                                ));
                            }
                        }
                    }

                    let selected = if failover_enabled {
                        let pinned = failover::is_pinned_path(&route.failover, &req_path);
                        let selected = failover::select_upstreams(&route, &health, pinned);
                        if selected.is_empty() {
                            let pinned_unavailable = pinned && route.health.is_some();
                            let status = if pinned_unavailable {
                                StatusCode::from_u16(route.failover.unavailable_status)
                                    .unwrap_or(StatusCode::SERVICE_UNAVAILABLE)
                            } else {
                                StatusCode::SERVICE_UNAVAILABLE
                            };
                            let body = if pinned_unavailable {
                                route.failover.unavailable_body.clone()
                            } else {
                                r#"{"error":"upstream_unavailable","detail":"no healthy upstream"}"#
                                    .to_string()
                            };
                            timer.observe(false, status.as_str());
                            crate::metrics::REQUEST_FAILURES
                                .with_label_values(&[&method, &req_host, status.as_str()])
                                .inc();
                            let duration = start.elapsed();
                            log_access(AccessEvent {
                                origin: origin_label.clone(),
                                method: method.clone(),
                                host: req_host.clone(),
                                path: path_for_log.clone(),
                                status: status.as_u16(),
                                duration,
                                forwarded_for: forwarded_for.clone(),
                                peer_ip: peer_ip.clone(),
                                message: format!(
                                    "{} ({})",
                                    log_message,
                                    if pinned_unavailable {
                                        "pinned primary unavailable"
                                    } else {
                                        "no healthy upstream"
                                    }
                                ),
                            });
                            return Ok::<_, hyper::Error>(make_json_response(status, body));
                        }
                        selected
                    } else {
                        vec![route
                            .upstreams
                            .first()
                            .expect("route has no enabled upstream")
                            .clone()]
                    };
                    let chosen = selected.first().expect("selected is non-empty");
                    let use_tls = chosen.use_tls;
                    let tls_domain_override = chosen.tls_domain_override.clone();

                    // --- h2 Extended CONNECT WebSocket (RFC 8441) ---
                    if is_h2_extended_connect_ws(&req) {
                        let client_upgrade = hyper::upgrade::on(&mut req);

                        macro_rules! h2_connect_err {
                            ($status:expr, $msg:expr, $log_suffix:expr) => {{
                                timer.observe(false, $status.as_str());
                                crate::metrics::REQUEST_FAILURES
                                    .with_label_values(&[&method, &req_host, $status.as_str()])
                                    .inc();
                                let duration = start.elapsed();
                                log_access(AccessEvent {
                                    origin: origin_label.clone(),
                                    method: method.clone(),
                                    host: req_host.clone(),
                                    path: path_for_log.clone(),
                                    status: $status.as_u16(),
                                    duration,
                                    forwarded_for: forwarded_for.clone(),
                                    peer_ip: peer_ip.clone(),
                                    message: format!("{} ({})", log_message, $log_suffix),
                                });
                                return Ok::<_, hyper::Error>(make_error($status, $msg));
                            }};
                        }

                        // Connect to upstream and call h2_ws_relay inside each branch
                        // to avoid type-erasure issues (TokioIo<TcpStream> vs TokioIo<TlsStream>).
                        let relay_result: Result<
                            Response<BoxBody>,
                            Box<dyn std::error::Error + Send + Sync>,
                        > = if !use_tls {
                            let client_stream =
                                match crate::backend_activity::connect_upstream(chosen).await {
                                    Ok(s) => s,
                                    Err(err) => {
                                        tracing::error!("h2 WS upstream connect error: {:?}", err);
                                        h2_connect_err!(
                                            hyper::StatusCode::BAD_GATEWAY,
                                            b"502 Bad Gateway: upstream unreachable",
                                            "h2 ws connect failed"
                                        );
                                    }
                                };
                            h2_ws_relay(req, client_upgrade, TokioIo::new(client_stream)).await
                        } else {
                            let client_stream =
                                match crate::backend_activity::connect_upstream(chosen).await {
                                    Ok(s) => s,
                                    Err(err) => {
                                        tracing::error!(
                                            "h2 WS upstream connect error (TLS): {:?}",
                                            err
                                        );
                                        h2_connect_err!(
                                            hyper::StatusCode::BAD_GATEWAY,
                                            b"502 Bad Gateway: upstream unreachable",
                                            "h2 ws connect failed"
                                        );
                                    }
                                };

                            let domain = if let Some(ref override_name) = tls_domain_override {
                                ServerName::try_from(override_name.as_str())
                                    .unwrap()
                                    .to_owned()
                            } else {
                                ServerName::try_from(req_host.as_str()).unwrap().to_owned()
                            };

                            let stream = match tokio::time::timeout(
                                std::time::Duration::from_secs(timeout),
                                connector.connect(domain, client_stream),
                            )
                            .await
                            {
                                Ok(Ok(s)) => s,
                                Ok(Err(err)) => {
                                    tracing::error!("h2 WS TLS connect error: {:?}", err);
                                    h2_connect_err!(
                                        hyper::StatusCode::BAD_GATEWAY,
                                        b"502 Bad Gateway: TLS failure to upstream",
                                        "h2 ws tls failed"
                                    );
                                }
                                Err(_) => {
                                    tracing::warn!("h2 WS upstream TLS connect timeout");
                                    h2_connect_err!(
                                        hyper::StatusCode::GATEWAY_TIMEOUT,
                                        b"504 Gateway Timeout: upstream handshake timed out",
                                        "h2 ws tls timeout"
                                    );
                                }
                            };

                            h2_ws_relay(req, client_upgrade, TokioIo::new(stream)).await
                        };

                        match relay_result {
                            Ok(response) => {
                                let status_code = response.status();
                                let status_u16 = status_code.as_u16();
                                let is_ok = status_u16 == 200;
                                timer.observe(is_ok, status_code.as_str());
                                if !is_ok {
                                    crate::metrics::REQUEST_FAILURES
                                        .with_label_values(&[
                                            &method,
                                            &req_host,
                                            status_code.as_str(),
                                        ])
                                        .inc();
                                }
                                let suffix = if is_ok {
                                    "h2 ws connect"
                                } else {
                                    "h2 ws rejected"
                                };
                                let duration = start.elapsed();
                                log_access(AccessEvent {
                                    origin: origin_label.clone(),
                                    method: method.clone(),
                                    host: req_host.clone(),
                                    path: path_for_log.clone(),
                                    status: status_u16,
                                    duration,
                                    forwarded_for: forwarded_for.clone(),
                                    peer_ip: peer_ip.clone(),
                                    message: format!("{} ({})", log_message, suffix),
                                });
                                return Ok::<_, hyper::Error>(response);
                            }
                            Err(err) => {
                                tracing::error!("h2 WS relay error: {:?}", err);
                                h2_connect_err!(
                                    hyper::StatusCode::BAD_GATEWAY,
                                    b"502 Bad Gateway: h2 WebSocket relay failed",
                                    "h2 ws relay failed"
                                );
                            }
                        }
                    }

                    // --- WebSocket upgrade ---
                    if is_websocket_upgrade(&req) {
                        let client_upgrade = hyper::upgrade::on(&mut req);

                        // Connect to upstream + handshake (type-erased via macro)
                        macro_rules! ws_connect_err {
                            ($status:expr, $msg:expr, $log_suffix:expr) => {{
                                timer.observe(false, $status.as_str());
                                crate::metrics::REQUEST_FAILURES
                                    .with_label_values(&[&method, &req_host, $status.as_str()])
                                    .inc();
                                let duration = start.elapsed();
                                log_access(AccessEvent {
                                    origin: origin_label.clone(),
                                    method: method.clone(),
                                    host: req_host.clone(),
                                    path: path_for_log.clone(),
                                    status: $status.as_u16(),
                                    duration,
                                    forwarded_for: forwarded_for.clone(),
                                    peer_ip: peer_ip.clone(),
                                    message: format!("{} ({})", log_message, $log_suffix),
                                });
                                return Ok::<_, hyper::Error>(make_error($status, $msg));
                            }};
                        }

                        let mut sender = if !use_tls {
                            let client_stream =
                                match crate::backend_activity::connect_upstream(chosen).await {
                                    Ok(s) => s,
                                    Err(err) => {
                                        tracing::error!(
                                            "WebSocket upstream connect error: {:?}",
                                            err
                                        );
                                        ws_connect_err!(
                                            hyper::StatusCode::BAD_GATEWAY,
                                            b"502 Bad Gateway: upstream unreachable",
                                            "ws connect failed"
                                        );
                                    }
                                };
                            let io = TokioIo::new(client_stream);
                            let (sender, conn) =
                                match hyper::client::conn::http1::handshake(io).await {
                                    Ok(parts) => parts,
                                    Err(err) => {
                                        tracing::error!(
                                            "WebSocket upstream handshake error: {:?}",
                                            err
                                        );
                                        ws_connect_err!(
                                            hyper::StatusCode::BAD_GATEWAY,
                                            b"502 Bad Gateway: upstream handshake failed",
                                            "ws handshake failed"
                                        );
                                    }
                                };
                            tokio::task::spawn(async move {
                                if let Err(err) = conn.with_upgrades().await {
                                    tracing::debug!("WebSocket upstream conn ended: {:?}", err);
                                }
                            });
                            sender
                        } else {
                            let client_stream =
                                match crate::backend_activity::connect_upstream(chosen).await {
                                    Ok(s) => s,
                                    Err(err) => {
                                        tracing::error!(
                                            "WebSocket upstream connect error (TLS): {:?}",
                                            err
                                        );
                                        ws_connect_err!(
                                            hyper::StatusCode::BAD_GATEWAY,
                                            b"502 Bad Gateway: upstream unreachable",
                                            "ws connect failed"
                                        );
                                    }
                                };

                            let domain = if let Some(ref override_name) = tls_domain_override {
                                ServerName::try_from(override_name.as_str())
                                    .unwrap()
                                    .to_owned()
                            } else {
                                ServerName::try_from(req_host.as_str()).unwrap().to_owned()
                            };

                            let stream = match tokio::time::timeout(
                                std::time::Duration::from_secs(timeout),
                                connector.connect(domain, client_stream),
                            )
                            .await
                            {
                                Ok(Ok(s)) => s,
                                Ok(Err(err)) => {
                                    tracing::error!("WebSocket TLS connect error: {:?}", err);
                                    ws_connect_err!(
                                        hyper::StatusCode::BAD_GATEWAY,
                                        b"502 Bad Gateway: TLS failure to upstream",
                                        "ws tls failed"
                                    );
                                }
                                Err(_) => {
                                    tracing::warn!("WebSocket upstream TLS connect timeout");
                                    ws_connect_err!(
                                        hyper::StatusCode::GATEWAY_TIMEOUT,
                                        b"504 Gateway Timeout: upstream handshake timed out",
                                        "ws tls timeout"
                                    );
                                }
                            };

                            let io = TokioIo::new(stream);
                            let (sender, conn) =
                                match hyper::client::conn::http1::handshake(io).await {
                                    Ok(parts) => parts,
                                    Err(err) => {
                                        tracing::error!(
                                            "WebSocket upstream handshake error: {:?}",
                                            err
                                        );
                                        ws_connect_err!(
                                            hyper::StatusCode::BAD_GATEWAY,
                                            b"502 Bad Gateway: upstream handshake failed",
                                            "ws handshake failed"
                                        );
                                    }
                                };
                            tokio::task::spawn(async move {
                                if let Err(err) = conn.with_upgrades().await {
                                    tracing::debug!("WebSocket upstream conn ended: {:?}", err);
                                }
                            });
                            sender
                        };

                        match ws_relay(&mut sender, req, client_upgrade).await {
                            Ok(response) => {
                                let status_code = response.status();
                                let status_u16 = status_code.as_u16();
                                let is_upgraded = status_u16 == 101;
                                timer.observe(is_upgraded, status_code.as_str());
                                if !is_upgraded {
                                    crate::metrics::REQUEST_FAILURES
                                        .with_label_values(&[
                                            &method,
                                            &req_host,
                                            status_code.as_str(),
                                        ])
                                        .inc();
                                }
                                let suffix = if is_upgraded {
                                    "ws upgrade"
                                } else {
                                    "ws rejected"
                                };
                                let duration = start.elapsed();
                                log_access(AccessEvent {
                                    origin: origin_label.clone(),
                                    method: method.clone(),
                                    host: req_host.clone(),
                                    path: path_for_log.clone(),
                                    status: status_u16,
                                    duration,
                                    forwarded_for: forwarded_for.clone(),
                                    peer_ip: peer_ip.clone(),
                                    message: format!("{} ({})", log_message, suffix),
                                });
                                return Ok::<_, hyper::Error>(response);
                            }
                            Err(err) => {
                                tracing::error!("WebSocket upstream send error: {:?}", err);
                                let status = hyper::StatusCode::BAD_GATEWAY;
                                timer.observe(false, status.as_str());
                                crate::metrics::REQUEST_FAILURES
                                    .with_label_values(&[&method, &req_host, status.as_str()])
                                    .inc();
                                let duration = start.elapsed();
                                log_access(AccessEvent {
                                    origin: origin_label.clone(),
                                    method: method.clone(),
                                    host: req_host.clone(),
                                    path: path_for_log.clone(),
                                    status: status.as_u16(),
                                    duration,
                                    forwarded_for: forwarded_for.clone(),
                                    peer_ip: peer_ip.clone(),
                                    message: format!("{} (ws send failed)", log_message),
                                });
                                return Ok::<_, hyper::Error>(make_error(
                                    status,
                                    b"502 Bad Gateway: upstream send failed",
                                ));
                            }
                        }
                    }

                    let req = match prepare_normal_request(
                        box_request_body(req),
                        auth.as_ref().and_then(|auth| auth.signed_actor_config()),
                        vouch_identity.as_ref(),
                        &method,
                        &path_and_query,
                    )
                    .await
                    {
                        Ok(req) => req,
                        Err(status) => {
                            timer.observe(false, status.as_str());
                            crate::metrics::REQUEST_FAILURES
                                .with_label_values(&[&method, &req_host, status.as_str()])
                                .inc();
                            let duration = start.elapsed();
                            log_access(AccessEvent {
                                origin: origin_label.clone(),
                                method: method.clone(),
                                host: req_host.clone(),
                                path: path_for_log.clone(),
                                status: status.as_u16(),
                                duration,
                                forwarded_for: forwarded_for.clone(),
                                peer_ip: peer_ip.clone(),
                                message: format!("{} (actor injection failed)", log_message),
                            });
                            return Ok::<_, hyper::Error>(make_error(
                                status,
                                b"500 Internal Server Error: actor attribution failed",
                            ));
                        }
                    };

                    macro_rules! upstream_failure {
                        ($status:expr, $msg:expr, $suffix:expr) => {{
                            let status = $status;
                            timer.observe(false, status.as_str());
                            crate::metrics::REQUEST_FAILURES
                                .with_label_values(&[&method, &req_host, status.as_str()])
                                .inc();
                            let duration = start.elapsed();
                            log_access(AccessEvent {
                                origin: origin_label.clone(),
                                method: method.clone(),
                                host: req_host.clone(),
                                path: path_for_log.clone(),
                                status: status.as_u16(),
                                duration,
                                forwarded_for: forwarded_for.clone(),
                                peer_ip: peer_ip.clone(),
                                message: format!("{} ({})", log_message, $suffix),
                            });
                            return Ok::<_, hyper::Error>(make_error(status, $msg));
                        }};
                    }

                    let mut prepared = Some(req);
                    let mut selected_label: Option<String> = None;
                    let mut upstream_result: Option<Result<Response<Incoming>, hyper::Error>> =
                        None;
                    for upstream in &selected {
                        let candidate_addr = upstream.addr.to_string();
                        let client_stream =
                            match crate::backend_activity::connect_upstream(upstream).await {
                                Ok(stream) => stream,
                                Err(err) => {
                                    tracing::warn!(
                                        upstream = %candidate_addr,
                                        ?err,
                                        "upstream connect failed; trying next candidate"
                                    );
                                    continue;
                                }
                            };

                        let mut sender = if !upstream.use_tls {
                            let io = TokioIo::new(client_stream);
                            let (sender, conn) =
                                match hyper::client::conn::http1::handshake(io).await {
                                    Ok(pair) => pair,
                                    Err(err) => {
                                        tracing::warn!(
                                            upstream = %candidate_addr,
                                            ?err,
                                            "plain HTTP handshake failed; trying next candidate"
                                        );
                                        continue;
                                    }
                                };
                            tokio::task::spawn(async move {
                                if let Err(err) = conn.await {
                                    tracing::error!("Connection failed: {:?}", err);
                                }
                            });
                            sender
                        } else {
                            let domain =
                                if let Some(ref override_name) = upstream.tls_domain_override {
                                    ServerName::try_from(override_name.as_str())
                                        .unwrap()
                                        .to_owned()
                                } else {
                                    ServerName::try_from(req_host.as_str()).unwrap().to_owned()
                                };

                            let stream = match tokio::time::timeout(
                                std::time::Duration::from_secs(timeout),
                                connector.connect(domain, client_stream),
                            )
                            .await
                            {
                                Ok(Ok(stream)) => stream,
                                Ok(Err(err)) => {
                                    tracing::error!("TLS connect error: {:?}", err);
                                    upstream_failure!(
                                        hyper::StatusCode::BAD_GATEWAY,
                                        b"502 Bad Gateway: TLS failure to upstream",
                                        "tls failed"
                                    );
                                }
                                Err(_) => {
                                    tracing::warn!("Upstream TLS connect timeout");
                                    upstream_failure!(
                                        hyper::StatusCode::GATEWAY_TIMEOUT,
                                        b"504 Gateway Timeout: upstream handshake timed out",
                                        "tls timeout"
                                    );
                                }
                            };

                            let io = TokioIo::new(stream);
                            let (sender, conn) =
                                match hyper::client::conn::http1::handshake(io).await {
                                    Ok(pair) => pair,
                                    Err(err) => {
                                        tracing::warn!(
                                            upstream = %candidate_addr,
                                            ?err,
                                            "HTTPS handshake failed; trying next candidate"
                                        );
                                        continue;
                                    }
                                };
                            tokio::task::spawn(async move {
                                if let Err(err) = conn.await {
                                    tracing::error!("Connection failed: {:?}", err);
                                }
                            });
                            sender
                        };

                        let mut request = prepared.take().expect("prepared request");
                        let label = upstream.label();
                        if let Some(name) = &failover_header {
                            if let Ok(value) = HeaderValue::from_str(&label) {
                                request.headers_mut().insert(name.clone(), value);
                                selected_label = Some(label);
                            }
                        }
                        upstream_result = Some(sender.send_request(request).await);
                        break;
                    }

                    let result = match upstream_result {
                        Some(result) => result,
                        None => {
                            tracing::error!(
                                "Upstream connect error: no healthy candidate connected"
                            );
                            upstream_failure!(
                                hyper::StatusCode::BAD_GATEWAY,
                                b"502 Bad Gateway: upstream unreachable",
                                "connect failed"
                            );
                        }
                    };

                    // --- Handle success or upstream error ---
                    match result {
                        Ok(mut res) => {
                            if let (Some(name), Some(label)) = (&failover_header, &selected_label) {
                                if let Ok(value) = HeaderValue::from_str(label) {
                                    res.headers_mut().insert(name.clone(), value);
                                }
                            }
                            let status = res.status();
                            let success = status.is_success();
                            timer.observe(success, status.as_str());
                            crate::metrics::REQUEST_TOTAL
                                .with_label_values(&[&method, &req_host, status.as_str()])
                                .inc();

                            if let Some(sz) = res.body().size_hint().upper() {
                                crate::metrics::BYTES_TRANSFERRED
                                    .with_label_values(&["tx", &req_host])
                                    .inc_by(sz);
                            }

                            let duration = start.elapsed();
                            log_access(AccessEvent {
                                origin: origin_label.clone(),
                                method: method.clone(),
                                host: req_host.clone(),
                                path: path_for_log.clone(),
                                status: status.as_u16(),
                                duration,
                                forwarded_for: forwarded_for.clone(),
                                peer_ip: peer_ip.clone(),
                                message: log_message.clone(),
                            });

                            // box the streaming body
                            Ok(res.map(|b| b.map_err(std::io::Error::other).boxed()))
                        }
                        Err(err) => {
                            tracing::error!("Upstream send error: {:?}", err);
                            let status = hyper::StatusCode::BAD_GATEWAY;
                            timer.observe(false, status.as_str());
                            crate::metrics::REQUEST_FAILURES
                                .with_label_values(&[&method, &req_host, status.as_str()])
                                .inc();
                            let duration = start.elapsed();
                            log_access(AccessEvent {
                                origin: origin_label.clone(),
                                method: method.clone(),
                                host: req_host.clone(),
                                path: path_for_log.clone(),
                                status: status.as_u16(),
                                duration,
                                forwarded_for: forwarded_for.clone(),
                                peer_ip: peer_ip.clone(),
                                message: log_message.clone(),
                            });
                            Ok(make_error(status, b"502 Bad Gateway: upstream send failed"))
                        }
                    }
                }
            });

            let mut builder = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new());
            builder.http2().enable_connect_protocol();
            if let Err(err) = builder
                .serve_connection_with_upgrades(TokioIo::new(tls_stream), service)
                .await
            {
                tracing::error!("Failed to serve the connection: {:?}", err);
            }
            crate::metrics::ACTIVE_CONNS.dec();
        });
    }
}

const X_FORWARDED_FOR: &str = "x-forwarded-for";
const X_REAL_IP: &str = "x-real-ip";

fn is_websocket_upgrade(req: &Request<Incoming>) -> bool {
    is_ws_upgrade_headers(req.headers())
}

/// Detects HTTP/2 Extended CONNECT (RFC 8441) with `:protocol: websocket`.
pub fn is_h2_extended_connect_ws<B>(req: &Request<B>) -> bool {
    if req.method() != hyper::Method::CONNECT {
        return false;
    }
    req.extensions()
        .get::<hyper::ext::Protocol>()
        .map(|p| p.as_str().eq_ignore_ascii_case("websocket"))
        .unwrap_or(false)
}

pub fn is_ws_upgrade_headers(headers: &hyper::HeaderMap) -> bool {
    let has_upgrade_header = headers
        .get(UPGRADE)
        .and_then(|v| v.to_str().ok())
        .map(|v| v.eq_ignore_ascii_case("websocket"))
        .unwrap_or(false);

    let has_connection_upgrade = headers
        .get(CONNECTION)
        .and_then(|v| v.to_str().ok())
        .map(|v| v.to_ascii_lowercase().contains("upgrade"))
        .unwrap_or(false);

    has_upgrade_header && has_connection_upgrade
}

type BoxBody = http_body_util::combinators::BoxBody<Bytes, std::io::Error>;

fn make_json_response(status: StatusCode, body: String) -> Response<BoxBody> {
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "application/json")
        .header("cache-control", "no-store")
        .header("pragma", "no-cache")
        .body(
            Full::new(Bytes::from(body))
                .map_err(|never| match never {})
                .boxed(),
        )
        .expect("valid synthetic JSON response")
}

/// Performs the WebSocket relay after an HTTP/1.1 handshake with the upstream
/// has been established. Sends the upgrade request, builds the 101 response,
/// and spawns the bidirectional copy task.
///
/// Returns `Ok(response)` with either a 101 (upgrade succeeded) or the
/// upstream's non-101 response (upgrade rejected). Returns `Err` only if the
/// upstream send itself failed.
pub async fn ws_relay(
    sender: &mut hyper::client::conn::http1::SendRequest<Incoming>,
    req: Request<Incoming>,
    client_upgrade: hyper::upgrade::OnUpgrade,
) -> Result<Response<BoxBody>, hyper::Error> {
    let mut upstream_res = sender.send_request(req).await?;

    if upstream_res.status() != StatusCode::SWITCHING_PROTOCOLS {
        tracing::warn!(
            "WebSocket upgrade rejected by upstream with status {}",
            upstream_res.status()
        );
        return Ok(upstream_res.map(|b| b.map_err(std::io::Error::other).boxed()));
    }

    let upstream_upgrade = hyper::upgrade::on(&mut upstream_res);

    let mut response_builder = Response::builder().status(StatusCode::SWITCHING_PROTOCOLS);
    for (key, value) in upstream_res.headers() {
        response_builder = response_builder.header(key, value);
    }
    let response = response_builder
        .body(
            Full::new(Bytes::new())
                .map_err(|never| match never {})
                .boxed(),
        )
        .unwrap();

    tokio::task::spawn(async move {
        let (client_io, upstream_io) = tokio::join!(client_upgrade, upstream_upgrade);

        match (client_io, upstream_io) {
            (Ok(client), Ok(upstream)) => {
                let mut client = TokioIo::new(client);
                let mut upstream = TokioIo::new(upstream);
                match tokio::io::copy_bidirectional(&mut client, &mut upstream).await {
                    Ok((from_client, from_upstream)) => {
                        tracing::debug!(
                            "WebSocket closed: {} bytes client->upstream, {} bytes upstream->client",
                            from_client,
                            from_upstream,
                        );
                    }
                    Err(err) => {
                        tracing::debug!("WebSocket tunnel ended: {}", err);
                    }
                }
            }
            (Err(e), _) => {
                tracing::error!("WebSocket client upgrade failed: {}", e);
            }
            (_, Err(e)) => {
                tracing::error!("WebSocket upstream upgrade failed: {}", e);
            }
        }
    });

    Ok(response)
}

/// Handles HTTP/2 Extended CONNECT (RFC 8441) WebSocket relay.
/// Transforms the h2 CONNECT into an HTTP/1.1 Upgrade request for the upstream,
/// bridges the two tunnels, and returns 200 OK to the h2 client.
pub async fn h2_ws_relay<IO>(
    req: Request<Incoming>,
    client_upgrade: hyper::upgrade::OnUpgrade,
    io: IO,
) -> Result<Response<BoxBody>, Box<dyn std::error::Error + Send + Sync>>
where
    IO: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
{
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await?;
    tokio::task::spawn(async move {
        if let Err(err) = conn.with_upgrades().await {
            tracing::debug!("h2 WS upstream conn ended: {:?}", err);
        }
    });

    // Build HTTP/1.1 GET with Upgrade: websocket from the h2 CONNECT request
    let path = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| "/".to_string());

    let mut builder = Request::builder()
        .method(hyper::Method::GET)
        .uri(&path)
        .header(UPGRADE, "websocket")
        .header(CONNECTION, "Upgrade");

    // Forward Sec-WebSocket-*, Host, and Origin headers
    for (key, value) in req.headers() {
        let name = key.as_str();
        if name.starts_with("sec-websocket") || name == "host" || name == "origin" {
            builder = builder.header(key, value);
        }
    }

    let upstream_req = builder
        .body(http_body_util::Empty::<Bytes>::new())
        .expect("failed to build h2 WS upstream request");

    let mut upstream_res = sender.send_request(upstream_req).await?;

    if upstream_res.status() != StatusCode::SWITCHING_PROTOCOLS {
        tracing::warn!(
            "h2 WS: upstream rejected upgrade with status {}",
            upstream_res.status()
        );
        let body = Full::new(Bytes::from_static(
            b"WebSocket upgrade rejected by upstream",
        ))
        .map_err(|never| match never {})
        .boxed();
        return Ok(Response::builder()
            .status(upstream_res.status())
            .body(body)
            .unwrap());
    }

    let upstream_upgrade = hyper::upgrade::on(&mut upstream_res);

    // Return 200 OK to h2 client (triggers Extended CONNECT tunnel)
    let response = Response::builder()
        .status(StatusCode::OK)
        .body(
            Full::new(Bytes::new())
                .map_err(|never| match never {})
                .boxed(),
        )
        .unwrap();

    tokio::task::spawn(async move {
        let (client_io, upstream_io) = tokio::join!(client_upgrade, upstream_upgrade);
        match (client_io, upstream_io) {
            (Ok(client), Ok(upstream)) => {
                let mut client = TokioIo::new(client);
                let mut upstream = TokioIo::new(upstream);
                match tokio::io::copy_bidirectional(&mut client, &mut upstream).await {
                    Ok((c2u, u2c)) => {
                        tracing::debug!("h2 WS closed: {} c->u, {} u->c", c2u, u2c);
                    }
                    Err(err) => {
                        tracing::debug!("h2 WS tunnel ended: {}", err);
                    }
                }
            }
            (Err(e), _) => tracing::error!("h2 WS client upgrade failed: {}", e),
            (_, Err(e)) => tracing::error!("h2 WS upstream upgrade failed: {}", e),
        }
    });

    Ok(response)
}

pub fn insert_headers(req: &mut Request<Incoming>, req_host: &str) {
    let headers = req.headers().clone();
    tracing::debug!("headers: {:?}", headers.clone());
    strip_identity_headers(req);

    // Insert X-Forwarded-For if present
    if let Some(client_ip) = headers.get(X_FORWARDED_FOR) {
        tracing::debug!("Inserted X-Forwarded-For: {:?}", client_ip);
        req.headers_mut().insert(X_FORWARDED_FOR, client_ip.clone());
    }

    // Insert X-Real-IP if present
    if let Some(real_ip) = headers.get(X_REAL_IP) {
        tracing::debug!("Inserted X-Real-IP: {:?}", real_ip);
        req.headers_mut().insert(X_REAL_IP, real_ip.clone());
    }

    // Insert Host if present
    if let Some(host) = headers.get(HOST) {
        tracing::debug!("Inserted Host: {:?}", host);
        req.headers_mut().insert(HOST, host.clone());
    } else if !req_host.is_empty() {
        req.headers_mut().insert(
            "host",
            req_host
                .try_into()
                .unwrap_or(HeaderValue::from_static("backend.internal")),
        );
    } else {
        req.headers_mut()
            .insert("host", HeaderValue::from_static("backend.internal")); // Adjust if needed
    }

    // Always insert X-Forwarded-Proto and X-Forwarded-Host
    req.headers_mut()
        .insert("x-forwarded-proto", HeaderValue::from_static("https"));
    req.headers_mut().insert(
        "x-forwarded-host",
        HeaderValue::from_str(req_host).expect("Failed"),
    );
}

fn strip_identity_headers<B>(req: &mut Request<B>) {
    for name in [
        "x-fpl-auth-method",
        "x-fpl-user-email",
        "x-fpl-user-scopes",
        INGRESS_SECRET_HEADER,
        ACTOR_HEADER,
        ACTOR_SIGNATURE_HEADER,
    ] {
        req.headers_mut().remove(name);
    }
}

fn insert_identity_headers<B>(
    req: &mut Request<B>,
    identity: Option<&VouchIdentity>,
    ingress_secret: Option<&HeaderValue>,
) {
    strip_identity_headers(req);
    let Some(identity) = identity else {
        return;
    };
    if identity.email.is_empty() {
        return;
    }
    req.headers_mut()
        .insert("x-fpl-auth-method", HeaderValue::from_static("vouch"));
    if let Ok(email) = HeaderValue::from_str(&identity.email) {
        req.headers_mut().insert("x-fpl-user-email", email);
    }
    let scopes = identity.scopes.join(" ");
    if let Ok(scopes) = HeaderValue::from_str(&scopes) {
        req.headers_mut().insert("x-fpl-user-scopes", scopes);
    }
    if let Some(secret) = ingress_secret.filter(|secret| !secret.is_empty()) {
        req.headers_mut()
            .insert(INGRESS_SECRET_HEADER, secret.clone());
    }
}

#[derive(Clone, Debug)]
struct SignedActor {
    payload: String,
    signature: String,
}

async fn prepare_normal_request(
    mut req: Request<BoxBody>,
    actor_config: Option<&crate::auth::SignedActorConfig>,
    identity: Option<&VouchIdentity>,
    method: &str,
    path_and_query: &str,
) -> Result<Request<BoxBody>, StatusCode> {
    let Some(actor_config) = actor_config else {
        return Ok(req);
    };
    let Some(identity) = identity.filter(|identity| !identity.email.is_empty()) else {
        return Ok(req);
    };

    let actor = sign_actor(actor_config, identity).map_err(|err| {
        tracing::error!(?err, "failed to sign actor assertion");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;
    insert_signed_actor_headers(&mut req, &actor)?;

    if actor_config.inject_comfy_prompt
        && method.eq_ignore_ascii_case("POST")
        && (path_and_query == "/prompt" || path_and_query.starts_with("/prompt?"))
    {
        return inject_comfy_prompt_actor(req, &actor).await;
    }

    Ok(req)
}

fn sign_actor(
    config: &crate::auth::SignedActorConfig,
    identity: &VouchIdentity,
) -> anyhow::Result<SignedActor> {
    let secret = std::env::var(&config.secret_env)?;
    if secret.is_empty() {
        anyhow::bail!("actor signing secret is empty");
    }

    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&json!({
        "sub": identity.email,
        "email": identity.email,
        "source": "palisade",
        "iat": now,
        "exp": now + ACTOR_TTL_SECS,
    }))?);
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes())?;
    mac.update(payload.as_bytes());
    let signature = format!("v1={}", URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes()));

    Ok(SignedActor { payload, signature })
}

fn insert_signed_actor_headers<B>(
    req: &mut Request<B>,
    actor: &SignedActor,
) -> Result<(), StatusCode> {
    let payload =
        HeaderValue::from_str(&actor.payload).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let signature =
        HeaderValue::from_str(&actor.signature).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    req.headers_mut().insert(ACTOR_HEADER, payload);
    req.headers_mut().insert(ACTOR_SIGNATURE_HEADER, signature);
    Ok(())
}

async fn inject_comfy_prompt_actor(
    req: Request<BoxBody>,
    actor: &SignedActor,
) -> Result<Request<BoxBody>, StatusCode> {
    let (mut parts, body) = req.into_parts();
    let bytes = body
        .collect()
        .await
        .map_err(|_| StatusCode::BAD_REQUEST)?
        .to_bytes();
    let mut value: Value = serde_json::from_slice(&bytes).map_err(|_| StatusCode::BAD_REQUEST)?;
    inject_comfy_prompt_value(&mut value, actor).map_err(|_| StatusCode::BAD_REQUEST)?;
    let body = serde_json::to_vec(&value).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    parts.headers.remove(CONTENT_LENGTH);
    parts
        .headers
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    Ok(Request::from_parts(
        parts,
        Full::new(Bytes::from(body))
            .map_err(|never| match never {})
            .boxed(),
    ))
}

fn box_request_body(req: Request<Incoming>) -> Request<BoxBody> {
    req.map(|body| body.map_err(std::io::Error::other).boxed())
}

fn inject_comfy_prompt_value(value: &mut Value, actor: &SignedActor) -> anyhow::Result<()> {
    let root = value
        .as_object_mut()
        .ok_or_else(|| anyhow::anyhow!("Comfy prompt body must be a JSON object"))?;
    let extra_data = root.entry("extra_data").or_insert_with(|| json!({}));
    let extra_data = extra_data
        .as_object_mut()
        .ok_or_else(|| anyhow::anyhow!("extra_data must be a JSON object"))?;

    extra_data.insert("fpl_actor".into(), json!(actor.payload));
    extra_data.insert("fpl_actor_signature".into(), json!(actor.signature));

    let extra_pnginfo = extra_data
        .entry("extra_pnginfo")
        .or_insert_with(|| json!({}));
    let extra_pnginfo = extra_pnginfo
        .as_object_mut()
        .ok_or_else(|| anyhow::anyhow!("extra_pnginfo must be a JSON object"))?;
    let fpl = extra_pnginfo.entry("fpl").or_insert_with(|| json!({}));
    let fpl = fpl
        .as_object_mut()
        .ok_or_else(|| anyhow::anyhow!("extra_pnginfo.fpl must be a JSON object"))?;
    fpl.insert("fpl_actor".into(), json!(actor.payload));
    fpl.insert("fpl_actor_signature".into(), json!(actor.signature));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_headers_are_replaced_from_vouch_identity() {
        let mut req = Request::builder()
            .header("x-fpl-user-email", "spoof@example.com")
            .header("x-fpl-user-scopes", "spoof")
            .body(())
            .unwrap();
        let identity = VouchIdentity {
            email: "avery@fpl.dev".to_owned(),
            scopes: vec!["elmers.dashboard".to_owned(), "elmers.write".to_owned()],
        };
        insert_identity_headers(&mut req, Some(&identity), None);
        assert_eq!(req.headers().get("x-fpl-auth-method").unwrap(), "vouch");
        assert_eq!(
            req.headers().get("x-fpl-user-email").unwrap(),
            "avery@fpl.dev"
        );
        assert_eq!(
            req.headers().get("x-fpl-user-scopes").unwrap(),
            "elmers.dashboard elmers.write"
        );
        assert!(req.headers().get(INGRESS_SECRET_HEADER).is_none());
    }

    #[test]
    fn authorized_vouch_with_configured_secret_replaces_spoofed_ingress_secret() {
        let mut req = Request::builder()
            .header("x-fpl-user-email", "spoof@example.com")
            .header(INGRESS_SECRET_HEADER, "spoofed-ingress-secret")
            .body(())
            .unwrap();
        let identity = VouchIdentity {
            email: "avery@fpl.dev".to_owned(),
            scopes: vec!["elmers.dashboard".to_owned()],
        };
        let secret = HeaderValue::from_static("test-ingress-secret");

        insert_identity_headers(&mut req, Some(&identity), Some(&secret));

        let values: Vec<_> = req
            .headers()
            .get_all(INGRESS_SECRET_HEADER)
            .iter()
            .collect();
        assert_eq!(values.len(), 1);
        assert_eq!(values[0].to_str().unwrap(), "test-ingress-secret");
        assert_eq!(
            req.headers().get("x-fpl-user-email").unwrap(),
            "avery@fpl.dev"
        );
    }

    #[test]
    fn authorized_vouch_without_configured_secret_emits_no_ingress_secret() {
        let mut req = Request::builder()
            .header(INGRESS_SECRET_HEADER, "spoofed-ingress-secret")
            .body(())
            .unwrap();
        let identity = VouchIdentity {
            email: "avery@fpl.dev".to_owned(),
            scopes: Vec::new(),
        };

        insert_identity_headers(&mut req, Some(&identity), None);

        assert!(req.headers().get(INGRESS_SECRET_HEADER).is_none());
    }

    #[test]
    fn no_identity_strips_spoofed_identity_headers() {
        let mut req = Request::builder()
            .header("x-fpl-auth-method", "vouch")
            .header("x-fpl-user-email", "spoof@example.com")
            .header("x-fpl-user-scopes", "elmers.admin")
            .header(INGRESS_SECRET_HEADER, "spoofed-ingress-secret")
            .body(())
            .unwrap();
        let secret = HeaderValue::from_static("test-ingress-secret");

        insert_identity_headers(&mut req, None, Some(&secret));

        assert!(req.headers().get("x-fpl-auth-method").is_none());
        assert!(req.headers().get("x-fpl-user-email").is_none());
        assert!(req.headers().get("x-fpl-user-scopes").is_none());
        assert!(req.headers().get(INGRESS_SECRET_HEADER).is_none());
        assert!(req.headers().get(ACTOR_HEADER).is_none());
        assert!(req.headers().get(ACTOR_SIGNATURE_HEADER).is_none());
    }

    #[test]
    fn comfy_prompt_actor_injection_preserves_existing_extra_data() {
        let actor = SignedActor {
            payload: "payload".into(),
            signature: "v1=signature".into(),
        };
        let mut value = json!({
            "prompt": {},
            "extra_data": {
                "client_id": "abc",
                "extra_pnginfo": {
                    "workflow": {}
                }
            }
        });

        inject_comfy_prompt_value(&mut value, &actor).unwrap();

        assert_eq!(value["extra_data"]["client_id"], "abc");
        assert_eq!(value["extra_data"]["fpl_actor"], "payload");
        assert_eq!(value["extra_data"]["fpl_actor_signature"], "v1=signature");
        assert_eq!(
            value["extra_data"]["extra_pnginfo"]["fpl"]["fpl_actor"],
            "payload"
        );
        assert_eq!(
            value["extra_data"]["extra_pnginfo"]["fpl"]["fpl_actor_signature"],
            "v1=signature"
        );
    }
}
