use hyper::header::{CONNECTION, HOST, UPGRADE};
use hyper::http::HeaderValue;
use hyper::HeaderMap;
use palisade::gateway::{is_h2_extended_connect_ws, is_ws_upgrade_headers};

#[test]
fn detects_websocket_upgrade_headers() {
    let mut headers = HeaderMap::new();
    headers.insert(UPGRADE, HeaderValue::from_static("websocket"));
    headers.insert(CONNECTION, HeaderValue::from_static("Upgrade"));
    assert!(is_ws_upgrade_headers(&headers));
}

#[test]
fn detects_case_insensitive_upgrade() {
    let mut headers = HeaderMap::new();
    headers.insert(UPGRADE, HeaderValue::from_static("WebSocket"));
    headers.insert(CONNECTION, HeaderValue::from_static("upgrade"));
    assert!(is_ws_upgrade_headers(&headers));
}

#[test]
fn detects_connection_with_extra_values() {
    let mut headers = HeaderMap::new();
    headers.insert(UPGRADE, HeaderValue::from_static("websocket"));
    headers.insert(CONNECTION, HeaderValue::from_static("keep-alive, Upgrade"));
    assert!(is_ws_upgrade_headers(&headers));
}

#[test]
fn rejects_missing_upgrade_header() {
    let mut headers = HeaderMap::new();
    headers.insert(CONNECTION, HeaderValue::from_static("Upgrade"));
    assert!(!is_ws_upgrade_headers(&headers));
}

#[test]
fn rejects_missing_connection_header() {
    let mut headers = HeaderMap::new();
    headers.insert(UPGRADE, HeaderValue::from_static("websocket"));
    assert!(!is_ws_upgrade_headers(&headers));
}

#[test]
fn rejects_non_websocket_upgrade() {
    let mut headers = HeaderMap::new();
    headers.insert(UPGRADE, HeaderValue::from_static("h2c"));
    headers.insert(CONNECTION, HeaderValue::from_static("Upgrade"));
    assert!(!is_ws_upgrade_headers(&headers));
}

#[test]
fn rejects_empty_headers() {
    let headers = HeaderMap::new();
    assert!(!is_ws_upgrade_headers(&headers));
}

#[test]
fn rejects_connection_without_upgrade_value() {
    let mut headers = HeaderMap::new();
    headers.insert(UPGRADE, HeaderValue::from_static("websocket"));
    headers.insert(CONNECTION, HeaderValue::from_static("keep-alive"));
    assert!(!is_ws_upgrade_headers(&headers));
}

// --- h2 Extended CONNECT detection tests ---

#[test]
fn detects_h2_extended_connect_websocket() {
    let mut req = hyper::Request::builder()
        .method(hyper::Method::CONNECT)
        .uri("/ws")
        .body(())
        .unwrap();
    req.extensions_mut()
        .insert(hyper::ext::Protocol::from_static("websocket"));
    assert!(is_h2_extended_connect_ws(&req));
}

#[test]
fn rejects_h2_connect_without_protocol() {
    let req = hyper::Request::builder()
        .method(hyper::Method::CONNECT)
        .uri("/ws")
        .body(())
        .unwrap();
    assert!(!is_h2_extended_connect_ws(&req));
}

#[test]
fn rejects_h2_connect_non_websocket_protocol() {
    let mut req = hyper::Request::builder()
        .method(hyper::Method::CONNECT)
        .uri("/ws")
        .body(())
        .unwrap();
    req.extensions_mut()
        .insert(hyper::ext::Protocol::from_static("h2c"));
    assert!(!is_h2_extended_connect_ws(&req));
}

#[test]
fn rejects_get_with_websocket_protocol() {
    let mut req = hyper::Request::builder()
        .method(hyper::Method::GET)
        .uri("/ws")
        .body(())
        .unwrap();
    req.extensions_mut()
        .insert(hyper::ext::Protocol::from_static("websocket"));
    assert!(!is_h2_extended_connect_ws(&req));
}

// --- Integration test helpers ---

mod helpers {
    use bytes::Bytes;
    use http_body_util::Empty;
    use hyper::header::{CONNECTION, UPGRADE};
    use hyper::server::conn::http1::Builder as ServerBuilder;
    use hyper::service::service_fn;
    use hyper::{Request, Response};
    use hyper_util::rt::TokioIo;
    use palisade::gateway::ws_relay;
    use std::net::SocketAddr;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    /// Spawns a mock WebSocket echo upstream that responds with 101 and echoes data.
    /// Also validates that required WebSocket headers arrive intact.
    pub async fn spawn_echo_upstream() -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let handle = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let io = TokioIo::new(stream);

            let service = service_fn(|mut req: Request<hyper::body::Incoming>| async move {
                // Validate WebSocket upgrade headers arrived
                assert!(
                    req.headers().get(UPGRADE).is_some(),
                    "upstream missing Upgrade header"
                );
                assert!(
                    req.headers().get(CONNECTION).is_some(),
                    "upstream missing Connection header"
                );

                let on_upgrade = hyper::upgrade::on(&mut req);

                tokio::spawn(async move {
                    let upgraded = on_upgrade.await.unwrap();
                    let mut io = TokioIo::new(upgraded);
                    let mut buf = [0u8; 4096];
                    loop {
                        let n = match io.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => n,
                        };
                        if io.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });

                let response = Response::builder()
                    .status(101)
                    .header(UPGRADE, "websocket")
                    .header(CONNECTION, "Upgrade")
                    .header("Sec-WebSocket-Accept", "mock-accept-value")
                    .body(Empty::<Bytes>::new())
                    .unwrap();

                Ok::<_, hyper::Error>(response)
            });

            ServerBuilder::new()
                .serve_connection(io, service)
                .with_upgrades()
                .await
                .unwrap();
        });

        (addr, handle)
    }

    /// Spawns a plain-HTTP WebSocket-aware proxy that forwards upgrades to `upstream_addr`
    /// using ws_relay.
    pub async fn spawn_ws_proxy(
        upstream_addr: SocketAddr,
    ) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let handle = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let io = TokioIo::new(stream);

            let service = service_fn(move |mut req: Request<hyper::body::Incoming>| {
                let upstream_addr = upstream_addr;
                async move {
                    let is_upgrade = req
                        .headers()
                        .get(UPGRADE)
                        .and_then(|v| v.to_str().ok())
                        .map(|v| v.eq_ignore_ascii_case("websocket"))
                        .unwrap_or(false);

                    let client_stream =
                        tokio::net::TcpStream::connect(upstream_addr).await.unwrap();
                    let up_io = TokioIo::new(client_stream);

                    if is_upgrade {
                        let client_upgrade = hyper::upgrade::on(&mut req);
                        let (mut sender, conn) =
                            hyper::client::conn::http1::handshake(up_io).await.unwrap();
                        tokio::spawn(async move {
                            let _ = conn.with_upgrades().await;
                        });
                        let response = ws_relay(&mut sender, req, client_upgrade).await.unwrap();
                        Ok::<_, hyper::Error>(response)
                    } else {
                        let (mut sender, conn) =
                            hyper::client::conn::http1::handshake(up_io).await.unwrap();
                        tokio::spawn(async move {
                            let _ = conn.await;
                        });
                        let res = sender.send_request(req).await.unwrap();
                        Ok(res.map(|b| {
                            use http_body_util::BodyExt;
                            b.map_err(std::io::Error::other).boxed()
                        }))
                    }
                }
            });

            ServerBuilder::new()
                .serve_connection(io, service)
                .with_upgrades()
                .await
                .unwrap();
        });

        (addr, handle)
    }

    /// Helper to connect as a WebSocket client and verify the upgrade + echo.
    /// Sends requests with relative URIs and realistic browser headers, just like
    /// a real browser would.
    pub async fn ws_client_connect_and_echo(proxy_addr: SocketAddr, messages: &[&[u8]]) {
        use hyper::header::HOST;

        let client_stream = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
        let io = TokioIo::new(client_stream);

        let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await.unwrap();
        tokio::spawn(async move {
            let _ = conn.with_upgrades().await;
        });

        // Use a relative URI with Host header — this is what browsers actually send
        let req = hyper::Request::builder()
            .uri("/rest/push?pushRef=test123")
            .header(HOST, "app.example.com")
            .header(UPGRADE, "websocket")
            .header(CONNECTION, "Upgrade")
            .header("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
            .header("Sec-WebSocket-Version", "13")
            .header("Origin", "https://app.example.com")
            .body(Empty::<Bytes>::new())
            .unwrap();

        let mut res = sender.send_request(req).await.unwrap();
        assert_eq!(res.status(), 101, "expected 101 Switching Protocols");

        // Verify key response headers were forwarded
        assert_eq!(
            res.headers().get(UPGRADE).unwrap().to_str().unwrap(),
            "websocket",
            "missing Upgrade header in 101 response"
        );
        assert!(
            res.headers().get("Sec-WebSocket-Accept").is_some(),
            "missing Sec-WebSocket-Accept header in 101 response"
        );

        let upgraded = hyper::upgrade::on(&mut res).await.unwrap();
        let mut io = TokioIo::new(upgraded);

        for msg in messages {
            io.write_all(msg).await.unwrap();
            let mut buf = vec![0u8; msg.len()];
            io.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, msg, "echo mismatch");
        }
    }
}

/// Single-hop with realistic browser-like WebSocket headers and relative URI
#[tokio::test]
async fn websocket_upgrade_single_hop() {
    let (upstream_addr, _upstream) = helpers::spawn_echo_upstream().await;
    let (proxy_addr, _proxy) = helpers::spawn_ws_proxy(upstream_addr).await;

    helpers::ws_client_connect_and_echo(proxy_addr, &[b"hello single hop", b"second message"])
        .await;
}

/// Two-hop: client → proxy1 → proxy2 → echo upstream.
/// Verifies WebSocket upgrades survive chained proxies with multiple messages.
#[tokio::test]
async fn websocket_upgrade_two_hop() {
    let (upstream_addr, _upstream) = helpers::spawn_echo_upstream().await;
    let (proxy2_addr, _proxy2) = helpers::spawn_ws_proxy(upstream_addr).await;
    let (proxy1_addr, _proxy1) = helpers::spawn_ws_proxy(proxy2_addr).await;

    helpers::ws_client_connect_and_echo(
        proxy1_addr,
        &[
            b"hello two-hop websocket",
            b"still connected through two proxies",
            b"third message to verify tunnel stability",
        ],
    )
    .await;
}

/// Three-hop: client → proxy1 → proxy2 → proxy3 → echo upstream.
/// Verifies deep proxy chains work.
#[tokio::test]
async fn websocket_upgrade_three_hop() {
    let (upstream_addr, _upstream) = helpers::spawn_echo_upstream().await;
    let (proxy3_addr, _proxy3) = helpers::spawn_ws_proxy(upstream_addr).await;
    let (proxy2_addr, _proxy2) = helpers::spawn_ws_proxy(proxy3_addr).await;
    let (proxy1_addr, _proxy1) = helpers::spawn_ws_proxy(proxy2_addr).await;

    helpers::ws_client_connect_and_echo(proxy1_addr, &[b"hello three-hop", b"deep chain works"])
        .await;
}

/// Verify that the connection stays alive for sustained bidirectional traffic.
#[tokio::test]
async fn websocket_sustained_traffic() {
    use bytes::Bytes;
    use http_body_util::Empty;
    use hyper::Request;
    use hyper_util::rt::TokioIo;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let (upstream_addr, _upstream) = helpers::spawn_echo_upstream().await;
    let (proxy_addr, _proxy) = helpers::spawn_ws_proxy(upstream_addr).await;

    let client_stream = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
    let io = TokioIo::new(client_stream);

    let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.with_upgrades().await;
    });

    let req = Request::builder()
        .uri("/ws")
        .header(HOST, "localhost")
        .header(UPGRADE, "websocket")
        .header(CONNECTION, "Upgrade")
        .body(Empty::<Bytes>::new())
        .unwrap();

    let mut res = sender.send_request(req).await.unwrap();
    assert_eq!(res.status(), 101);

    let upgraded = hyper::upgrade::on(&mut res).await.unwrap();
    let mut io = TokioIo::new(upgraded);

    // Send 100 messages with small delays to simulate real traffic
    for i in 0..100u32 {
        let msg = format!("message-{}", i);
        io.write_all(msg.as_bytes()).await.unwrap();
        let mut buf = vec![0u8; msg.len()];
        io.read_exact(&mut buf).await.unwrap();
        assert_eq!(buf, msg.as_bytes());
    }

    // Send a large message
    let big_msg = vec![0xABu8; 65536];
    io.write_all(&big_msg).await.unwrap();
    let mut big_buf = vec![0u8; big_msg.len()];
    io.read_exact(&mut big_buf).await.unwrap();
    assert_eq!(big_buf, big_msg);
}

// --- h2 Extended CONNECT integration tests ---

mod h2_helpers {
    use bytes::Bytes;
    use http_body_util::BodyExt;
    use hyper::service::service_fn;
    use hyper::Request;
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use palisade::gateway::h2_ws_relay;
    use std::net::SocketAddr;
    use tokio::net::TcpListener;

    /// Spawns a proxy that accepts h2 with Extended CONNECT and relays to
    /// the upstream via HTTP/1.1 WebSocket upgrade using h2_ws_relay.
    pub async fn spawn_h2_ws_proxy(
        upstream_addr: SocketAddr,
    ) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let handle = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let io = TokioIo::new(stream);

            let service = service_fn(move |mut req: Request<hyper::body::Incoming>| {
                let upstream_addr = upstream_addr;
                async move {
                    let is_connect = req.method() == hyper::Method::CONNECT
                        && req
                            .extensions()
                            .get::<hyper::ext::Protocol>()
                            .map(|p| p.as_str().eq_ignore_ascii_case("websocket"))
                            .unwrap_or(false);

                    if is_connect {
                        let client_upgrade = hyper::upgrade::on(&mut req);
                        let client_stream =
                            tokio::net::TcpStream::connect(upstream_addr).await.unwrap();
                        let up_io = TokioIo::new(client_stream);

                        let response = h2_ws_relay(req, client_upgrade, up_io).await.unwrap();
                        Ok::<_, hyper::Error>(response)
                    } else {
                        // Not a WS CONNECT — return 404
                        let body = http_body_util::Full::new(Bytes::from_static(b"not found"))
                            .map_err(|never| match never {})
                            .boxed();
                        Ok(hyper::Response::builder().status(404).body(body).unwrap())
                    }
                }
            });

            let mut builder = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new());
            builder.http2().enable_connect_protocol();
            if let Err(err) = builder.serve_connection_with_upgrades(io, service).await {
                eprintln!("h2 proxy connection error: {:?}", err);
            }
        });

        (addr, handle)
    }
}

/// h2 Extended CONNECT (RFC 8441): client sends CONNECT with :protocol websocket
/// over h2, proxy translates to HTTP/1.1 Upgrade to the echo upstream.
#[tokio::test]
async fn h2_extended_connect_websocket() {
    use bytes::Bytes;
    use http_body_util::Empty;
    use hyper_util::rt::TokioIo;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let (upstream_addr, _upstream) = helpers::spawn_echo_upstream().await;
    let (proxy_addr, _proxy) = h2_helpers::spawn_h2_ws_proxy(upstream_addr).await;

    // Connect to proxy with h2
    let client_stream = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
    let io = TokioIo::new(client_stream);

    let (mut sender, conn) =
        hyper::client::conn::http2::handshake(hyper_util::rt::TokioExecutor::new(), io)
            .await
            .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    // Build Extended CONNECT request
    let mut req = hyper::Request::builder()
        .method(hyper::Method::CONNECT)
        .uri("http://localhost/rest/push?pushRef=test123")
        .header(HOST, "app.example.com")
        .header("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
        .header("Sec-WebSocket-Version", "13")
        .header("Origin", "https://app.example.com")
        .body(Empty::<Bytes>::new())
        .unwrap();
    req.extensions_mut()
        .insert(hyper::ext::Protocol::from_static("websocket"));

    let mut res = sender.send_request(req).await.unwrap();
    assert_eq!(res.status(), 200, "expected 200 OK for h2 Extended CONNECT");

    let upgraded = hyper::upgrade::on(&mut res).await.unwrap();
    let mut io = TokioIo::new(upgraded);

    // Echo test
    let messages: &[&[u8]] = &[b"hello h2 websocket", b"extended connect works"];
    for msg in messages {
        io.write_all(msg).await.unwrap();
        let mut buf = vec![0u8; msg.len()];
        io.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, msg, "h2 WS echo mismatch");
    }
}

/// h2 Extended CONNECT through two proxies: h2 client → h2 proxy → h1 proxy → echo upstream.
/// Verifies that h2-to-h1 translation works through a chain.
#[tokio::test]
async fn h2_extended_connect_through_h1_proxy() {
    use bytes::Bytes;
    use http_body_util::Empty;
    use hyper_util::rt::TokioIo;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let (upstream_addr, _upstream) = helpers::spawn_echo_upstream().await;
    // h1 proxy in front of upstream
    let (h1_proxy_addr, _h1_proxy) = helpers::spawn_ws_proxy(upstream_addr).await;
    // h2 proxy in front of h1 proxy
    let (h2_proxy_addr, _h2_proxy) = h2_helpers::spawn_h2_ws_proxy(h1_proxy_addr).await;

    let client_stream = tokio::net::TcpStream::connect(h2_proxy_addr).await.unwrap();
    let io = TokioIo::new(client_stream);

    let (mut sender, conn) =
        hyper::client::conn::http2::handshake(hyper_util::rt::TokioExecutor::new(), io)
            .await
            .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let mut req = hyper::Request::builder()
        .method(hyper::Method::CONNECT)
        .uri("http://localhost/ws")
        .header(HOST, "app.example.com")
        .header("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
        .header("Sec-WebSocket-Version", "13")
        .body(Empty::<Bytes>::new())
        .unwrap();
    req.extensions_mut()
        .insert(hyper::ext::Protocol::from_static("websocket"));

    let mut res = sender.send_request(req).await.unwrap();
    assert_eq!(res.status(), 200, "expected 200 OK");

    let upgraded = hyper::upgrade::on(&mut res).await.unwrap();
    let mut io = TokioIo::new(upgraded);

    let messages: &[&[u8]] = &[
        b"h2 through h1 proxy",
        b"chain test",
        b"third message for good measure",
    ];
    for msg in messages {
        io.write_all(msg).await.unwrap();
        let mut buf = vec![0u8; msg.len()];
        io.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, msg, "h2-h1 chain echo mismatch");
    }
}
