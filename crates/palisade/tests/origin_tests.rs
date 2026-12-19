use hyper::header::HeaderMap;
use palisade::metrics::{record_request_origin, REQUEST_ORIGIN_TOTAL};
use palisade::origin::{
    apply_origin_headers, take_request_origin, CertificateFingerprint, DirectClient, RequestOrigin,
    HEADER_AUTH, HEADER_ORIGIN,
};

fn header_value(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .map(|s| s.to_string())
}

#[test]
fn thyra_plain_headers_round_trip() {
    let mut headers = HeaderMap::new();
    let origin = RequestOrigin::thyra_anonymous();

    apply_origin_headers(&mut headers, &origin);
    assert_eq!(header_value(&headers, HEADER_ORIGIN), Some("Thyra".into()));
    assert_eq!(header_value(&headers, HEADER_AUTH), None);

    let recovered = take_request_origin(&mut headers, None);
    assert!(matches!(
        recovered,
        RequestOrigin::Thyra {
            client: palisade::origin::ThyraClient::Anonymous
        }
    ));
    assert!(
        headers.get(HEADER_ORIGIN).is_none() && headers.get(HEADER_AUTH).is_none(),
        "headers must be cleared after extraction"
    );
}

#[test]
fn thyra_mtls_headers_round_trip() {
    let mut headers = HeaderMap::new();
    let fingerprint = CertificateFingerprint::from_hex("abc123");
    let origin = RequestOrigin::thyra_mtls(fingerprint.clone());

    apply_origin_headers(&mut headers, &origin);
    assert_eq!(header_value(&headers, HEADER_ORIGIN), Some("Thyra".into()));
    assert_eq!(
        header_value(&headers, HEADER_AUTH),
        Some(fingerprint.as_str().to_string())
    );

    let recovered = take_request_origin(&mut headers, None);
    match recovered {
        RequestOrigin::Thyra {
            client: palisade::origin::ThyraClient::Mtls { fingerprint: fp },
        } => assert_eq!(fp.as_str(), fingerprint.as_str()),
        other => panic!("expected Thyra mTLS origin, got {:?}", other),
    }
    assert!(header_value(&headers, HEADER_ORIGIN).is_none());
    assert!(header_value(&headers, HEADER_AUTH).is_none());
}

#[test]
fn direct_origin_ignores_headers() {
    let fingerprint = CertificateFingerprint::from_hex("deadbeef");
    let direct_client = DirectClient::new(fingerprint.clone());
    let mut headers = HeaderMap::new();
    headers.insert(HEADER_ORIGIN, "Unexpected".parse().unwrap());
    headers.insert(HEADER_AUTH, "ignored".parse().unwrap());

    let recovered = take_request_origin(&mut headers, Some(direct_client));
    match recovered {
        RequestOrigin::Direct { client } => {
            assert_eq!(client.fingerprint().as_str(), fingerprint.as_str())
        }
        other => panic!("expected Direct origin, got {:?}", other),
    }
    assert!(header_value(&headers, HEADER_ORIGIN).is_none());
    assert!(header_value(&headers, HEADER_AUTH).is_none());
}

#[test]
fn apply_origin_headers_does_not_leak_for_direct() {
    let fingerprint = CertificateFingerprint::from_hex("cafef00d");
    let origin = RequestOrigin::direct(fingerprint);
    let mut headers = HeaderMap::new();

    apply_origin_headers(&mut headers, &origin);
    assert!(header_value(&headers, HEADER_ORIGIN).is_none());
    assert!(header_value(&headers, HEADER_AUTH).is_none());
}

#[test]
fn record_request_origin_increments_counter_by_label() {
    // Capture the counter before mutation.
    let before = REQUEST_ORIGIN_TOTAL
        .with_label_values(&["direct_mtls"])
        .get();

    record_request_origin("direct_mtls");

    let after = REQUEST_ORIGIN_TOTAL
        .with_label_values(&["direct_mtls"])
        .get();

    assert_eq!(after, before + 1);
}

#[test]
fn defaults_to_thyra_anonymous_without_context() {
    let mut headers = HeaderMap::new();
    let origin = take_request_origin(&mut headers, None);

    assert!(matches!(
        origin,
        RequestOrigin::Thyra {
            client: palisade::origin::ThyraClient::Anonymous
        }
    ));
    assert!(headers.get(HEADER_ORIGIN).is_none());
    assert!(headers.get(HEADER_AUTH).is_none());
}

#[test]
fn thyra_header_overrides_direct_client() {
    let mut headers = HeaderMap::new();
    headers.insert(HEADER_ORIGIN, "Thyra".parse().unwrap());
    headers.insert(HEADER_AUTH, "abc123".parse().unwrap());

    let direct_fp = CertificateFingerprint::from_hex("deadbeef");
    let direct = DirectClient::new(direct_fp);
    let origin = take_request_origin(&mut headers, Some(direct));

    match origin {
        RequestOrigin::Thyra {
            client: palisade::origin::ThyraClient::Mtls { fingerprint },
        } => assert_eq!(fingerprint.as_str(), "abc123"),
        other => panic!("expected Thyra mTLS origin, got {:?}", other),
    }

    assert!(headers.get(HEADER_ORIGIN).is_none());
    assert!(headers.get(HEADER_AUTH).is_none());
}

#[test]
fn apply_origin_headers_replaces_existing_values() {
    let mut headers = HeaderMap::new();
    headers.insert(HEADER_ORIGIN, "Stale".parse().unwrap());
    headers.insert(HEADER_AUTH, "old".parse().unwrap());

    let origin = RequestOrigin::thyra_mtls(CertificateFingerprint::from_hex("facefeed"));
    apply_origin_headers(&mut headers, &origin);

    assert_eq!(header_value(&headers, HEADER_ORIGIN), Some("Thyra".into()));
    assert_eq!(header_value(&headers, HEADER_AUTH), Some("facefeed".into()));
}

#[test]
fn record_request_origin_counts_each_label() {
    for label in ["thyra_plain", "thyra_mtls"] {
        let before = REQUEST_ORIGIN_TOTAL.with_label_values(&[label]).get();
        record_request_origin(label);
        let after = REQUEST_ORIGIN_TOTAL.with_label_values(&[label]).get();
        assert_eq!(after, before + 1, "label {} did not increment", label);
    }
}

#[test]
fn tunnel_headers_round_trip_without_identity() {
    let mut headers = HeaderMap::new();
    let node = CertificateFingerprint::from_hex("node01");
    let origin = RequestOrigin::tunnel(Some(node.clone()));

    apply_origin_headers(&mut headers, &origin);
    assert_eq!(
        header_value(&headers, HEADER_ORIGIN),
        Some("Thyra-Tunnel".into())
    );
    // The node that accepted the tunnel is provenance; it is never forwarded
    // as an authorization value.
    assert_eq!(header_value(&headers, HEADER_AUTH), None);

    // Palisade learns the node from the mTLS peer certificate, never from the
    // request body or a forwarded header.
    let recovered = take_request_origin(&mut headers, Some(DirectClient::new(node.clone())));
    assert_eq!(recovered.metric_label(), "tunnel");
    assert_eq!(
        recovered.tunnel_node().map(|fp| fp.as_str()),
        Some(node.as_str())
    );
}

#[test]
fn an_mtls_route_cannot_be_satisfied_by_a_tunnel_session() {
    use palisade::auth::{AuthConfig, MtlsAuth};

    let auth = AuthConfig::Mtls(MtlsAuth::default());
    // Empty allowlist means "any verified certificate" — but a tunnel session
    // carries none, so it must still be refused.
    let origin = RequestOrigin::tunnel(Some(CertificateFingerprint::from_hex("node01")));
    assert!(!auth.authorizes_origin(&origin));

    // The same route does accept a real mesh caller.
    let mesh = RequestOrigin::thyra_mtls(CertificateFingerprint::from_hex("leaf01"));
    assert!(auth.authorizes_origin(&mesh));
}

#[test]
fn ingress_policy_and_thyra_mode_parse() {
    use palisade::config::{PalisadeConfig, ThyraMode};

    // Historical config: no ingress section, no thyra mode. Every caller must
    // present a certificate, and thyra keeps its browser-facing behaviour.
    let config: PalisadeConfig = toml::from_str(
        r#"
[thyra]
palisade_addr = "127.0.0.1:444"
intermediate_ca_cert = "ca.pem"
intermediate_ca_key = "ca.key"
[thyra.oidc]
issuer = "https://auth.example"
client_id = "id"
client_secret = "secret"
redirect_uris = ["https://node.example"]
passthrough_endpoints = ["/authorize"]
"#,
    )
    .expect("legacy config");
    assert_eq!(config.thyra.unwrap().mode, ThyraMode::Lan);

    // Cutover config: an edge thyra behind the tunnel connector on this host.
    let config: PalisadeConfig = toml::from_str(
        r#"
[thyra]
palisade_addr = "127.0.0.1:444"
mode = "edge"
intermediate_ca_cert = "ca.pem"
intermediate_ca_key = "ca.key"
[thyra.oidc]
issuer = "https://auth.example"
client_id = "id"
client_secret = "secret"
redirect_uris = ["https://node.example"]
passthrough_endpoints = ["/authorize"]
"#,
    )
    .expect("cutover config");
    let thyra = config.thyra.unwrap();
    assert_eq!(thyra.mode, ThyraMode::Edge);
    assert_eq!(thyra.listen_addr, None, "edge binds loopback by default");
}
