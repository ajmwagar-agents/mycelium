use hyper::{header::HeaderValue, HeaderMap};
use rustls::{pki_types::CertificateDer, ServerConnection};
use sha2::{Digest, Sha256};
use tracing::warn;

pub const HEADER_ORIGIN: &str = "x-palisade-origin";
pub const HEADER_AUTH: &str = "x-palisade-auth";
const ORIGIN_VALUE_THYRA: &str = "Thyra";
/// A caller that reached thyra over its loopback edge listener, which means it
/// arrived from the tunnel connector on this host. The tunnel authenticates to
/// Cloudflare, not to us, so this is provenance rather than identity: it must
/// never satisfy an `mtls` route.
const ORIGIN_VALUE_TUNNEL: &str = "Thyra-Tunnel";

#[derive(Clone, Debug)]
pub struct CertificateFingerprint(String);

impl CertificateFingerprint {
    pub fn from_cert(cert: &CertificateDer<'_>) -> Self {
        let digest = Sha256::digest(cert.as_ref());
        let mut hex = String::with_capacity(digest.len() * 2);
        use std::fmt::Write;
        for byte in digest {
            write!(&mut hex, "{:02x}", byte).expect("write! to String cannot fail");
        }
        Self(hex)
    }

    pub fn from_hex(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Debug)]
pub struct DirectClient {
    fingerprint: CertificateFingerprint,
}

impl DirectClient {
    pub fn new(fingerprint: CertificateFingerprint) -> Self {
        Self { fingerprint }
    }

    pub fn fingerprint(&self) -> &CertificateFingerprint {
        &self.fingerprint
    }
}

#[derive(Clone, Debug)]
pub enum ThyraClient {
    Anonymous,
    Mtls { fingerprint: CertificateFingerprint },
}

impl ThyraClient {
    pub fn auth_header_value(&self) -> Option<&str> {
        match self {
            ThyraClient::Anonymous => None,
            ThyraClient::Mtls { fingerprint } => Some(fingerprint.as_str()),
        }
    }
}

#[derive(Clone, Debug)]
pub enum RequestOrigin {
    Direct {
        client: DirectClient,
    },
    Thyra {
        client: ThyraClient,
    },
    /// Arrived through the tunnel connector. `node` names the thyra that
    /// accepted it, so logs can say which ingress published the name.
    Tunnel {
        node: Option<CertificateFingerprint>,
    },
}

impl RequestOrigin {
    pub fn direct(fingerprint: CertificateFingerprint) -> Self {
        RequestOrigin::Direct {
            client: DirectClient::new(fingerprint),
        }
    }

    pub fn thyra_anonymous() -> Self {
        RequestOrigin::Thyra {
            client: ThyraClient::Anonymous,
        }
    }

    pub fn thyra_mtls(fingerprint: CertificateFingerprint) -> Self {
        RequestOrigin::Thyra {
            client: ThyraClient::Mtls { fingerprint },
        }
    }

    pub fn tunnel(node: Option<CertificateFingerprint>) -> Self {
        RequestOrigin::Tunnel { node }
    }

    pub fn metric_label(&self) -> &'static str {
        match self {
            RequestOrigin::Direct { .. } => "direct_mtls",
            RequestOrigin::Thyra {
                client: ThyraClient::Anonymous,
            } => "thyra_plain",
            RequestOrigin::Thyra {
                client: ThyraClient::Mtls { .. },
            } => "thyra_mtls",
            RequestOrigin::Tunnel { .. } => "tunnel",
        }
    }

    pub fn origin_header_value(&self) -> Option<&'static str> {
        match self {
            RequestOrigin::Thyra { .. } => Some(ORIGIN_VALUE_THYRA),
            RequestOrigin::Tunnel { .. } => Some(ORIGIN_VALUE_TUNNEL),
            RequestOrigin::Direct { .. } => None,
        }
    }

    pub fn auth_header_value(&self) -> Option<&str> {
        match self {
            RequestOrigin::Thyra { client } => client.auth_header_value(),
            // A tunnel request is not an identity, so it forwards none. The node
            // that accepted it is logged here and nowhere downstream.
            RequestOrigin::Direct { .. } | RequestOrigin::Tunnel { .. } => None,
        }
    }

    pub fn tunnel_node(&self) -> Option<&CertificateFingerprint> {
        match self {
            RequestOrigin::Tunnel { node } => node.as_ref(),
            _ => None,
        }
    }

    pub fn from_headers(
        origin_header: Option<&HeaderValue>,
        auth_header: Option<&HeaderValue>,
        direct_client: Option<DirectClient>,
    ) -> Option<Self> {
        let origin_value = origin_header.and_then(|value| value.to_str().ok());

        if matches!(origin_value, Some(val) if val.eq_ignore_ascii_case(ORIGIN_VALUE_TUNNEL)) {
            // The node that accepted the tunnel is whoever completed the mTLS
            // handshake with us, not a header the request carried: a header can
            // be forged by the caller, the peer certificate cannot.
            let node = direct_client.map(|client| client.fingerprint().clone());
            return Some(RequestOrigin::Tunnel { node });
        }

        if matches!(origin_value, Some(val) if val.eq_ignore_ascii_case(ORIGIN_VALUE_THYRA)) {
            let fingerprint = auth_header
                .and_then(|value| value.to_str().ok())
                .map(str::trim)
                .filter(|raw| !raw.is_empty())
                .map(|raw| CertificateFingerprint::from_hex(raw.to_owned()));

            return Some(match fingerprint {
                Some(fingerprint) => RequestOrigin::Thyra {
                    client: ThyraClient::Mtls { fingerprint },
                },
                None => RequestOrigin::Thyra {
                    client: ThyraClient::Anonymous,
                },
            });
        }

        direct_client.map(|client| RequestOrigin::Direct { client })
    }

    pub fn direct_client(&self) -> Option<&DirectClient> {
        match self {
            RequestOrigin::Direct { client } => Some(client),
            _ => None,
        }
    }

    pub fn thyra_client(&self) -> Option<&ThyraClient> {
        match self {
            RequestOrigin::Thyra { client } => Some(client),
            _ => None,
        }
    }
}

pub fn clear_palisade_headers(headers: &mut HeaderMap) {
    headers.remove(HEADER_ORIGIN);
    headers.remove(HEADER_AUTH);
}

pub fn apply_origin_headers(headers: &mut HeaderMap, origin: &RequestOrigin) {
    clear_palisade_headers(headers);

    if let Some(origin_value) = origin.origin_header_value() {
        headers.insert(HEADER_ORIGIN, HeaderValue::from_static(origin_value));
    }

    if let Some(auth_value) = origin.auth_header_value() {
        match HeaderValue::from_str(auth_value) {
            Ok(header) => {
                headers.insert(HEADER_AUTH, header);
            }
            Err(err) => {
                warn!(
                    "Invalid auth header value for origin {:?}: {:?}",
                    origin, err
                );
            }
        }
    }
}

pub fn take_request_origin(
    headers: &mut HeaderMap,
    direct_client: Option<DirectClient>,
) -> RequestOrigin {
    let origin_header = headers.get(HEADER_ORIGIN).cloned();
    let auth_header = headers.get(HEADER_AUTH).cloned();
    clear_palisade_headers(headers);

    match RequestOrigin::from_headers(
        origin_header.as_ref(),
        auth_header.as_ref(),
        direct_client.clone(),
    ) {
        Some(origin) => origin,
        None => match direct_client {
            Some(client) => RequestOrigin::Direct { client },
            None => RequestOrigin::thyra_anonymous(),
        },
    }
}

pub fn peer_fingerprint(server_conn: &ServerConnection) -> Option<CertificateFingerprint> {
    server_conn
        .peer_certificates()
        .and_then(|certs| certs.first())
        .map(CertificateFingerprint::from_cert)
}
