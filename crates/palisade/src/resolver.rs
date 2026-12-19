use crate::certs::load_certs;
use crate::certs::load_private_key;
use crate::config::CertConfig;
use rustls::crypto::aws_lc_rs::sign::any_supported_type;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use std::collections::HashMap;
use std::sync::Arc;

#[derive(Debug)]
pub struct SniCertResolver {
    pub certs: HashMap<String, Arc<CertifiedKey>>,
}

impl SniCertResolver {
    pub fn new(configs: &[CertConfig]) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let mut map = HashMap::new();

        for config in configs {
            let certs = load_certs(&config.server_cert)?;
            let key = load_private_key(&config.server_key)?;

            let signing_key = any_supported_type(&key)?;
            let certified_key = CertifiedKey::new(certs, signing_key);

            map.insert(config.domain.clone(), Arc::new(certified_key));
        }

        Ok(Self { certs: map })
    }
}

impl ResolvesServerCert for SniCertResolver {
    fn resolve(&self, client_hello: ClientHello) -> Option<Arc<CertifiedKey>> {
        let server_name: &str = client_hello.server_name()?;
        tracing::info!("{:?}", server_name);

        // Exact match
        if let Some(cert) = self.certs.get(server_name) {
            return Some(cert.clone());
        }

        // Wildcard match
        for (pattern, cert) in &self.certs {
            tracing::info!("{:?}", pattern);
            if pattern.starts_with("*.") {
                let suffix = &pattern[1..]; // remove the '*'
                if server_name.ends_with(suffix) {
                    return Some(cert.clone());
                }
            }
        }

        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::pki_types::{
        CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime,
    };
    use rustls::{ClientConfig, ClientConnection, ServerConfig, ServerConnection};
    use std::sync::{Arc, Mutex};

    // --- Test helpers -------------------------------------------------------

    fn gen_cert(
        dns_name: &str,
    ) -> (
        Vec<rustls::pki_types::CertificateDer<'static>>,
        rustls::pki_types::PrivateKeyDer<'static>,
    ) {
        // rcgen 0.13: returns rcgen::CertifiedKey { cert: Certificate, key_pair: KeyPair }
        let ck = rcgen::generate_simple_self_signed(vec![dns_name.to_string()])
            .expect("rcgen generate_simple_self_signed");

        // Certificate is in `ck.cert`
        let cert_der = ck.cert.der().clone();

        // rcgen keypair DER is PKCS#8; wrap as PrivatePkcs8KeyDer, then into PrivateKeyDer
        let pkcs8 = PrivatePkcs8KeyDer::from(ck.key_pair.serialize_der());
        let key_der = PrivateKeyDer::from(pkcs8);

        (vec![cert_der], key_der)
    }

    fn to_certified_key(
        chain: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
    ) -> Arc<CertifiedKey> {
        let signing_key = any_supported_type(&key).expect("signing key");
        Arc::new(CertifiedKey::new(chain, signing_key))
    }

    #[derive(Debug)]
    struct RecordingNoopVerifier {
        seen_leaf: Arc<Mutex<Vec<u8>>>,
    }

    impl ServerCertVerifier for RecordingNoopVerifier {
        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            vec![
                rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
                rustls::SignatureScheme::ECDSA_NISTP384_SHA384,
                rustls::SignatureScheme::RSA_PSS_SHA256,
            ]
        }
        fn verify_server_cert(
            &self,
            end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp: &[u8],
            _now: UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            *self.seen_leaf.lock().unwrap() = end_entity.as_ref().to_vec();
            Ok(ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &rustls::DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }

        fn verify_tls13_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &rustls::DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }
    }

    /// Drive a TLS handshake over two in-memory buffers.
    fn drive_handshake(
        client: &mut ClientConnection,
        server: &mut ServerConnection,
    ) -> Result<(), rustls::Error> {
        let mut c2s = Vec::<u8>::new();
        let mut s2c = Vec::<u8>::new();

        loop {
            // server -> client
            server
                .write_tls(&mut s2c)
                .map_err(|e| rustls::Error::General(e.to_string()))?;
            if !s2c.is_empty() {
                let mut rd = &s2c[..];
                client
                    .read_tls(&mut rd)
                    .map_err(|e| rustls::Error::General(e.to_string()))?;
                s2c.clear();
            }

            // client -> server
            client
                .write_tls(&mut c2s)
                .map_err(|e| rustls::Error::General(e.to_string()))?;
            if !c2s.is_empty() {
                let mut rd = &c2s[..];
                server
                    .read_tls(&mut rd)
                    .map_err(|e| rustls::Error::General(e.to_string()))?;
                c2s.clear();
            }

            server.process_new_packets()?;
            client.process_new_packets()?;

            if !client.is_handshaking() && !server.is_handshaking() {
                break;
            }

            // Small safety valve to avoid infinite loops in case of logic bugs.
            // (Not strictly necessary, but nice to have.)
        }

        Ok(())
    }

    // --- Tests --------------------------------------------------------------

    #[test]
    fn resolves_exact_and_wildcard_and_fails_unknown() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

        // Generate certs
        let (exact_chain, exact_key) = gen_cert("example.com");
        let (wild_chain, wild_key) = gen_cert("*.example.net");
        let exact_leaf_bytes = exact_chain[0].as_ref().to_vec();
        let wild_leaf_bytes = wild_chain[0].as_ref().to_vec();

        // Build resolver
        let mut map = HashMap::new();
        map.insert(
            "example.com".to_string(),
            to_certified_key(exact_chain.clone(), exact_key),
        );
        map.insert(
            "*.example.net".to_string(),
            to_certified_key(wild_chain.clone(), wild_key),
        );
        let resolver = Arc::new(SniCertResolver { certs: map });

        // Server config once, wrap in Arc for reuse
        let server_cfg = Arc::new(
            ServerConfig::builder()
                .with_no_client_auth()
                .with_cert_resolver(resolver),
        );

        // Helper to build a client config that records leaf
        let mk_client = |seen: Arc<Mutex<Vec<u8>>>| -> Arc<ClientConfig> {
            let mut cfg = ClientConfig::builder()
                .with_root_certificates(rustls::RootCertStore::empty())
                .with_no_client_auth();
            cfg.dangerous()
                .set_certificate_verifier(Arc::new(RecordingNoopVerifier { seen_leaf: seen }));
            Arc::new(cfg)
        };

        // --- Exact match
        {
            let seen = Arc::new(Mutex::new(Vec::new()));
            let client_cfg = mk_client(seen.clone());
            let mut server = ServerConnection::new(server_cfg.clone()).unwrap();
            let name = ServerName::try_from("example.com").unwrap();
            let mut client = ClientConnection::new(client_cfg, name).unwrap();

            drive_handshake(&mut client, &mut server).expect("handshake exact");
            let presented = seen.lock().unwrap().clone();
            assert_eq!(
                presented, exact_leaf_bytes,
                "expected exact cert for example.com"
            );
        }

        // --- Wildcard match
        {
            let seen = Arc::new(Mutex::new(Vec::new()));
            let client_cfg = mk_client(seen.clone());
            let mut server = ServerConnection::new(server_cfg.clone()).unwrap();
            let name = ServerName::try_from("api.example.net").unwrap();
            let mut client = ClientConnection::new(client_cfg, name).unwrap();

            drive_handshake(&mut client, &mut server).expect("handshake wildcard");
            let presented = seen.lock().unwrap().clone();
            assert_eq!(
                presented, wild_leaf_bytes,
                "expected wildcard cert for *.example.net"
            );
        }

        // --- Unknown SNI should fail
        {
            let seen = Arc::new(Mutex::new(Vec::new()));
            let client_cfg = mk_client(seen);
            let mut server = ServerConnection::new(server_cfg.clone()).unwrap();
            let name = ServerName::try_from("unknown.tld").unwrap();
            let mut client = ClientConnection::new(client_cfg, name).unwrap();

            let err =
                drive_handshake(&mut client, &mut server).expect_err("should fail for unknown SNI");
            let msg = err.to_string();
            assert!(
                msg.contains("certificate") || msg.contains("alert") || msg.contains("handshake"),
                "unexpected error kind: {msg}"
            );
        }
    }
}
