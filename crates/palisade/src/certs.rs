use std::fs;
use std::io;
use std::sync::Arc;

use rustls::server::ResolvesServerCert;
use rustls::server::WebPkiClientVerifier;
use rustls::{
    pki_types::{CertificateDer, PrivateKeyDer},
    ServerConfig,
};

use crate::util::error;

pub type Certs = Vec<CertificateDer<'static>>;
pub type Key = PrivateKeyDer<'static>;

// Load public certificate from file.
pub fn load_certs(filename: &str) -> io::Result<Certs> {
    // Open certificate file.
    let certfile = fs::File::open(filename)
        .map_err(|e| error(format!("failed to open {}: {}", filename, e)))?;
    let mut reader = io::BufReader::new(certfile);

    // Load and return certificate.
    rustls_pemfile::certs(&mut reader).collect()
}

// Load private key from file.
pub fn load_private_key(filename: &str) -> io::Result<Key> {
    // Open keyfile.
    let keyfile = fs::File::open(filename)
        .map_err(|e| error(format!("failed to open {}: {}", filename, e)))?;
    let mut reader = io::BufReader::new(keyfile);

    // Load and return a single private key.
    rustls_pemfile::private_key(&mut reader).map(|key| key.unwrap())
}

pub fn server_config(
    resolver: Arc<dyn ResolvesServerCert>,
    arc_root_store: std::sync::Arc<rustls::RootCertStore>,
) -> Result<ServerConfig, Box<dyn std::error::Error + Send + Sync>> {
    let verifier = WebPkiClientVerifier::builder(arc_root_store)
        .with_crls(vec![])
        .enforce_revocation_expiration()
        // Accept clients without a certificate at the TLS boundary. Routes that
        // require mTLS still enforce it through `AuthConfig::Mtls`, using the
        // verified peer certificate captured from the rustls connection.
        .allow_unauthenticated()
        .build()
        .unwrap();

    let server_config = ServerConfig::builder()
        .with_client_cert_verifier(verifier)
        .with_cert_resolver(resolver);

    Ok(server_config)
}

pub fn thyra_config(
    resolver: Arc<dyn ResolvesServerCert>,
    arc_root_store: std::sync::Arc<rustls::RootCertStore>,
) -> Result<ServerConfig, Box<dyn std::error::Error + Send + Sync>> {
    let verifier = WebPkiClientVerifier::builder(arc_root_store)
        .allow_unauthenticated()
        .build()
        .unwrap();

    let server_config = ServerConfig::builder()
        .with_client_cert_verifier(verifier)
        .with_cert_resolver(resolver);

    Ok(server_config)
}
