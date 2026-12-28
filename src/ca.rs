//! Per-run ephemeral private Certificate Authority for `oriel run`.
//!
//! Generated locally on the agent machine strictly for the duration of a single
//! run and NEVER added to the OS trust store unless the user explicitly asks.

use std::sync::Arc;

use rcgen::{BasicConstraints, Certificate, CertificateParams, DnType, IsCa, KeyPair};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum CaError {
    #[error("failed to generate run CA: {0}")]
    Rcgen(#[from] rcgen::Error),

    #[error("failed to build TLS server config: {0}")]
    Rustls(#[from] rustls::Error),
}

/// Ephemeral root CA that mints leaf certificates on the fly for approved hosts.
pub struct RunCa {
    ca_cert: Certificate,
    ca_key: KeyPair,
    ca_pem: String,
}

impl RunCa {
    /// Generate a fresh per-run ECDSA root CA.
    pub fn generate() -> Result<Self, CaError> {
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params
            .distinguished_name
            .push(DnType::CommonName, "Oriel Run Local Proxy CA");
        let ca_key = KeyPair::generate()?;
        let ca_cert = params.self_signed(&ca_key)?;
        let ca_pem = ca_cert.pem();
        Ok(Self {
            ca_cert,
            ca_key,
            ca_pem,
        })
    }

    /// Borrow the PEM-encoded root CA certificate to pass via `SSL_CERT_FILE`,
    /// `NODE_EXTRA_CA_CERTS`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `GIT_SSL_CAINFO`.
    #[must_use]
    pub fn pem(&self) -> &str {
        &self.ca_pem
    }

    /// Build a `rustls::ServerConfig` with a freshly signed leaf certificate for `host`.
    pub fn server_config_for_host(&self, host: &str) -> Result<Arc<rustls::ServerConfig>, CaError> {
        let params = CertificateParams::new(vec![host.to_owned()])?;
        let leaf_key = KeyPair::generate()?;
        let leaf_cert = params.signed_by(&leaf_key, &self.ca_cert, &self.ca_key)?;

        let cert_chain = vec![
            CertificateDer::from(leaf_cert.der().to_vec()),
            CertificateDer::from(self.ca_cert.der().to_vec()),
        ];
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));

        let mut cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(cert_chain, key_der)?;
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Arc::new(cfg))
    }
}
