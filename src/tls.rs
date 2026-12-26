//! Server-authenticated TLS with mandatory client support for hybrid key exchange.
use anyhow::{Context, Result, ensure};
use std::{path::Path, sync::Arc, time::Duration};
use tokio::{net::TcpStream, time::timeout};
use tokio_rustls::{
    TlsConnector,
    client::TlsStream,
    rustls::{
        ClientConfig, ProtocolVersion, RootCertStore,
        crypto::aws_lc_rs::{self, kx_group},
        pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject},
        version,
    },
};

fn config(ca_file: Option<&Path>, identity: Option<(&Path, &Path)>) -> Result<ClientConfig> {
    let roots = if let Some(path) = ca_file {
        let mut store = RootCertStore::empty();
        for cert in CertificateDer::pem_file_iter(path).context("Opening CA certificate bundle")? {
            store
                .add(cert.context("Reading CA certificate")?)
                .context("Invalid CA certificate")?;
        }
        ensure!(!store.is_empty(), "No certificates in CA bundle");
        store
    } else {
        RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned())
    };

    let mut provider = aws_lc_rs::default_provider();
    // The first group supplies the preferred TLS 1.3 key share. Keep ECDHE
    // available for TLS 1.2 and servers without hybrid key exchange.
    provider.kx_groups = vec![
        kx_group::X25519MLKEM768,
        kx_group::SECP384R1MLKEM1024,
        kx_group::SECP256R1MLKEM768,
        kx_group::X25519,
        kx_group::SECP256R1,
        kx_group::SECP384R1,
    ];
    let builder = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&version::TLS13, &version::TLS12])?
        .with_root_certificates(roots);
    if let Some((cert, key)) = identity {
        let chain = CertificateDer::pem_file_iter(cert)
            .context("Opening client certificate chain")?
            .collect::<Result<Vec<_>, _>>()
            .context("Reading client certificate chain")?;
        ensure!(!chain.is_empty(), "Missing client certificate");
        let key = PrivateKeyDer::from_pem_file(key).context("Reading PEM client private key")?;
        builder
            .with_client_auth_cert(chain, key)
            .context("Invalid client certificate or mismatched key")
    } else {
        Ok(builder.with_no_client_auth())
    }
}

pub async fn connect(options: &crate::login::Options) -> Result<(TlsStream<TcpStream>, String)> {
    let host = options.server.as_str();
    let port = options.port;
    let identity = options
        .client_cert
        .as_deref()
        .zip(options.client_key.as_deref());
    let name = ServerName::try_from(host.to_owned())?;
    let connector = TlsConnector::from(Arc::new(config(options.ca_file.as_deref(), identity)?));
    let limit = Duration::from_secs(20);
    let tcp = timeout(limit, TcpStream::connect((host, port)))
        .await
        .context("Connection timed out")?
        .context("Could not connect to IRC server")?;
    let tls = timeout(limit, connector.connect(name, tcp))
        .await
        .context("TLS handshake timed out")?
        .context("TLS handshake failed")?;
    let (_, session) = tls.get_ref();
    let version = match session.protocol_version() {
        Some(ProtocolVersion::TLSv1_3) => "TLS 1.3",
        Some(ProtocolVersion::TLSv1_2) => "TLS 1.2",
        _ => anyhow::bail!("Unexpected TLS version"),
    };
    let group = session
        .negotiated_key_exchange_group()
        .context("Missing negotiated group")?
        .name();
    Ok((tls, format!("{version} {group:?}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio_rustls::rustls::NamedGroup;

    #[test]
    fn only_authenticated_encryption_and_ephemeral_tls12() {
        use tokio_rustls::rustls::CipherSuite::*;
        let config = config(None, None).unwrap();
        let suites: Vec<_> = config
            .crypto_provider()
            .cipher_suites
            .iter()
            .map(|s| s.suite())
            .collect();
        assert_eq!(
            suites,
            [
                TLS13_AES_256_GCM_SHA384,
                TLS13_AES_128_GCM_SHA256,
                TLS13_CHACHA20_POLY1305_SHA256,
                TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
                TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
                TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
                TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
                TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
                TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
            ]
        );
    }

    #[test]
    fn hybrid_first_with_classical_compatibility() {
        let config = config(None, None).unwrap();
        let groups: Vec<_> = config
            .crypto_provider()
            .kx_groups
            .iter()
            .map(|g| g.name())
            .collect();
        assert_eq!(
            groups,
            [
                NamedGroup::X25519MLKEM768,
                NamedGroup::secp384r1MLKEM1024,
                NamedGroup::secp256r1MLKEM768,
                NamedGroup::X25519,
                NamedGroup::secp256r1,
                NamedGroup::secp384r1
            ]
        );
    }
}
