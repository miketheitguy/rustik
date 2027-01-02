//! Server-authenticated TLS with mandatory client support for hybrid key exchange.
mod deferred;
use crate::config::{Authentication, Config, Identity};
use anyhow::{Context, Result, ensure};
#[cfg(windows)]
use rustls_platform_verifier::BuilderVerifierExt;
use std::{sync::Arc, time::Duration};
use tokio::{net::TcpStream, time::timeout};
use tokio_rustls::{
    TlsConnector,
    client::TlsStream,
    rustls::{
        ClientConfig, ProtocolVersion,
        crypto::aws_lc_rs::{default_provider, kx_group},
        pki_types::ServerName,
        version,
    },
};

#[cfg(windows)]
pub fn windows_leaf(hash: &[u8]) -> Result<Vec<u8>> {
    use rustls_cng::store::{CertStore, CertStoreType};
    let store = CertStore::open(CertStoreType::CurrentUser, "MY")?;
    let certs = store.find_by_sha1(hash)?;
    ensure!(
        certs.len() == 1,
        "Expected one matching Windows certificate"
    );
    Ok(certs[0].as_der().to_vec())
}

#[cfg(windows)]
fn windows_identity(hash: &[u8]) -> Result<rustls_cng::config::CngCredentials> {
    use aws_lc_rs::digest::{SHA512, digest};
    use rustls_cng::{
        config::CngCredentials,
        store::{CertStore, CertStoreType},
    };
    let store =
        CertStore::open(CertStoreType::CurrentUser, "MY").context("Opening CurrentUser\\My")?;
    let found = match hash.len() {
        20 => store.find_by_sha1(hash),
        32 => store.find_by_sha256(hash),
        // Windows has no SHA-512 search selector. Hash public certificate DER
        // and acquire a private key only after resolving a unique match.
        64 => store.find_all().map(|mut certificates| {
            certificates.retain(|cert| digest(&SHA512, cert.as_der()).as_ref() == hash);
            certificates
        }),
        _ => anyhow::bail!("Invalid thumbprint length"),
    }
    .context("Searching CurrentUser\\My")?;
    ensure!(
        found.len() == 1,
        "Expected one certificate in CurrentUser\\My for ClientCertThumbprint, found {}",
        found.len()
    );
    let leaf = &found[0];
    let chain = leaf
        .as_chain_der()
        .context("Building Windows client certificate chain")?;
    ensure!(
        chain.first().is_some_and(|der| der == leaf.as_der()),
        "Missing selected certificate in chain"
    );
    // The KSP can prompt for user presence (Windows Hello or a hardware key).
    let key = crate::cert::windows::acquire_key(leaf, false)
        .context("Acquiring the selected certificate's CNG private key")?;
    Ok(CngCredentials {
        key,
        chain: chain.into_iter().map(Into::into).collect(),
    })
}

fn configured(options: &Config, deferred: Option<&deferred::Identity>) -> Result<ClientConfig> {
    let identity = match &options.auth {
        Authentication::External { identity, .. } => Some(identity),
        _ => None,
    };
    ensure!(
        matches!(identity, Some(Identity::YubiKey(_))) == deferred.is_some(),
        "Missing or unexpected YubiKey identity"
    );
    if let (Some(Identity::YubiKey(selection)), Some(u)) = (identity, deferred) {
        ensure!(
            selection.matches(u.cert.cert[0].as_ref()),
            "Unexpected client certificate"
        );
    }
    #[cfg(target_os = "linux")]
    let roots = options
        .server_roots
        .clone()
        .context("Linux system trust was not initialized")?;

    let mut provider = default_provider();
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
    #[cfg(windows)]
    let credentials = match identity {
        Some(Identity::Windows(hash)) => Some(windows_identity(hash)?),
        _ => None,
    };
    let versions = &[&version::TLS13, &version::TLS12][..];
    #[cfg(windows)]
    let versions = if let Some(ref c) = credentials
        && c.key.algorithm()? == "ML-DSA"
    {
        &versions[..1]
    } else {
        versions
    };
    let versions = if deferred.is_some_and(|u| u.algorithm == crate::vault::Algorithm::MlDsa87) {
        &versions[..1]
    } else {
        versions
    };
    let builder =
        ClientConfig::builder_with_provider(Arc::new(provider)).with_protocol_versions(versions)?;
    #[cfg(target_os = "linux")]
    let builder = builder.with_root_certificates(roots);
    #[cfg(all(windows, not(test)))]
    let builder = builder.with_platform_verifier()?;
    #[cfg(all(test, windows))]
    let builder = if let Some(root) = &options.test_root {
        // Loopback fixtures use an in-memory trust anchor, never the user's store.
        let verifier = rustls_platform_verifier::Verifier::new_with_extra_roots(
            [root.clone()],
            builder.crypto_provider().clone(),
        )?;
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier))
    } else {
        builder.with_platform_verifier()?
    };
    if let Some(u) = deferred {
        let mut config = builder.with_client_cert_resolver(Arc::new(
            tokio_rustls::rustls::sign::SingleCertAndKey::from(u.cert.clone()),
        ));
        config.resumption = tokio_rustls::rustls::client::Resumption::disabled();
        return Ok(config);
    }
    #[cfg(windows)]
    match credentials {
        Some(c) => Ok(
            builder.with_client_cert_resolver(Arc::new(crate::cert::windows::Resolver::new(c)?))
        ),
        None => Ok(builder.with_no_client_auth()),
    }
    #[cfg(not(windows))]
    match identity {
        Some(Identity::YubiKey(_)) => anyhow::bail!("Missing authorization"),
        #[cfg(target_os = "linux")]
        Some(Identity::Ready(key)) => Ok(builder.with_client_cert_resolver(Arc::new(
            tokio_rustls::rustls::sign::SingleCertAndKey::from(key.clone()),
        ))),
        #[cfg(target_os = "linux")]
        Some(Identity::Managed(_)) => anyhow::bail!("Unresolved client certificate"),
        Some(Identity::Pem { cert, key }) => {
            use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
            let chain = CertificateDer::pem_reader_iter(
                crate::certificate_file::open(cert).context("Opening client certificate chain")?,
            )
            .collect::<Result<Vec<_>, _>>()
            .context("Reading client certificate chain")?;
            ensure!(!chain.is_empty(), "Missing client certificate");
            let key = PrivateKeyDer::from_pem_reader(crate::certificate_file::open(key)?)
                .context("Reading PEM client private key")?;
            builder
                .with_client_auth_cert(chain, key)
                .context("Invalid client certificate or mismatched key")
        }
        None => Ok(builder.with_no_client_auth()),
    }
}

use tokio_rustls::rustls::{SignatureScheme, client::ResolvesClientCert, sign::CertifiedKey};

#[derive(Debug, Clone)]
pub struct Commit(tokio::sync::watch::Sender<bool>);
impl Commit {
    fn set(&self) {
        self.0.send_replace(true);
    }
    pub fn started(&self) -> bool {
        *self.0.borrow()
    }
    pub async fn wait(&self) {
        let _ = self.0.subscribe().wait_for(|started| *started).await;
    }
}

pub type Stop = Arc<tokio::sync::Notify>;

async fn stalled(stop: &Stop, committed: &Commit) -> std::io::Error {
    stop.notified().await;
    if committed.started() {
        std::future::pending::<()>().await;
    }
    std::io::ErrorKind::TimedOut.into()
}

// Stop racing conservatively at client certificate selection. The platform
// provider may require interactive consent during synchronous signing.
#[derive(Debug)]
struct ClientAuth(Arc<dyn ResolvesClientCert>, Commit);
impl ResolvesClientCert for ClientAuth {
    fn has_certs(&self) -> bool {
        self.0.has_certs()
    }
    fn resolve(&self, issuers: &[&[u8]], schemes: &[SignatureScheme]) -> Option<Arc<CertifiedKey>> {
        self.1.set();
        self.0.resolve(issuers, schemes)
    }
}

pub struct Handshake<'a> {
    options: &'a Config,
    locked: Option<crate::vault::Locked>,
    connector: Option<TlsConnector>,
    pub committed: Commit,
}

impl<'a> Handshake<'a> {
    pub fn new(options: &'a Config, locked: Option<crate::vault::Locked>) -> Result<Self> {
        let committed = Commit(tokio::sync::watch::channel(false).0);
        // Acquire a platform key at most once across all transport attempts.
        let connector = if locked.is_none() {
            let mut config = configured(options, None)?;
            if config.client_auth_cert_resolver.has_certs() {
                config.client_auth_cert_resolver = Arc::new(ClientAuth(
                    config.client_auth_cert_resolver,
                    committed.clone(),
                ));
            }
            Some(TlsConnector::from(Arc::new(config)))
        } else {
            None
        };
        Ok(Self {
            options,
            locked,
            connector,
            committed,
        })
    }

    pub async fn connect(
        &mut self,
        tcp: TcpStream,
        limit: Duration,
        stop: Stop,
    ) -> Result<(TlsStream<TcpStream>, String)> {
        let name = ServerName::try_from(self.options.server.clone())?;
        let tls = match &self.connector {
            None => {
                let identity = deferred::Identity::new(
                    self.locked.as_ref().context("Missing YubiKey identity")?,
                );
                let connector =
                    TlsConnector::from(Arc::new(configured(self.options, Some(&identity))?));
                identity
                    .connect(
                        connector,
                        name,
                        tcp,
                        limit,
                        &mut self.locked,
                        (stop, self.committed.clone()),
                    )
                    .await?
            }
            Some(connector) => tokio::select! {
                biased;
                result = timeout(limit, connector.connect(name, tcp)) => result
                    .context("TLS handshake timed out")?
                    .context("TLS handshake failed")?,
                error = stalled(&stop, &self.committed) => return Err(error.into()),
            },
        };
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio_rustls::rustls::NamedGroup;

    fn config() -> ClientConfig {
        let profile = crate::config::test_profile(r#"{"Server":"irc.example.org","Nick":"test"}"#);
        #[cfg(target_os = "linux")]
        let profile = Config {
            server_roots: Some(crate::linux::trust::load().unwrap()),
            ..profile
        };
        configured(&profile, None).unwrap()
    }

    #[test]
    fn only_authenticated_encryption_and_ephemeral_tls12() {
        use tokio_rustls::rustls::CipherSuite::*;
        let config = config();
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
        let config = config();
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
