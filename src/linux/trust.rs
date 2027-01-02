//! Snapshot Debian's system trust before filesystem confinement.
use anyhow::{Context, Result, ensure};
use std::{io::Read, os::unix::fs::MetadataExt, path::Path, sync::Arc};
use tokio_rustls::rustls::{
    RootCertStore,
    pki_types::{CertificateDer, pem::PemObject},
};

pub(super) const BUNDLE: &str = "/etc/ssl/certs/ca-certificates.crt";

pub(crate) fn load() -> Result<Arc<RootCertStore>> {
    let file = crate::certificate_file::open_checked(Path::new(BUNDLE), |file| {
        let meta = file.metadata()?;
        ensure!(
            meta.uid() == 0 && meta.mode() & 0o022 == 0,
            "System trust files and directories must be root-owned and protected from group and other writes"
        );
        Ok(())
    })
    .with_context(|| format!("Opening {BUNDLE}. Check the ca-certificates package"))?;
    parse(file).with_context(|| format!("Invalid system trust bundle at {BUNDLE}"))
}

fn parse(reader: impl Read) -> Result<Arc<RootCertStore>> {
    let mut roots = RootCertStore::empty();
    for cert in CertificateDer::pem_reader_iter(reader) {
        roots.add(cert.context("Reading a system CA certificate")?)?;
    }
    ensure!(!roots.is_empty(), "No system CA certificates");
    Ok(Arc::new(roots))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requires_a_nonempty_bundle_and_rejects_a_broken_certificate() -> Result<()> {
        assert!(parse(&b""[..]).is_err());
        assert!(parse(&b"not a certificate"[..]).is_err());
        let mut pem = rcgen::generate_simple_self_signed(vec!["test.invalid".into()])?
            .cert
            .pem();
        assert_eq!(parse(pem.as_bytes())?.len(), 1);
        pem.push_str("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n");
        assert!(parse(pem.as_bytes()).is_err());
        Ok(())
    }
}
