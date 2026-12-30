use super::*;
use base64::{Engine, engine::general_purpose::STANDARD};
use pkcs8::{
    EncryptedPrivateKeyInfo, PrivateKeyInfo,
    der::{Decode, Encode},
};
#[cfg(target_os = "linux")]
use tokio_rustls::rustls::{
    crypto::aws_lc_rs::default_provider, pki_types::PrivateKeyDer, sign::CertifiedKey,
};
#[cfg(target_os = "linux")]
use zeroize::Zeroize;
use zeroize::Zeroizing;

// A request pins the exact leaf shown at selection time, never a mutable list index.
#[derive(Clone)]
pub struct Export {
    der: CertificateDer<'static>,
    source: Source,
}
#[derive(Clone)]
enum Source {
    #[cfg(target_os = "linux")]
    File(PathBuf),
    #[cfg(target_os = "linux")]
    Created(crate::linux::Password),
    #[cfg(windows)]
    Windows,
}

impl Entry {
    pub(super) fn protection(&self) -> String {
        match &self.kind {
            Kind::YubiKey(_) => {
                "FIDO2 PRF · AES-256-GCM · one-use software signing · export disabled".into()
            }
            #[cfg(target_os = "linux")]
            Kind::File(..) => "File-backed PEM · password required for export".into(),
            #[cfg(target_os = "linux")]
            Kind::Token(_) => "PKCS#11 · protection managed by token · export disabled".into(),
            #[cfg(windows)]
            Kind::Windows => {
                windows::describe(&self.der).unwrap_or_else(|e| format!("Protection unknown · {e}"))
            }
        }
    }
}
impl Catalog {
    pub(super) fn export(&self, e: &Entry) -> Result<Edit> {
        let source = match &e.kind {
            Kind::YubiKey(_) => {
                bail!("YubiKey identities cannot be exported · use /cert yubikey add-backup")
            }
            #[cfg(target_os = "linux")]
            Kind::File(_, path) => {
                if let Some(file) = self.created.get(path) {
                    return Ok(Edit::Export(Export {
                        der: e.der.clone(),
                        source: Source::Created(file.clone()),
                    }));
                }
                Source::File(path.clone())
            }
            #[cfg(target_os = "linux")]
            Kind::Token(_) => bail!("PKCS#11 private keys cannot be exported"),
            #[cfg(windows)]
            Kind::Windows => {
                windows::exportable(&e.der)?;
                Source::Windows
            }
        };
        Ok(Edit::Export(Export {
            der: e.der.clone(),
            source,
        }))
    }
}

// Use the borrowed, in-place APIs to keep plaintext in a zeroizing buffer.
// This also avoids der's alloc-only RefToOwned code on the CFI toolchain.
fn encrypt(info: PrivateKeyInfo<'_>, password: &str) -> Result<Vec<u8>> {
    let mut salt = [0; 16];
    let mut iv = [0; 16];
    getrandom::fill(&mut salt)
        .and_then(|_| getrandom::fill(&mut iv))
        .map_err(|_| anyhow::anyhow!("Random generation failed"))?;
    let params = pkcs5::pbes2::Parameters::pbkdf2_sha256_aes256cbc(600_000, &salt, &iv)
        .map_err(|_| anyhow::anyhow!("Invalid PBES2 parameters"))?;
    let size = info
        .encoded_len()
        .map_err(|_| anyhow::anyhow!("Invalid key size"))?;
    let mut buf = Zeroizing::new(vec![
        0;
        usize::try_from(size)
            .map_err(|_| anyhow::anyhow!("Key too large"))?
            + 16
    ]);
    let len = info
        .encode_to_slice(&mut buf)
        .map_err(|_| anyhow::anyhow!("Invalid PKCS#8"))?
        .len();
    let encrypted_data = params
        .encrypt_in_place(password.as_bytes(), &mut buf, len)
        .map_err(|_| anyhow::anyhow!("PKCS#8 encryption failed"))?;
    let wrapped = EncryptedPrivateKeyInfo {
        encryption_algorithm: pkcs5::EncryptionScheme::Pbes2(params),
        encrypted_data,
    };
    let mut out = vec![0; encrypted_data.len() + 256];
    let n = wrapped
        .encode_to_slice(&mut out)
        .map_err(|_| anyhow::anyhow!("PKCS#8 encoding failed"))?
        .len();
    out.truncate(n);
    Ok(out)
}

fn pem(label: &str, data: &[u8]) -> String {
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in data.chunks(48) {
        STANDARD.encode_string(chunk, &mut out);
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----"));
    out
}

impl Export {
    pub fn render(&self, password: &str) -> Result<String> {
        ensure!(!password.is_empty(), "An export password is required");
        let encrypted = match &self.source {
            #[cfg(windows)]
            Source::Windows => {
                let der = windows::export(&self.der)?;
                encrypt(PrivateKeyInfo::from_der(der.as_bytes())?, password)?
            }
            #[cfg(target_os = "linux")]
            source => {
                let mut data = Zeroizing::new(vec![0; 262145]);
                let count = match source {
                    Source::File(path) => {
                        private_file(path)?;
                        let mut opts = fs::OpenOptions::new();
                        opts.read(true);
                        {
                            use std::os::unix::fs::OpenOptionsExt;
                            opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
                        }
                        let mut file = opts.open(path)?;
                        ensure!(file.metadata()?.is_file(), "Expected regular key file");
                        let mut n = 0;
                        while n < data.len() {
                            let read = file.read(&mut data[n..])?;
                            if read == 0 {
                                break;
                            }
                            n += read;
                        }
                        n
                    }
                    Source::Created(secret) => {
                        let pem = secret.as_str().as_bytes();
                        data[..pem.len()].copy_from_slice(pem);
                        pem.len()
                    }
                };
                ensure!(count < data.len(), "Key file too large");
                let mut key = PrivateKeyDer::from_pem_slice(&data[..count])?;
                let result = self.encrypt_file(&key, password);
                key.zeroize();
                result?
            }
        };
        Ok(format!(
            "{}\n{}",
            pem("ENCRYPTED PRIVATE KEY", &encrypted),
            pem("CERTIFICATE", &self.der)
        ))
    }

    #[cfg(target_os = "linux")]
    fn encrypt_file(&self, key: &PrivateKeyDer<'_>, password: &str) -> Result<Vec<u8>> {
        let signer =
            CertifiedKey::from_der(vec![self.der.clone()], key.clone_key(), &default_provider())?;
        signer
            .keys_match()
            .context("Private key does not match certificate")?;
        let spki = signer
            .key
            .public_key()
            .context("Missing signing key public information")?;
        let info = match key {
            PrivateKeyDer::Pkcs8(_) => PrivateKeyInfo::from_der(key.secret_der())
                .map_err(|_| anyhow::anyhow!("Invalid PKCS#8"))?,
            PrivateKeyDer::Pkcs1(_) | PrivateKeyDer::Sec1(_) => PrivateKeyInfo::new(
                pkcs8::SubjectPublicKeyInfoRef::from_der(spki.as_ref())
                    .map_err(|_| anyhow::anyhow!("Invalid public key"))?
                    .algorithm,
                key.secret_der(),
            ),
            _ => bail!("Unsupported private key format"),
        };
        encrypt(info, password)
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::{
        io::Write,
        process::{Command, Stdio},
    };

    #[test]
    #[ignore = "requires OpenSSL CLI"]
    fn openssl_reads_export() -> Result<()> {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
        let cert = rcgen::CertificateParams::default().self_signed(&key)?;
        let secret = crate::linux::Password::new(&Zeroizing::new(key.serialize_pem()), false)?;
        let target = Export {
            der: cert.der().clone(),
            source: Source::Created(secret),
        };
        let text = target.render("dummy-秘密")?;
        ensure!(
            text.starts_with("-----BEGIN ENCRYPTED PRIVATE KEY-----")
                && !text.contains("dummy-秘密"),
            "Incorrect export"
        );
        let mut proc = Command::new("openssl")
            .args([
                "pkey",
                "-passin",
                "pass:dummy-秘密",
                "-pubout",
                "-outform",
                "DER",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        proc.stdin
            .take()
            .context("Missing stdin")?
            .write_all(text.as_bytes())?;
        let result = proc.wait_with_output()?;
        let expected = tokio_rustls::rustls::server::ParsedCertificate::try_from(&target.der)?
            .subject_public_key_info();
        ensure!(
            result.status.success() && result.stdout == expected.as_ref(),
            "Wrong exported key"
        );
        Ok(())
    }
}
