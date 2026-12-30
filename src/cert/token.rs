//! PKCS#11 discovery and TLS signing. No module or PIN can be supplied by a URI.
use super::{Entry, Kind, MAX, private_file};
use anyhow::{Context, Result, bail, ensure};
use aws_lc_rs::digest::{SHA256, SHA384, digest};
use cryptoki::{
    context::{CInitializeArgs, CInitializeFlags, Pkcs11},
    mechanism::Mechanism,
    object::{Attribute as A, AttributeType as T, KeyType, ObjectClass, ObjectHandle},
    session::{Session, UserType},
    slot::Slot,
    types::AuthPin,
};
use std::{
    env, fs,
    io::Read,
    path::Path,
    sync::{Arc, Mutex},
};
use tokio_rustls::rustls::{
    self, SignatureAlgorithm, SignatureScheme as Scheme,
    pki_types::CertificateDer,
    sign::{CertifiedKey, Signer, SigningKey},
};
use zeroize::Zeroizing;

#[derive(Clone, Default)]
struct Uri {
    token: Option<String>,
    serial: Option<String>,
    label: Option<String>,
    id: Option<Vec<u8>>,
}

fn decode(text: &str) -> Result<Vec<u8>> {
    let mut bytes = text.bytes();
    let mut out = vec![];
    while let Some(b) = bytes.next() {
        if b == b'%' {
            let mut digit = || {
                bytes
                    .next()
                    .and_then(|c| (c as char).to_digit(16))
                    .context("Invalid URI escape")
            };
            out.push((16 * digit()? + digit()?) as u8);
        } else {
            ensure!(
                b.is_ascii_graphic() && !matches!(b, b'?' | b'#' | b'/'),
                "Percent-encode PKCS#11 attributes"
            );
            out.push(b);
        }
    }
    ensure!(!out.is_empty(), "Empty PKCS#11 attribute");
    Ok(out)
}

impl Uri {
    fn parse(s: &str, kind: &str) -> Result<Self> {
        ensure!(
            s.len() <= 2048 && !s.contains(['?', '#']),
            "No PINs, queries or fragments in token URIs"
        );
        let mut uri = Self::default();
        let mut names = std::collections::BTreeSet::new();
        for field in s
            .strip_prefix("pkcs11:")
            .context("Expected pkcs11: URI")?
            .split(';')
        {
            let (name, v) = field
                .split_once('=')
                .context("Expected PKCS#11 attribute")?;
            ensure!(names.insert(name), "Duplicate PKCS#11 attribute");
            let data = decode(v)?;
            match name {
                "type" => ensure!(data == kind.as_bytes(), "Incorrect PKCS#11 object type"),
                "token" => uri.token = Some(String::from_utf8(data)?),
                "serial" => uri.serial = Some(String::from_utf8(data)?),
                "object" => uri.label = Some(String::from_utf8(data)?),
                "id" => uri.id = Some(data),
                _ => bail!("Unsupported PKCS#11 attribute"),
            }
        }
        ensure!(
            names.contains("type")
                && (uri.token.is_some() || uri.serial.is_some())
                && (uri.label.is_some() || uri.id.is_some()),
            "Specify token or serial, object or id, and type"
        );
        Ok(uri)
    }
    fn same_token(&self, obj: &Object) -> bool {
        self.token.as_ref().is_none_or(|s| s == &obj.token)
            && self.serial.as_ref().is_none_or(|s| s == &obj.serial)
            && self.id.as_ref().is_none_or(|s| s == &obj.id)
    }
}

#[derive(Clone)]
pub struct Selection {
    provider: Option<String>,
    hash: Option<Vec<u8>>,
    uris: Option<(Uri, Uri)>,
}

impl Selection {
    pub fn parse(
        provider: Option<String>,
        cert: Option<String>,
        key: Option<String>,
        hash: Option<&str>,
    ) -> Result<Option<Self>> {
        if provider.is_none() && cert.is_none() && key.is_none() && hash.is_none() {
            return Ok(None);
        }
        let provider = provider.map(|s| s.to_ascii_uppercase());
        ensure!(
            matches!(provider.as_deref(), None | Some("PEM" | "PKCS11")),
            "Expected PEM or PKCS11 provider"
        );
        let hash = hash.map(crate::config::thumbprint).transpose()?;
        ensure!(
            hash.as_ref().is_none_or(|b| b.len() >= 32),
            "Use a SHA-256 or SHA-512 fingerprint on Linux"
        );
        let uris = match (cert, key) {
            (Some(c), Some(k)) if provider.as_deref() != Some("PEM") => {
                Some((Uri::parse(&c, "cert")?, Uri::parse(&k, "private")?))
            }
            (None, None) if hash.is_some() => None,
            _ => bail!("Specify a fingerprint or both PKCS#11 URIs"),
        };
        Ok(Some(Self {
            provider,
            hash,
            uris,
        }))
    }
    pub(super) fn matches(&self, entry: &Entry) -> bool {
        if self
            .provider
            .as_deref()
            .is_some_and(|p| p != entry.provider())
            || self.hash.as_ref().is_some_and(|b| !entry.matches(b))
        {
            return false;
        }
        match (&self.uris, &entry.kind) {
            (_, Kind::YubiKey(_)) => false,
            (None, _) => true,
            (Some((cert, key)), Kind::Token(obj)) => {
                cert.same_token(obj)
                    && key.same_token(obj)
                    && cert.label.as_ref().is_none_or(|s| s == &obj.label)
            }
            _ => false,
        }
    }
}

pub(super) struct Object {
    login: Arc<Mutex<Option<Session>>>,
    module: Pkcs11,
    slot: Slot,
    token: String,
    serial: String,
    id: Vec<u8>,
    label: String,
}

pub(super) fn discover(path: &Path, entries: &mut Vec<Entry>) -> Result<()> {
    ensure!(
        path.is_absolute() && path.is_file(),
        "Expected absolute PKCS#11 module path"
    );
    let module = Pkcs11::new(path)?;
    module.initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK))?;
    let slots = module.get_slots_with_token()?;
    ensure!(slots.len() <= 64, "Too many PKCS#11 slots");
    for slot in slots {
        let info = module.get_token_info(slot)?;
        if !info.token_initialized() {
            continue;
        }
        // Scope one authenticated session to this discovery of this module
        // and token. Certificates still select and verify independent keys.
        let login = Arc::new(Mutex::new(None));
        let session = module.open_ro_session(slot)?;
        let template = [A::Class(ObjectClass::CERTIFICATE), A::Token(true)];
        for handle in session.find_objects(&template)? {
            ensure!(entries.len() < MAX, "Too many certificates");
            let mut label = String::new();
            let mut id = vec![];
            let mut der = vec![];
            for attr in session.get_attributes(handle, &[T::Label, T::Id, T::Value])? {
                match attr {
                    A::Label(bytes) => label = String::from_utf8_lossy(&bytes).into_owned(),
                    A::Id(bytes) => id = bytes,
                    A::Value(bytes) => der = bytes,
                    _ => {}
                }
            }
            if id.is_empty() || der.is_empty() || der.len() > 262144 {
                continue;
            }
            entries.push(Entry {
                label: format!("{} / {label} · id {}", info.label(), super::hex(&id)),
                der: der.into(),
                kind: Kind::Token(Object {
                    login: login.clone(),
                    module: module.clone(),
                    slot,
                    token: info.label().into(),
                    serial: info.serial_number().into(),
                    id,
                    label,
                }),
            });
        }
    }
    Ok(())
}

impl Object {
    pub(super) fn signer(
        &self,
        der: CertificateDer<'static>,
        selection: &Selection,
    ) -> Result<Arc<CertifiedKey>> {
        let leaf = webpki::EndEntityCert::try_from(&der).context("Invalid token certificate")?;
        let spki = leaf.subject_public_key_info();
        // Only accept uncompressed named curve SPKIs with a supported TLS scheme.
        let scheme = if spki.as_ref().starts_with(&[
            0x30, 0x59, 0x30, 0x13, 6, 7, 42, 134, 72, 206, 61, 2, 1, 6, 8, 42, 134, 72, 206, 61,
            3, 1, 7, 3, 66, 0, 4,
        ]) {
            Scheme::ECDSA_NISTP256_SHA256
        } else if spki.as_ref().starts_with(&[
            0x30, 0x76, 0x30, 0x10, 6, 7, 42, 134, 72, 206, 61, 2, 1, 6, 5, 43, 129, 4, 0, 34, 3,
            98, 0, 4,
        ]) {
            Scheme::ECDSA_NISTP384_SHA384
        } else {
            bail!("PKCS#11 requires a P-256 or P-384 client certificate");
        };
        let info = self.module.get_token_info(self.slot)?;
        ensure!(
            info.label() == self.token && info.serial_number() == self.serial,
            "PKCS#11 token changed"
        );
        let mut guard = self
            .login
            .lock()
            .map_err(|_| anyhow::anyhow!("Token session unavailable"))?;
        if guard.is_none() {
            let session = self.module.open_ro_session(self.slot)?;
            if let Some(path) = env::var_os("RUSTIK_PKCS11_PIN_FILE") {
                use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
                let path = Path::new(&path);
                ensure!(path.is_absolute(), "Use an absolute PIN file path");
                private_file(path)?;
                let mut pin = Zeroizing::new(String::new());
                let file = fs::OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                    .open(path)?;
                let meta = file.metadata()?;
                ensure!(
                    meta.is_file()
                        && meta.nlink() == 1
                        && meta.uid() == crate::linux::user_id()
                        && meta.mode() & 0o077 == 0,
                    "Expected private PIN file"
                );
                file.take(1025).read_to_string(&mut pin)?;
                ensure!(pin.len() <= 1024, "PIN file too long");
                let value = pin.trim_end_matches(['\n', '\r']);
                ensure!(
                    !value.is_empty() && !value.contains(['\0', '\n', '\r']),
                    "Invalid token PIN file"
                );
                session
                    .login(UserType::User, Some(&AuthPin::new(value.into())))
                    .context("PKCS#11 login failed")?;
            } else if info.login_required() {
                ensure!(
                    info.protected_authentication_path(),
                    "Set RUSTIK_PKCS11_PIN_FILE for this token"
                );
                session.login(UserType::User, None)?;
            }
            *guard = Some(session);
        }
        let session = guard.as_ref().context("Missing token session")?;
        let mut template = vec![
            A::Class(ObjectClass::PRIVATE_KEY),
            A::KeyType(KeyType::EC),
            A::Id(self.id.clone()),
            A::Sign(true),
        ];
        if let Some((_, uri)) = &selection.uris
            && let Some(label) = &uri.label
        {
            template.push(A::Label(label.as_bytes().to_vec()));
        }
        let keys = session.find_objects(&template)?;
        ensure!(
            keys.len() == 1,
            "Expected one signing key with the certificate ID"
        );
        let signer = HardwareKey {
            session: self.login.clone(),
            key: keys[0],
            scheme,
            der: der.clone(),
        };
        Ok(Arc::new(CertifiedKey::new(vec![der], Arc::new(signer))))
    }
}

#[derive(Clone)]
struct HardwareKey {
    session: Arc<Mutex<Option<Session>>>,
    key: ObjectHandle,
    scheme: Scheme,
    der: CertificateDer<'static>,
}
impl std::fmt::Debug for HardwareKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PKCS#11 EC signing key")
    }
}
impl SigningKey for HardwareKey {
    fn choose_scheme(&self, offered: &[Scheme]) -> Option<Box<dyn Signer>> {
        if offered.contains(&self.scheme) {
            Some(Box::new(self.clone()))
        } else {
            None
        }
    }
    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ECDSA
    }
}
impl Signer for HardwareKey {
    fn scheme(&self) -> Scheme {
        self.scheme
    }
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        let (hash, verifier) = match self.scheme {
            Scheme::ECDSA_NISTP256_SHA256 => (&SHA256, webpki::aws_lc_rs::ECDSA_P256_SHA256),
            _ => (&SHA384, webpki::aws_lc_rs::ECDSA_P384_SHA384),
        };
        let data = digest(hash, message);
        let signature = self
            .session
            .lock()
            .map_err(|_| rustls::Error::General("Token session unavailable".into()))?
            .as_ref()
            .ok_or_else(|| rustls::Error::General("Token session unavailable".into()))?
            .sign(&Mechanism::Ecdsa, self.key, data.as_ref())
            .map_err(|e| rustls::Error::General(format!("Token signing failed: {e}")))?;
        let error =
            || rustls::Error::General("Invalid token signature or mismatched certificate".into());
        if signature.len() != data.as_ref().len() * 2 {
            return Err(error());
        }
        // PKCS#11 returns fixed-width r || s. TLS expects two positive DER INTEGERs.
        let mut der = vec![0x30, 0];
        for part in signature.chunks_exact(signature.len() / 2) {
            let Some(start) = part.iter().position(|b| *b != 0) else {
                return Err(error());
            };
            let n = &part[start..];
            let pad = n[0] >> 7;
            der.extend([2, n.len() as u8 + pad]);
            if pad != 0 {
                der.push(0);
            }
            der.extend(n);
        }
        der[1] = (der.len() - 2) as u8;
        webpki::EndEntityCert::try_from(&self.der)
            .map_err(|_| error())?
            .verify_signature(verifier, message, &der)
            .map_err(|_| error())?;
        Ok(der)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selectors_are_typed_and_do_not_accept_secrets_or_module_paths() -> Result<()> {
        let uri = Uri::parse(
            "pkcs11:token=Test%20token;id=%00%ff;object=Lab;type=cert",
            "cert",
        )?;
        assert_eq!(uri.id, Some(vec![0, 255]));
        assert_eq!(uri.token.as_deref(), Some("Test token"));
        for bad in [
            "pkcs11:object=a;type=cert",
            "pkcs11:token=x;id=%;type=cert",
            "pkcs11:token=x;id=%1G;type=cert",
            "pkcs11:token=x;object=a;type=private",
            "pkcs11:token=x;object=a;type=cert?pin-value=123",
            "pkcs11:token=x;object=a;type=cert;module-path=evil",
            "pkcs11:token=x;object=a;type=cert;token=y",
        ] {
            assert!(Uri::parse(bad, "cert").is_err());
        }
        Ok(())
    }
    #[test]
    fn ambiguous_or_mixed_profiles_fail_closed() {
        let cert = "pkcs11:token=A;object=c;type=cert".to_string();
        let key = "pkcs11:token=A;object=k;type=private".to_string();
        assert!(Selection::parse(None, Some(cert.clone()), None, None).is_err());
        assert!(Selection::parse(Some("PEM".into()), Some(cert), Some(key), None).is_err());
        assert!(Selection::parse(None, None, None, Some(&"11".repeat(20))).is_err());
        assert!(
            Selection::parse(Some("unknown".into()), None, None, Some(&"11".repeat(32))).is_err()
        );
        for size in [32, 64] {
            assert!(Selection::parse(None, None, None, Some(&"ab".repeat(size))).is_ok());
        }
    }
}
