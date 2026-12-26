//! Public certificate catalogue. Only the startup profile can activate a signer.
#[cfg(windows)]
use crate::config::thumbprint;
use crate::config::{Authentication, Config, Identity};
use anyhow::{Context, Result, bail, ensure};
use aws_lc_rs::digest::{SHA256, SHA512, digest};
use serde_json::{Map, Value};
use std::{
    fs,
    io::Read,
    path::{Path, PathBuf},
};
use tokio_rustls::rustls::pki_types::{CertificateDer, pem::PemObject};
#[cfg(target_os = "linux")]
mod token;
#[cfg(target_os = "linux")]
pub use token::Selection;

const MAX: usize = 128;
type Values = Map<String, Value>;
pub enum Edit {
    Info(Vec<String>),
    Clear,
    Select(Values),
}

enum Kind {
    File(PathBuf, PathBuf),
    #[cfg(target_os = "linux")]
    Token(token::Object),
    #[cfg(windows)]
    Windows,
}

struct Entry {
    label: String,
    der: CertificateDer<'static>,
    kind: Kind,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

impl Entry {
    fn hash(&self) -> String {
        hex(digest(&SHA512, &self.der).as_ref())
    }
    fn matches(&self, bytes: &[u8]) -> bool {
        let alg = match bytes.len() {
            32 => &SHA256,
            64 => &SHA512,
            _ => return false,
        };
        digest(alg, &self.der).as_ref() == bytes
    }
    fn provider(&self) -> &'static str {
        match self.kind {
            Kind::File(..) => "PEM",
            #[cfg(target_os = "linux")]
            Kind::Token(_) => "PKCS11",
            #[cfg(windows)]
            Kind::Windows => "Windows",
        }
    }
    fn summary(&self, i: usize) -> String {
        format!(
            "{} · {} · {} · {}…",
            i + 1,
            self.provider(),
            self.label,
            &self.hash()[..16]
        )
    }
}

#[derive(Default)]
pub struct Catalog {
    #[cfg(target_os = "linux")]
    root: Option<PathBuf>,
    // An explicit Windows PEM profile can show its own fingerprint, but
    // /cert list and /cert select operate only on the Personal store.
    #[cfg(windows)]
    configured_pem: Option<Entry>,
    entries: Vec<Entry>,
    providers: Vec<String>,
}

#[cfg(target_os = "linux")]
fn safe_name(name: &str) -> bool {
    (1..=48).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

#[cfg(target_os = "linux")]
fn folder(base: &Path) -> Result<PathBuf> {
    use std::os::unix::fs::DirBuilderExt;
    ensure!(base.is_absolute(), "Expected absolute profile path");
    let dir = base.join("certificates");
    if !dir.try_exists()? {
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
    }
    check_dir(&dir)?;
    Ok(dir)
}

#[cfg(target_os = "linux")]
fn check_dir(dir: &Path) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let meta = dir.symlink_metadata()?;
    ensure!(
        meta.is_dir(),
        "Expected a certificate directory without links"
    );
    ensure!(
        meta.uid() == crate::linux::user_id() && meta.mode() & 0o077 == 0,
        "Certificate directory must be private (0700)"
    );
    Ok(())
}

fn read_cert(path: &Path) -> Result<CertificateDer<'static>> {
    let file = fs::File::open(path)?;
    ensure!(file.metadata()?.is_file(), "Expected certificate file");
    let mut data = zeroize::Zeroizing::new(Vec::new());
    file.take(262145).read_to_end(&mut data)?;
    ensure!(data.len() <= 262144, "Certificate exceeds 256 KiB");
    Ok(CertificateDer::from_pem_slice(&data)?)
}

#[cfg(target_os = "linux")]
fn private_file(path: &Path) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let meta = path.symlink_metadata()?;
    ensure!(meta.is_file(), "Expected regular key file");
    ensure!(
        meta.uid() == crate::linux::user_id() && meta.nlink() == 1 && meta.mode() & 0o077 == 0,
        "Expected a private key owned by this user with no other links"
    );
    Ok(())
}

impl Catalog {
    pub fn open(_base: &Path, config: &mut Config, notices: &mut Vec<String>) -> Result<Self> {
        let mut store = Self::default();
        #[cfg(target_os = "linux")]
        match folder(_base) {
            Ok(dir) => {
                config.linux.cert_dir = Some(dir.clone());
                store.providers.push(format!("PEM · {}", dir.display()));
                store.root = Some(dir.clone());
                if let Err(e) = store.scan(&dir) {
                    notices.push(format!("Certificate directory · {e}"));
                }
            }
            Err(e) => notices.push(format!("Certificate creation unavailable · {e}")),
        }
        #[cfg(windows)]
        {
            use rustls_cng::store::{CertStore, CertStoreType};
            store.providers.push(r"Windows · CurrentUser\My".into());
            match CertStore::open(CertStoreType::CurrentUser, "MY")
                .and_then(|store| store.find_all())
            {
                Ok(certs) => {
                    for cert in certs.into_iter().take(MAX) {
                        store.entries.push(Entry {
                            der: cert.as_der().to_vec().into(),
                            label: "Personal".into(),
                            kind: Kind::Windows,
                        });
                    }
                }
                Err(e) => notices.push(format!("Personal store unavailable · {e}")),
            }
        }
        #[cfg(target_os = "linux")]
        {
            if let Some(module) = std::env::var_os("RUSTIK_PKCS11_MODULE") {
                store
                    .providers
                    .push(format!("PKCS11 · {}", Path::new(&module).display()));
                token::discover(Path::new(&module), &mut store.entries)
                    .context("Loading configured PKCS#11 module")?;
            }
            if let Authentication::External { identity, .. } = &mut config.auth
                && let Identity::Managed(selection) = identity
            {
                let entry = store.resolve(selection)?;
                *identity = match &entry.kind {
                    Kind::File(cert, key) => {
                        use tokio_rustls::rustls::{
                            crypto::aws_lc_rs::default_provider, pki_types::PrivateKeyDer,
                            sign::CertifiedKey,
                        };
                        private_file(key)?;
                        let signing = CertifiedKey::from_der(
                            vec![entry.der.clone()],
                            PrivateKeyDer::from_pem_file(key)?,
                            &default_provider(),
                        )
                        .with_context(|| format!("Loading identity {}", cert.display()))?;
                        Identity::Ready(std::sync::Arc::new(signing))
                    }
                    Kind::Token(token) => {
                        if let Some(dir) = std::env::var_os("RUSTIK_PKCS11_STORE") {
                            let dir = PathBuf::from(dir);
                            ensure!(
                                dir.is_absolute(),
                                "Expected absolute PKCS#11 token directory"
                            );
                            check_dir(&dir)?;
                            config.linux.token_store = Some(dir);
                        }
                        Identity::Ready(token.signer(entry.der.clone(), selection)?)
                    }
                };
            }
        }
        if let Authentication::External {
            identity: Identity::Pem { cert, key },
            ..
        } = &config.auth
            && !store
                .entries
                .iter()
                .any(|e| matches!(&e.kind,Kind::File(c,k) if c==cert && k==key))
        {
            let entry = Entry {
                label: "Configured PEM".into(),
                der: read_cert(cert)?,
                kind: Kind::File(cert.clone(), key.clone()),
            };
            #[cfg(windows)]
            {
                store.configured_pem = Some(entry);
            }
            #[cfg(target_os = "linux")]
            store.entries.push(entry);
        }
        Ok(store)
    }

    #[cfg(target_os = "linux")]
    fn scan(&mut self, dir: &Path) -> Result<()> {
        let mut paths = fs::read_dir(dir)?
            .take(MAX + 1)
            .collect::<std::io::Result<Vec<_>>>()?;
        ensure!(paths.len() <= MAX, "At most 128 managed identities");
        paths.sort_by_key(|entry| entry.file_name());
        for entry in paths {
            let path = entry.path();
            let label = entry.file_name().to_string_lossy().to_string();
            if !safe_name(&label) || check_dir(&path).is_err() {
                continue;
            }
            let cert = path.join("certificate.pem");
            let key = path.join("private-key.pem");
            if private_file(&key).is_err() || !cert.symlink_metadata().is_ok_and(|m| m.is_file()) {
                continue;
            }
            if let Ok(der) = read_cert(&cert) {
                self.entries.push(Entry {
                    label,
                    der,
                    kind: Kind::File(cert, key),
                });
            }
        }
        Ok(())
    }

    fn unique(&self, predicate: impl Fn(&Entry) -> bool) -> Result<&Entry> {
        let mut iter = self.entries.iter().filter(|item| predicate(item));
        let first = iter
            .next()
            .context("No matching certificate. Use /cert list")?;
        ensure!(iter.next().is_none(), "Ambiguous certificate selection");
        Ok(first)
    }
    #[cfg(target_os = "linux")]
    fn resolve(&self, selection: &Selection) -> Result<&Entry> {
        self.unique(|e| selection.matches(e))
    }
    #[cfg(target_os = "linux")]
    pub fn check(&self, selection: &Selection) -> Result<()> {
        self.resolve(selection).map(|_| ())
    }

    #[cfg(target_os = "linux")]
    fn create(&mut self, name: &str) -> Result<()> {
        use rcgen::{CertificateParams, DnType, ExtendedKeyUsagePurpose, KeyPair, KeyUsagePurpose};
        use std::{
            io::Write,
            os::unix::fs::{DirBuilderExt, OpenOptionsExt},
        };
        ensure!(
            safe_name(name),
            "Use 1–48 ASCII letters, digits, underscores or hyphens"
        );
        ensure!(self.entries.len() < MAX, "Certificate limit reached");
        let dir = self
            .root
            .as_ref()
            .context("Certificate folder unavailable")?
            .join(name);
        let mut params = CertificateParams::default();
        params.distinguished_name = rcgen::DistinguishedName::new();
        params
            .distinguished_name
            .push(DnType::CommonName, "rustik IRC client");
        let now = time::OffsetDateTime::now_utc();
        params.not_before = now - time::Duration::minutes(5);
        params.not_after = now + time::Duration::days(365);
        params
            .extended_key_usages
            .push(ExtendedKeyUsagePurpose::ClientAuth);
        params.key_usages.push(KeyUsagePurpose::DigitalSignature);
        let pair = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
        let cert = params.self_signed(&pair)?;
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&dir)
            .context("Create a new certificate name, existing files are never replaced")?;
        let write = |file: &Path, data: &str| -> Result<()> {
            let mut out = fs::OpenOptions::new()
                .mode(0o400)
                .write(true)
                .create_new(true)
                .open(file)?;
            out.write_all(data.as_bytes())?;
            out.sync_all()?;
            Ok(())
        };
        let key = dir.join("private-key.pem");
        let path = dir.join("certificate.pem");
        write(&path, &cert.pem())?;
        write(&key, &zeroize::Zeroizing::new(pair.serialize_pem()))?;
        self.entries.push(Entry {
            label: name.into(),
            der: cert.der().clone(),
            kind: Kind::File(path, key),
        });
        Ok(())
    }

    fn current(&self, values: &Values, base: &Path) -> Result<&Entry> {
        ensure!(
            values.get("Sasl").and_then(Value::as_str) == Some("EXTERNAL"),
            "No certificate selected"
        );
        if let Some(file) = values.get("ClientCert").and_then(Value::as_str) {
            let path = base.join(file);
            #[cfg(windows)]
            return self
                .configured_pem
                .as_ref()
                .filter(|e| matches!(&e.kind, Kind::File(c,_) if c==&path))
                .context("Configured PEM certificate unavailable");
            #[cfg(target_os = "linux")]
            return self.unique(|e| matches!(&e.kind,Kind::File(c,_) if c==&path));
        }
        #[cfg(target_os = "linux")]
        {
            let get = |name: &str| values.get(name).and_then(Value::as_str);
            let selection = Selection::parse(
                get("ClientCertProvider").map(Into::into),
                get("ClientCertUri").map(Into::into),
                get("ClientKeyUri").map(Into::into),
                get("ClientCertThumbprint"),
            )?
            .context("Missing selection")?;
            self.resolve(&selection)
        }
        #[cfg(windows)]
        {
            let hash = thumbprint(
                values
                    .get("ClientCertThumbprint")
                    .and_then(Value::as_str)
                    .context("Missing selection")?,
            )?;
            if hash.len() == 20 {
                let leaf = crate::tls::windows_leaf(&hash)?;
                return self.unique(|e| matches!(e.kind, Kind::Windows) && e.der.as_ref() == leaf);
            }
            self.unique(|e| matches!(e.kind, Kind::Windows) && e.matches(&hash))
        }
    }

    pub fn command(&mut self, args: &str, values: &Values, base: &Path) -> Result<Edit> {
        let words = args.split_whitespace().collect::<Vec<_>>();
        let op = words
            .first()
            .copied()
            .unwrap_or_default()
            .to_ascii_lowercase();
        let rest = words.get(1..).unwrap_or_default();
        let rows = match (op.as_str(), rest) {
            ("", []) => vec![
                #[cfg(windows)]
                "/cert providers · /cert list · /cert show <number>".into(),
                #[cfg(windows)]
                "/cert select <number> · /cert fingerprint · /cert clear".into(),
                #[cfg(target_os = "linux")]
                "/cert providers · /cert list · /cert show <id> · /cert create".into(),
                #[cfg(target_os = "linux")]
                "/cert select <id> · /cert fingerprint · /cert clear".into(),
            ],
            ("providers", []) => self.providers.clone(),
            ("list", []) if self.entries.is_empty() => {
                #[cfg(windows)]
                return Ok(Edit::Info(vec![
                    r"No certificates in CurrentUser\My · use rustik-cert.exe to create one".into(),
                ]));
                #[cfg(target_os = "linux")]
                vec!["No certificates · /cert create".into()]
            }
            ("list", []) => self
                .entries
                .iter()
                .enumerate()
                .map(|(i, e)| e.summary(i))
                .collect(),
            #[cfg(windows)]
            ("create", _) => bail!(
                r"/cert create is unsupported on Windows. Use rustik-cert.exe to create a certificate in CurrentUser\My"
            ),
            #[cfg(target_os = "linux")]
            ("create", [] | [_]) => vec![
                "Create a one-year P-256 client certificate and an unencrypted private PEM key."
                    .into(),
                "Confirm with /cert create <name> CREATE · existing files are never replaced"
                    .into(),
            ],
            #[cfg(target_os = "linux")]
            ("create", [name, "CREATE"]) => {
                self.create(name)?;
                vec![format!(
                    "Created {name} · /cert show {} · /cert select {}",
                    self.entries.len(),
                    self.entries.len()
                )]
            }
            ("clear", []) => return Ok(Edit::Clear),
            ("fingerprint", []) => {
                vec![format!("SHA-512 · {}", self.current(values, base)?.hash())]
            }
            ("show" | "select", [id]) => {
                #[cfg(windows)]
                let i = id
                    .parse::<usize>()
                    .ok()
                    .and_then(|n| n.checked_sub(1))
                    .context("On Windows, use a certificate number from /cert list")?;
                #[cfg(target_os = "linux")]
                let i = if let Ok(n) = id.parse::<usize>() {
                    n.checked_sub(1).context("Use /cert list")?
                } else {
                    let mut found = self
                        .entries
                        .iter()
                        .enumerate()
                        .filter(|(_, e)| e.label.eq_ignore_ascii_case(id));
                    let (i, _) = found.next().context("Unknown certificate name")?;
                    ensure!(found.next().is_none(), "Ambiguous name. Use /cert list");
                    i
                };
                let e = self.entries.get(i).context("Unknown certificate number")?;
                if op == "select" {
                    let mut fields = Values::new();
                    #[cfg(target_os = "linux")]
                    if let Kind::File(cert, key) = &e.kind
                        && !self.root.as_ref().is_some_and(|dir| cert.starts_with(dir))
                    {
                        for (name, file) in [("ClientCert", cert), ("ClientKey", key)] {
                            let path = file.strip_prefix(base).unwrap_or(file);
                            fields.insert(
                                name.into(),
                                path.to_str().context("Expected UTF-8 path")?.into(),
                            );
                        }
                        return Ok(Edit::Select(fields));
                    }
                    ensure!(
                        self.entries
                            .iter()
                            .filter(|a| a.provider() == e.provider() && a.der == e.der)
                            .count()
                            == 1,
                        "Duplicate certificate in provider"
                    );
                    fields.insert("ClientCertThumbprint".into(), e.hash().into());
                    #[cfg(target_os = "linux")]
                    fields.insert("ClientCertProvider".into(), e.provider().into());
                    return Ok(Edit::Select(fields));
                }
                vec![
                    e.summary(i),
                    format!("SHA-512 · {}", e.hash()),
                    format!("SHA-256 · {}", hex(digest(&SHA256, &e.der).as_ref())),
                ]
            }
            _ => bail!("Use /cert for certificate commands"),
        };
        Ok(Edit::Info(rows))
    }
}
