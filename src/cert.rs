//! Public certificate catalogue. Only the startup profile can activate a signer.
use crate::config::Config;
#[cfg(windows)]
use crate::config::thumbprint;
#[cfg(target_os = "linux")]
use crate::config::{Authentication, Identity};
use anyhow::{Context, Result, bail, ensure};
use aws_lc_rs::digest::{SHA256, SHA512, digest};
use serde_json::{Map, Value};
use std::path::Path;
#[cfg(target_os = "linux")]
use std::{fs, io::Read, path::PathBuf};
use tokio_rustls::rustls::pki_types::CertificateDer;
#[cfg(target_os = "linux")]
use tokio_rustls::rustls::pki_types::pem::PemObject;
mod create;
mod export;
mod setup;
pub use export::Export;
pub use setup::Setup;
#[cfg(target_os = "linux")]
mod token;
#[cfg(windows)]
pub(crate) mod windows;
#[cfg(target_os = "linux")]
pub use token::Selection;

const MAX: usize = 128;
/// Expire on the twentieth UTC anniversary. Clamp leap day to the last
/// day of February if the target year skips it (for example, 2100).
pub(crate) fn expires(start: time::OffsetDateTime) -> Result<time::OffsetDateTime> {
    let year = start
        .year()
        .checked_add(20)
        .context("Invalid certificate lifetime")?;
    let end = start
        .replace_year(year)
        .or_else(|_| start.replace_day(28)?.replace_year(year))?;
    Ok(end)
}

#[test]
fn twenty_calendar_years_include_leap_days() -> Result<()> {
    use time::{Date, Month};
    for (from, day) in [(2024, 29), (2080, 28)] {
        let start = Date::from_calendar_date(from, Month::February, 29)?
            .with_hms(17, 30, 15)?
            .assume_utc();
        let end = expires(start)?;
        assert_eq!(end.to_calendar_date(), (from + 20, Month::February, day));
        assert_eq!(end.time(), start.time());
    }
    Ok(())
}
type Values = Map<String, Value>;
pub enum Edit {
    Info(Vec<String>),
    Export(Export),
    Clear,
    Select(Values),
}

enum Kind {
    YubiKey(crate::vault::Selection),
    #[cfg(target_os = "linux")]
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
    fn yubikey(record: crate::vault::Record) -> Self {
        Self {
            label: record.label,
            der: record.der.into(),
            kind: Kind::YubiKey(record.selection),
        }
    }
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
            Kind::YubiKey(_) => "YUBIKEY",
            #[cfg(target_os = "linux")]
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
    #[cfg(target_os = "linux")]
    created: std::collections::HashMap<PathBuf, crate::linux::Password>,
    enrolling: std::sync::Weak<()>,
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

#[cfg(target_os = "linux")]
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
    #[cfg(test)]
    pub(crate) fn test_slots() -> Result<Self> {
        let mut catalog = Self::default();
        for byte in [1u8, 2] {
            let der = vec![byte; 32];
            let hash = hex(digest(&SHA512, &der).as_ref());
            let selection = crate::vault::Selection::parse(
                &format!("YUBIKEY:{}", format!("{byte:02x}").repeat(32)),
                Some(&hash),
            )?;
            catalog.entries.push(Entry::yubikey(crate::vault::Record {
                selection,
                der,
                label: format!("Lab {byte}"),
            }));
        }
        Ok(catalog)
    }

    pub fn open(_base: &Path, config: &mut Config, notices: &mut Vec<String>) -> Result<Self> {
        #[cfg(windows)]
        let _ = config;
        let mut store = Self::default();
        #[cfg(target_os = "linux")]
        match folder(_base) {
            Ok(dir) => {
                config.linux.cert_dir = Some(dir.clone());
                store.providers.push(format!("PEM · {}", dir.display()));
                store.root = Some(dir.clone());
                if let Err(e) = store.scan(&dir, notices) {
                    notices.push(format!("Certificate directory · {e}"));
                }
                for e in &store.entries {
                    if let Kind::File(_, key) = &e.kind {
                        config.linux.managed_keys.push(key.clone());
                    }
                }
            }
            Err(e) => notices.push(format!("Certificate creation unavailable · {e}")),
        }
        #[cfg(windows)]
        {
            use rustls_cng::store::{CertStore, CertStoreType};
            store.providers.push(r"Windows · CurrentUser\My".into());
            store
                .providers
                .push("Creation options · software · vbs · hello · tpm · see /cert create".into());
            match CertStore::open(CertStoreType::CurrentUser, "MY")
                .and_then(|store| store.find_all())
            {
                Ok(certs) => {
                    for cert in certs.into_iter().take(MAX) {
                        store.entries.push(Entry {
                            der: cert.as_der().to_vec().into(),
                            label: windows::label(&cert),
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
            let mut prepare = |auth: &mut Authentication| -> Result<()> {
                let Authentication::External { identity, .. } = auth else {
                    return Ok(());
                };
                let Identity::Managed(selection) = identity else {
                    return Ok(());
                };
                let entry = store.resolve(selection)?;
                *identity = match &entry.kind {
                    Kind::YubiKey(_) => bail!("Expected a Linux token or PEM certificate"),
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
                Ok(())
            };
            for binding in &mut config.assignments.0 {
                if let Err(error) = prepare(&mut binding.auth) {
                    // Keep the unresolved Managed identity. TLS refuses it, while
                    // other networks and local assignment commands remain usable.
                    notices.push(format!(
                        "Certificate unavailable for {} · {error:#}",
                        binding.endpoint
                    ));
                }
            }
            if let Some(assigned) = config.assignments.lookup(&config.server, config.port) {
                config.auth = assigned.clone();
            } else {
                prepare(&mut config.auth)?;
            }
        }
        #[cfg(target_os = "linux")]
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
            store.entries.push(entry);
        }
        store
            .providers
            .push("YUBIKEY · USB FIDO2 PRF · /cert yubikey".into());
        match crate::config::data_dir()
            .and_then(|dir| crate::vault::scan(&dir, MAX.saturating_sub(store.entries.len())))
        {
            Ok(records) => store
                .entries
                .extend(records.into_iter().map(Entry::yubikey)),
            Err(e) => notices.push(format!("YubiKey identities · {e}")),
        }
        Ok(store)
    }

    #[cfg(target_os = "linux")]
    fn scan(&mut self, dir: &Path, notices: &mut Vec<String>) -> Result<()> {
        let mut paths = fs::read_dir(dir)?
            .take(MAX * 2 + 2)
            .collect::<std::io::Result<Vec<_>>>()?;
        ensure!(
            paths.len() <= MAX * 2 + 1,
            "Too many certificate directory entries. Review incomplete enrollments"
        );
        paths.sort_by_key(|entry| entry.file_name());
        for entry in paths {
            let path = entry.path();
            let label = entry.file_name().to_string_lossy().to_string();
            if !safe_name(&label) || check_dir(&path).is_err() {
                continue;
            }
            // The confined writer has no rename or unlink rights. Only recover
            // its own marked, unfinished transactions here, before confinement.
            if path.join(".rustik-pending").try_exists()?
                && !path.join(".rustik-complete").try_exists()?
            {
                let Ok(_lock) = crate::config::lock_store(&dir.join(".enroll")) else {
                    notices.push(format!("Enrollment in progress or locked · {label}"));
                    continue;
                };
                // A second scanner may have preserved this directory while
                // we waited. Never move a replacement or an unmarked directory.
                if !path.join(".rustik-pending").try_exists()? {
                    continue;
                }
                if !path.join(".rustik-complete").try_exists()? {
                    let mut nonce = [0u8; 16];
                    getrandom::fill(&mut nonce)
                        .map_err(|_| anyhow::anyhow!("Recovery name unavailable"))?;
                    let backup = format!(".incomplete-{label}-{}", hex(&nonce));
                    let dest = dir.join(&backup);
                    ensure!(!dest.try_exists()?, "Recovery name in use");
                    fs::rename(&path, &dest).context("Preserving interrupted enrollment")?;
                    notices.push(format!(
                        "Incomplete certificate preserved as {backup} · retry /cert create {label}"
                    ));
                    continue;
                }
            }
            let cert = path.join("certificate.pem");
            let key = path.join("private-key.pem");
            if private_file(&key).is_err() || !cert.symlink_metadata().is_ok_and(|m| m.is_file()) {
                notices.push(format!(
                    "Unusable certificate directory · {label} · inspect it or choose a new name"
                ));
                continue;
            }
            if let Ok(der) = read_cert(&cert) {
                ensure!(self.entries.len() < MAX, "At most 128 managed identities");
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
    fn create(
        root: &Path,
        name: &str,
        opts: &create::Options,
    ) -> Result<(Entry, crate::linux::Password)> {
        use rcgen::{CertificateParams, DnType, ExtendedKeyUsagePurpose, KeyUsagePurpose};
        use std::{
            io::Write,
            os::unix::fs::{DirBuilderExt, OpenOptionsExt},
        };
        ensure!(
            safe_name(name),
            "Use 1–48 ASCII letters, digits, underscores or hyphens"
        );
        let dir = root.join(name);
        let mut params = CertificateParams::default();
        params.distinguished_name = rcgen::DistinguishedName::new();
        for (id, v) in &opts.subject {
            let ty = match id {
                3 => DnType::CommonName,
                6 => DnType::CountryName,
                7 => DnType::LocalityName,
                8 => DnType::StateOrProvinceName,
                10 => DnType::OrganizationName,
                11 => DnType::OrganizationalUnitName,
                _ => bail!("Unknown subject field"),
            };
            params.distinguished_name.push(ty, v.clone());
        }
        let now = time::OffsetDateTime::now_utc();
        params.not_before =
            (now - time::Duration::minutes(5)).max(time::OffsetDateTime::UNIX_EPOCH);
        params.not_after = expires(params.not_before)?;
        params
            .extended_key_usages
            .push(ExtendedKeyUsagePurpose::ClientAuth);
        params.key_usages.push(KeyUsagePurpose::DigitalSignature);
        let pair = opts.algorithm.generate()?;
        let cert = params.self_signed(&pair)?;
        let pem = zeroize::Zeroizing::new(pair.serialize_pem());
        let protected = crate::linux::Password::new(&pem, true)?;
        let _lock = crate::config::lock_store(&root.join(".enroll"))?;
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
        write(&dir.join(".rustik-pending"), "")
            .context("Could not mark the new directory · inspect it or choose a new name")?;
        let save = || -> Result<()> {
            write(&path, &cert.pem())?;
            write(&key, &pem)?;
            write(&dir.join(".rustik-complete"), "")
        };
        save().context("Incomplete enrollment · restart for recovery before retrying")?;
        Ok((
            Entry {
                label: name.into(),
                der: cert.der().clone(),
                kind: Kind::File(path, key),
            },
            protected,
        ))
    }

    fn current(&self, values: &Values, base: &Path) -> Result<&Entry> {
        ensure!(
            values.get("Sasl").and_then(Value::as_str) == Some("EXTERNAL"),
            "No certificate selected"
        );
        if let Some(provider) = values
            .get("ClientCertProvider")
            .and_then(Value::as_str)
            .filter(|s| s.starts_with("YUBIKEY:"))
        {
            let selected = crate::vault::Selection::parse(
                provider,
                values.get("ClientCertThumbprint").and_then(Value::as_str),
            )?;
            return self.unique(|e| matches!(&e.kind,Kind::YubiKey(s) if s.provider()==provider && selected.matches(&e.der)));
        }
        #[cfg(windows)]
        let _ = base;
        #[cfg(target_os = "linux")]
        if let Some(file) = values.get("ClientCert").and_then(Value::as_str) {
            let path = base.join(file);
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

    fn select(&self, e: &Entry, base: &Path) -> Result<Edit> {
        #[cfg(windows)]
        let _ = base;
        let mut fields = Values::new();
        if let Kind::YubiKey(s) = &e.kind {
            fields.insert("ClientCertProvider".into(), s.provider().into());
            fields.insert("ClientCertThumbprint".into(), e.hash().into());
            return Ok(Edit::Select(fields));
        }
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
        Ok(Edit::Select(fields))
    }

    pub(crate) fn assignment_fields(&self, id: &str, base: &Path) -> Result<Values> {
        let i = id
            .parse::<usize>()
            .ok()
            .and_then(|n| n.checked_sub(1))
            .context("Use a certificate number from /cert list")?;
        let entry = self.entries.get(i).context("Unknown certificate number")?;
        let Edit::Select(fields) = self.select(entry, base)? else {
            bail!("Expected certificate selection")
        };
        Ok(fields)
    }

    fn yubikey_slot(&self, id: &str) -> Result<crate::vault::Selection> {
        let index = id
            .parse::<usize>()?
            .checked_sub(1)
            .context("Use /cert yubikey list")?;
        let entry = self.entries.get(index).context("Unknown certificate")?;
        let Kind::YubiKey(s) = &entry.kind else {
            bail!("Choose a YubiKey identity")
        };
        Ok(s.clone())
    }

    fn yubikey_choice(&self, args: &[&str]) -> Result<crate::vault::Choice> {
        use crate::vault::Choice;
        match args {
            [] => Ok(Choice::Auto),
            [arg] if arg.eq_ignore_ascii_case("new") => Ok(Choice::New),
            [arg]
                if let Some((key, id)) = arg.split_once('=')
                    && key.eq_ignore_ascii_case("reuse") =>
            {
                Ok(Choice::Reuse(self.yubikey_slot(id)?))
            }
            _ => bail!("Use [new|reuse=<number>] after the algorithm or backup source"),
        }
    }

    fn yubikey_create_options(
        &self,
        args: &[&str],
    ) -> Result<(crate::vault::Algorithm, crate::vault::Choice)> {
        use crate::vault::Algorithm;
        if let [first, rest @ ..] = args
            && let Some((key, value)) = first.split_once('=')
            && key.eq_ignore_ascii_case("alg")
        {
            let algorithm = match value.to_ascii_lowercase().as_str() {
                "p-384" => Algorithm::P384,
                "ml-dsa-87" => Algorithm::MlDsa87,
                _ => bail!("Use alg=P-384 or alg=ML-DSA-87"),
            };
            return Ok((algorithm, self.yubikey_choice(rest)?));
        }
        Ok((Algorithm::P384, self.yubikey_choice(args)?))
    }

    pub fn command(
        &mut self,
        args: &str,
        values: &Values,
        base: &Path,
        setup: &mut Setup,
        target: &Config,
    ) -> Result<Edit> {
        let words = args.split_whitespace().collect::<Vec<_>>();
        let op = words
            .first()
            .copied()
            .unwrap_or_default()
            .to_ascii_lowercase();
        let rest = words.get(1..).unwrap_or_default();
        let rows = match (op.as_str(), rest) {
            ("create", [name, args @ ..]) if name.eq_ignore_ascii_case("yubikey") => {
                let (alg, choice) = self.yubikey_create_options(args)?;
                self.yubikey(setup, target, crate::vault::Action::Create(alg), choice)?
            }
            ("yubikey", [cmd, id, rest @ ..]) if cmd.eq_ignore_ascii_case("add-backup") => {
                let source = self.yubikey_slot(id)?;
                let choice = self.yubikey_choice(rest)?;
                self.yubikey(setup, target, crate::vault::Action::Backup(source), choice)?
            }
            ("yubikey", [cmd]) if cmd.eq_ignore_ascii_case("list") || cmd.eq_ignore_ascii_case("status") => {
                let mut rows = vec!["YubiKey slots · select one with /cert select <number>".into()];
                rows.extend(self.entries.iter().enumerate()
                    .filter(|(_, e)| matches!(e.kind, Kind::YubiKey(_))).map(|(i, e)| e.summary(i)));
                rows
            }
            ("yubikey", _) => vec![
                "/connectcert ircs://host [ircs://host …] · share the selected certificate explicitly".into(),
                "/cert yubikey lock · end the 5 second unlock window".into(),
                "/cert create yubikey [alg=P-384|alg=ML-DSA-87] [new|reuse=<number>]".into(),
                "Default P-384 · ML-DSA-87 requires TLS 1.3 · reuse the only eligible credential automatically".into(),
                "/cert yubikey list · /cert yubikey add-backup <number> [new|reuse=<number>] · use a different key".into(),
                "USB FIDO2 PRF · PIN and touch · signs in memory · private key export disabled".into(),
                #[cfg(target_os="linux")]
                "Attach keys before startup. Select the device number in the local PIN dialog.".into(),
            ],
            ("setup", []) => self.methods(setup)?,
            ("later", []) => vec!["Certificate setup dismissed · /cert setup to reopen".into()],
            ("", []) => vec![
                "/cert assign <network|ircs://host[:port]> <number>".into(),
                "/cert assignments · /cert unassign <network|URL>".into(),
                "/cert yubikey · create or back up a FIDO2-protected identity".into(),
                "/cert setup · /cert later · /cert use (save the new certificate for EXTERNAL)"
                    .into(),
                "/cert create · /cert export [id] · encrypted PKCS#8 and certificate".into(),
                #[cfg(windows)]
                "/cert providers · /cert list · /cert show <number>".into(),
                #[cfg(windows)]
                "/cert select <number> · /cert fingerprint [id] · /cert clear".into(),
                #[cfg(target_os = "linux")]
                "/cert providers · /cert list · /cert show <id>".into(),
                #[cfg(target_os = "linux")]
                "/cert select <id> · /cert fingerprint [id] · /cert clear".into(),
            ],
            ("providers", []) => self.providers.clone(),
            ("list", []) if self.entries.is_empty() => {
                #[cfg(windows)]
                return Ok(Edit::Info(vec![
                    r"No certificates in CurrentUser\My · /cert create".into(),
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
            ("create", [name, ..]) => {
                ensure!(!setup.busy() && self.enrolling.upgrade().is_none(),"Certificate task already running");
                ensure!(self.entries.len() < MAX, "Certificate limit reached");
                // Keep quoted whitespace and subject values exactly as entered.
                let fields = args.trim_start()[words[0].len()..].trim_start()[name.len()..].trim_start();
                let options = create::Options::parse(name, fields)?;
                #[cfg(windows)]
                {
                    self.enroll(setup, target, options)?
                }
                #[cfg(target_os = "linux")]
                {
                    self.enroll_pem(setup,target,name,options)?
                }
            }
            ("create", _) => create::help(),
            ("export", []) => return self.export(self.current(values, base)?),
            ("show", []) => {
                let e = self.current(values, base)?;
                vec![
                    e.label.clone(),
                    e.protection(),
                    format!("SHA-512 · {}", e.hash()),
                    format!("SHA-256 · {}", hex(digest(&SHA256, &e.der).as_ref())),
                ]
            }
            ("clear", []) => return Ok(Edit::Clear),
            ("fingerprint", []) => {
                vec![format!("SHA-512 · {}", self.current(values, base)?.hash())]
            }
            ("use", []) => {
                let index = setup.selection(target, values)?;
                let entry = self.entries.get(index).context("Missing certificate")?;
                return self.select(entry, base);
            }
            ("show" | "select" | "export" | "fingerprint", [id]) => {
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
                if op == "fingerprint" {
                    return Ok(Edit::Info(vec![format!("SHA-512 · {}", e.hash())]));
                }
                if op == "export" {
                    return self.export(e);
                }
                if op == "select" {
                    return self.select(e, base);
                }
                vec![
                    e.summary(i),
                    e.protection(),
                    format!("SHA-512 · {}", e.hash()),
                    format!("SHA-256 · {}", hex(digest(&SHA256, &e.der).as_ref())),
                ]
            }
            _ => bail!("Use /cert for certificate commands"),
        };
        Ok(Edit::Info(rows))
    }
}

#[cfg(target_os = "linux")]
#[test]
fn unfinished_enrollment_is_preserved_and_retryable() -> Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    let root = std::env::temp_dir().join(format!("rustik-recovery-{}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&root)?;
    let dir = root.join("Lab");
    fs::DirBuilder::new().mode(0o700).create(&dir)?;
    fs::File::create_new(dir.join(".rustik-pending"))?;
    fs::write(dir.join("certificate.pem"), "interrupted")?;
    let mut notices = Vec::new();
    let guard = crate::config::lock_store(&root.join(".enroll"))?;
    Catalog::default().scan(&root, &mut notices)?;
    assert!(dir.exists());
    drop(guard);
    Catalog::default().scan(&root, &mut notices)?;
    assert!(!dir.exists());
    let saved = fs::read_dir(&root)?
        .filter_map(Result::ok)
        .find(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with(".incomplete-Lab-")
        })
        .context("Missing recovery directory")?;
    assert_eq!(
        fs::read_to_string(saved.path().join("certificate.pem"))?,
        "interrupted"
    );
    // An interruption before the marker leaves an empty directory. It is
    // indistinguishable from a user-created one, so report it and leave it alone.
    fs::DirBuilder::new().mode(0o700).create(&dir)?;
    notices.clear();
    Catalog::default().scan(&root, &mut notices)?;
    assert!(dir.is_dir());
    assert!(
        notices
            .iter()
            .any(|s| s.contains("Lab") && s.contains("inspect"))
    );
    fs::remove_dir_all(root)?;
    Ok(())
}
