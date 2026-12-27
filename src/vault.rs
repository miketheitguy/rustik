//! Portable FIDO2-wrapped client certificates. One immutable file per certificate and credential pair.
//! The saved profile pins both the certificate and the exact envelope before any prompt.
mod auth;
mod grace;
mod sign;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows::Token;
#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(target_os = "linux")]
use linux::Token;
#[cfg(test)]
mod tests;
use aes_gcm::{Aes256Gcm, KeyInit, aead::AeadInPlace};
use anyhow::{Context, Result, bail, ensure};
use auth::{Credential, Device};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};
use sign::Material;
pub use sign::{Algorithm, Unlocked};
use std::{
    fs,
    io::{Read, Write},
    path::Path,
    sync::Mutex,
};
use zeroize::Zeroizing;

type Secret = Zeroizing<Vec<u8>>;
const LIMIT: usize = 64 * 1024;
const DOMAIN: &[u8] = b"rustik.invalid\0IRC EXTERNAL\0FIDO2 PRF\0AES-256-GCM\0v2";
const VERSION: u8 = 2;
fn prf_input(cert: &[u8]) -> Result<[u8; 32]> {
    use tokio_rustls::rustls::{pki_types::CertificateDer, server::ParsedCertificate};
    let der = CertificateDer::from(cert);
    let spki = ParsedCertificate::try_from(&der)
        .context("Invalid certificate for PRF")?
        .subject_public_key_info();
    Ok(Sha256::new()
        .chain_update(b"rustik.irc.external.v1\0")
        .chain_update(spki.as_ref())
        .finalize()
        .into())
}

enum Target {
    Fresh(Vec<Vec<u8>>),
    Reuse(Credential),
}
static OP: Mutex<()> = Mutex::new(());

fn random<const N: usize>() -> Result<[u8; N]> {
    let mut out = [0; N];
    getrandom::fill(&mut out).map_err(|_| anyhow::anyhow!("Secure randomness unavailable"))?;
    Ok(out)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Header {
    version: u8,
    algorithm: Algorithm,
    cert: Vec<u8>,
    credential: Credential,
    salt: [u8; 32],
    nonce: [u8; 12],
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    header: Header,
    ciphertext: Vec<u8>,
}

impl Header {
    fn cipher(&self, prf: Secret) -> Result<Aes256Gcm> {
        let mut key = Zeroizing::new([0u8; 32]);
        hkdf::Hkdf::<Sha256>::new(Some(&self.salt), &prf)
            .expand(DOMAIN, &mut *key)
            .map_err(|_| anyhow::anyhow!("Key derivation failed"))?;
        Ok(Aes256Gcm::new((&*key).into()))
    }
}
impl Envelope {
    fn wrap(
        algorithm: Algorithm,
        cert: Vec<u8>,
        mut seed: Secret,
        token: &mut impl Device,
        target: Target,
    ) -> Result<Self> {
        let input = prf_input(&cert)?;
        let (credential, prf) = match target {
            Target::Fresh(exclude) => Credential::create(token, &exclude, &input)?,
            Target::Reuse(credential) => {
                let prf = credential
                    .evaluate(token, &input)
                    .context("Shared credential verification failed")?;
                (credential, prf)
            }
        };
        let header = Header {
            version: VERSION,
            algorithm,
            cert,
            credential,
            salt: random()?,
            nonce: random()?,
        };
        let cipher = header.cipher(prf)?;
        let tag = cipher
            .encrypt_in_place_detached(
                (&header.nonce).into(),
                &serde_json::to_vec(&header)?,
                &mut seed,
            )
            .map_err(|_| anyhow::anyhow!("Wrapping failed"))?;
        let mut ciphertext = std::mem::take(&mut *seed);
        ciphertext.extend_from_slice(&tag);
        let envelope = Self { header, ciphertext };
        // Check the AEAD round trip and key binding locally. Never cache this
        // grant. The first independent unlock verifies hardware reproducibility.
        let recovered = envelope.open_with(&cipher)?;
        Material::from_seed(algorithm, &recovered)?.bind(&envelope.header)?;
        Ok(envelope)
    }

    fn validate(&self) -> Result<()> {
        ensure!(
            self.header.version == VERSION
                && (1..=12288).contains(&self.header.cert.len())
                && self.ciphertext.len() == self.header.algorithm.length() + 16,
            "Invalid identity or unsupported version"
        );
        self.header.credential.key()?;
        prf_input(&self.header.cert)?;
        Ok(())
    }
    fn decrypt(&self, token: &mut impl Device) -> Result<Secret> {
        self.validate()?;
        let h = &self.header;
        let cipher = h.cipher(h.credential.evaluate(token, &prf_input(&h.cert)?)?)?;
        self.open_with(&cipher)
    }
    fn open_with(&self, cipher: &Aes256Gcm) -> Result<Secret> {
        let h = &self.header;
        let (ct, tag) = self.ciphertext.split_at(h.algorithm.length());
        let mut seed = Zeroizing::new(ct.to_vec());
        cipher
            .decrypt_in_place_detached(
                (&h.nonce).into(),
                &serde_json::to_vec(h)?,
                &mut seed,
                tag.into(),
            )
            .map_err(|_| anyhow::anyhow!("Identity authentication failed"))?;
        Ok(seed)
    }
    #[cfg(test)]
    fn unlock(&self, token: &mut impl Device) -> Result<Unlocked> {
        Material::from_seed(self.header.algorithm, &self.decrypt(token)?)?.bind(&self.header)
    }
}

#[derive(Clone)]
pub struct Selection {
    grace: grace::Grace,
    slot: String,
    fingerprint: [u8; 64],
}
impl Selection {
    pub fn parse(provider: &str, thumb: Option<&str>) -> Result<Self> {
        let slot = provider
            .strip_prefix("YUBIKEY:")
            .context("Invalid provider")?;
        ensure!(valid_slot(slot), "Invalid YubiKey identity ID");
        let hash = crate::config::thumbprint(thumb.context("Missing certificate fingerprint")?)?;
        Ok(Self {
            grace: Default::default(),
            slot: slot.into(),
            fingerprint: hash
                .try_into()
                .map_err(|_| anyhow::anyhow!("YubiKey requires SHA-512"))?,
        })
    }
    pub fn provider(&self) -> String {
        format!("YUBIKEY:{}", self.slot)
    }
    pub fn same_identity(&self, other: &Self) -> bool {
        self.slot == other.slot && self.fingerprint == other.fingerprint
    }
    pub fn lock(&self) {
        self.grace.lock()
    }
    pub fn matches(&self, der: &[u8]) -> bool {
        Sha512::digest(der)[..] == self.fingerprint
    }
    fn load(&self, root: &Path) -> Result<Envelope> {
        let envelope = read(root, &self.slot)?;
        ensure!(
            self.matches(&envelope.header.cert),
            "Certificate pin mismatch"
        );
        Ok(envelope)
    }
}
pub struct Record {
    pub selection: Selection,
    pub der: Vec<u8>,
    pub label: String,
}
fn record(slot: String, header: Header) -> Record {
    let credential = digest(&header.credential.id);
    Record {
        label: format!(
            "{:?} · credential {} · slot {}",
            header.algorithm,
            &credential[..12],
            &slot[..12]
        ),
        selection: Selection {
            grace: Default::default(),
            slot,
            fingerprint: Sha512::digest(&header.cert).into(),
        },
        der: header.cert,
    }
}
fn valid_slot(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}
fn digest(data: &[u8]) -> String {
    Sha256::digest(data)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}
fn read(root: &Path, slot: &str) -> Result<Envelope> {
    ensure!(valid_slot(slot), "Invalid slot");
    let path = root.join(format!("yubikey-{slot}.json"));
    let mut opts = fs::OpenOptions::new();
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.custom_flags(0x00200000); // FILE_FLAG_OPEN_REPARSE_POINT
    }
    let file = opts
        .read(true)
        .open(path)
        .context("Opening YubiKey identity")?;
    let meta = file.metadata()?;
    ensure!(
        meta.is_file() && meta.len() <= LIMIT as u64,
        "Invalid YubiKey file"
    );
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        ensure!(
            meta.file_attributes() & 0x400 == 0,
            "Unexpected reparse point"
        );
    }
    let mut data = Vec::new();
    file.take(LIMIT as u64 + 1).read_to_end(&mut data)?;
    ensure!(
        data.len() <= LIMIT && digest(&data) == slot,
        "YubiKey file changed"
    );
    let envelope: Envelope = serde_json::from_slice(&data)
        .context("Invalid or obsolete YubiKey file · version 2 required · use /cert clear or /cert unassign before re-enrollment")?;
    envelope.validate()?;
    Ok(envelope)
}
fn save(root: &Path, envelope: Envelope) -> Result<Record> {
    let data = serde_json::to_vec(&envelope)?;
    ensure!(data.len() <= LIMIT, "Identity too large");
    let slot = digest(&data);
    let mut opts = fs::OpenOptions::new();
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .write(true)
        .create_new(true)
        .open(root.join(format!("yubikey-{slot}.json")))?;
    file.write_all(&data)?;
    file.sync_all()?;
    drop(file);
    Ok(record(slot.clone(), read(root, &slot)?.header))
}
pub fn scan(root: &Path, limit: usize) -> Result<Vec<Record>> {
    let mut records = Vec::new();
    if !root.try_exists()? {
        return Ok(records);
    }
    for entry in fs::read_dir(root)? {
        if records.len() >= limit {
            break;
        }
        let name = entry?.file_name();
        if let Some(slot) = name
            .to_str()
            .and_then(|s| s.strip_prefix("yubikey-")?.strip_suffix(".json"))
            && valid_slot(slot)
            && let Ok(item) = read(root, slot)
        {
            records.push(record(slot.into(), item.header));
        }
    }
    records.sort_by(|a, b| a.selection.slot.cmp(&b.selection.slot));
    Ok(records)
}

pub enum Action {
    Create(Algorithm),
    Backup(Selection),
}
pub enum Choice {
    Auto,
    New,
    Reuse(Selection),
}

// Reuse by credential ID, never by manufacturer, model or USB path. Different
// certificates on a device each carry a copy of its public credential metadata.
fn choose(
    root: &Path,
    known: &[Selection],
    choice: Choice,
    source: Option<&Header>,
) -> Result<Target> {
    let mut credentials = std::collections::BTreeMap::new();
    let mut used = std::collections::BTreeSet::new();
    if let Some(h) = source {
        used.insert(h.credential.id.clone());
        credentials.insert(h.credential.id.clone(), h.credential.clone());
    }
    for slot in known {
        let h = slot.load(root)?.header;
        let credential = h.credential;
        if source.is_some_and(|s| s.cert == h.cert) {
            used.insert(credential.id.clone());
        }
        if let Some(previous) = credentials.insert(credential.id.clone(), credential.clone()) {
            ensure!(
                previous == credential,
                "Conflicting FIDO public keys for the same credential"
            );
        }
    }
    match choice {
        Choice::Reuse(selected) => {
            let credential = selected.load(root)?.header.credential;
            ensure!(
                !used.contains(&credential.id),
                "That credential already protects this certificate · use a different hardware key"
            );
            ensure!(
                credentials.get(&credential.id) == Some(&credential),
                "Unknown YubiKey credential"
            );
            return Ok(Target::Reuse(credential));
        }
        Choice::Auto => {
            let mut eligible = credentials.values().filter(|c| !used.contains(&c.id));
            if let Some(one) = eligible.next() {
                ensure!(
                    eligible.next().is_none(),
                    "Multiple YubiKey credentials · use reuse=<number> or new before CREATE"
                );
                return Ok(Target::Reuse(one.clone()));
            }
        }
        Choice::New => {}
    }
    Ok(Target::Fresh(credentials.into_keys().collect()))
}
fn reserve() -> Result<std::sync::MutexGuard<'static, ()>> {
    OP.try_lock()
        .map_err(|_| anyhow::anyhow!("YubiKey operation busy"))
}
fn wrap_and_save(
    root: &Path,
    algorithm: Algorithm,
    cert: Vec<u8>,
    seed: Secret,
    token: &mut impl Device,
    target: Target,
) -> Result<(Record, Option<String>)> {
    let result = Envelope::wrap(algorithm, cert, seed, token, target)
        .and_then(|envelope| save(root, envelope));
    let report = token.enrollment_report().map(str::to_owned);
    match (result, report) {
        (Err(error), Some(report)) => Err(error.context(report)),
        (result, report) => Ok((result?, report)),
    }
}

pub fn enroll(
    action: Action,
    choice: Choice,
    known: Vec<Selection>,
) -> Result<(Record, Option<String>)> {
    let _guard = reserve()?;
    let root = crate::config::data_dir()?;
    fs::create_dir_all(&root)?;
    match action {
        Action::Create(algorithm) => {
            let target = choose(&root, &known, choice, None)?;
            let mut token = Token::open("Create identity")?;
            let mut seed = Zeroizing::new(vec![0; algorithm.length()]);
            getrandom::fill(&mut seed)
                .map_err(|_| anyhow::anyhow!("Secure randomness unavailable"))?;
            let cert = Material::from_seed(algorithm, &seed)?.certificate()?;
            wrap_and_save(&root, algorithm, cert, seed, &mut token, target)
        }
        Action::Backup(selection) => {
            let source = selection.load(&root)?;
            let backup = choose(&root, &known, choice, Some(&source.header))?;
            let seed = source.decrypt(&mut Token::open("Unlock original identity for backup")?)?;
            let h = source.header;
            Material::from_seed(h.algorithm, &seed)?.bind(&h)?;
            let mut target = Token::open("Enroll a DIFFERENT backup key")?;
            wrap_and_save(&root, h.algorithm, h.cert, seed, &mut target, backup)
        }
    }
}

/// The pinned public certificate and a single deferred authorization. Preparing
/// this value never contacts the authenticator or consumes a grace-period grant.
pub struct Locked {
    pub cert: Vec<u8>,
    pub algorithm: Algorithm,
    grace: grace::Grace,
    open: Box<dyn FnOnce() -> Result<sign::Shared> + Send>,
}

impl Locked {
    pub async fn unlock(self) -> Result<Unlocked> {
        let key = self.grace.acquire(self.open).await?;
        ensure!(
            key.algorithm == self.algorithm
                && key
                    .cert
                    .cert
                    .first()
                    .is_some_and(|leaf| leaf.as_ref() == self.cert),
            "Unlocked identity differs from the requested client certificate"
        );
        Ok(key)
    }
}

impl Envelope {
    fn defer(
        self,
        grace: grace::Grace,
        decrypt: impl FnOnce(&Envelope) -> Result<Secret> + Send + 'static,
    ) -> Locked {
        Locked {
            cert: self.header.cert.clone(),
            algorithm: self.header.algorithm,
            grace,
            open: Box::new(move || {
                let seed = decrypt(&self)?;
                Material::from_seed(self.header.algorithm, &seed)?.shared(&self.header)
            }),
        }
    }
}

pub async fn prepare(options: &crate::config::Config) -> Result<Option<Locked>> {
    use crate::config::{Authentication, Identity};
    let Authentication::External {
        identity: Identity::YubiKey(selection),
        ..
    } = &options.auth
    else {
        return Ok(None);
    };
    ensure!(options.tls, "YubiKey requires TLS");
    let source = selection.clone();
    let envelope = tokio::task::spawn_blocking(move || source.load(&crate::config::data_dir()?))
        .await
        .context("Reading YubiKey identity")??;
    let title = format!(
        "Unlock Rustik for {}:{} · slot {} · 5 second grace period",
        options.server,
        options.port,
        &selection.slot[..12]
    );
    Ok(Some(envelope.defer(
        selection.grace.clone(),
        move |envelope| {
            let _guard = reserve()?;
            envelope.decrypt(&mut Token::open(&title)?)
        },
    )))
}
