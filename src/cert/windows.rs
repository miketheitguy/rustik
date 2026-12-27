//! Native, per-user CNG enrollment. No shell, machine keys or trust-store updates.
#![allow(unsafe_code)]
use super::{
    Entry, Kind,
    create::{Algorithm, Options},
    hex,
};
use ::windows::{
    Win32::{Foundation::TPM_20_E_ATTRIBUTES, Security::Cryptography::*},
    core::{PCSTR, PCWSTR, PWSTR, s, w},
};
use anyhow::{Context, Result, ensure};
use aws_lc_rs::digest::{SHA256, digest};
use rustls_cng::{
    cert::CertContext,
    store::{CertStore, CertStoreType},
};
use std::{
    io,
    ptr::{from_ref, null_mut},
};
use windows_sys::Win32::{
    Foundation::LocalFree,
    Security::{
        Authorization::ConvertSidToStringSidA, GetTokenInformation, SECURITY_MAX_SID_SIZE,
        TOKEN_APPCONTAINER_INFORMATION, TOKEN_INFORMATION_CLASS, TOKEN_USER, TokenAppContainerSid,
        TokenUser,
    },
};
use zeroize::Zeroizing;

mod setup;
mod signing;
pub(super) use setup::options;

const SOFTWARE: &str = "Microsoft Software Key Storage Provider";
const HELLO: &str = "Microsoft Passport Key Storage Provider";
const TPM: &str = "Microsoft Platform Crypto Provider";
const PARAMETER_SET: PCWSTR = w!("ParameterSetName");

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}
fn token_sid(class: TOKEN_INFORMATION_CLASS) -> Result<Option<String>> {
    // Keep each header and its variable-length inline SID at a stable
    // address until ConvertSidToStringSidA finishes reading it.
    #[repr(C)]
    struct SidBuffer<T> {
        header: T,
        sid: [u8; SECURITY_MAX_SID_SIZE as usize],
    }
    let mut user = SidBuffer {
        header: TOKEN_USER::default(),
        sid: [0; SECURITY_MAX_SID_SIZE as usize],
    };
    let mut package = SidBuffer {
        header: TOKEN_APPCONTAINER_INFORMATION::default(),
        sid: [0; SECURITY_MAX_SID_SIZE as usize],
    };
    let (buffer, len) = if class == TokenAppContainerSid {
        ((&raw mut package).cast(), size_of_val(&package))
    } else {
        ensure!(class == TokenUser, "Unsupported token identity");
        ((&raw mut user).cast(), size_of_val(&user))
    };
    let mut written = 0;
    // GetCurrentProcessToken() in the Windows SDK is a pseudo-handle (-4).
    // SAFETY: the aligned output matches the token class and holds a full SID.
    // Both output pointers are valid for the call. The token is borrowed.
    if unsafe { GetTokenInformation((-4isize) as *mut _, class, buffer, len as u32, &mut written) }
        == 0
    {
        return Err(io::Error::last_os_error()).context("Reading Windows Hello token identity");
    }
    let sid = if class == TokenAppContainerSid {
        package.header.TokenAppContainer
    } else {
        user.header.User.Sid
    };
    if sid.is_null() {
        // TokenAppContainerSid succeeds with a null SID for desktop processes.
        ensure!(class == TokenAppContainerSid, "Missing Windows user SID");
        return Ok(None);
    }
    let mut text = null_mut();
    // SAFETY: the successful query's SID still lives in its original buffer.
    if unsafe { ConvertSidToStringSidA(sid, &mut text) } == 0 {
        return Err(io::Error::last_os_error()).context("Formatting Windows Hello token identity");
    }
    // SAFETY: Windows returned a NUL-terminated ASCII SID. Copy before
    // releasing its LocalAlloc allocation, including on conversion error.
    let sid = unsafe {
        let sid = std::ffi::CStr::from_ptr(text.cast())
            .to_str()
            .map(str::to_owned);
        LocalFree(text.cast());
        sid
    };
    Ok(Some(sid?))
}

fn passport_name(user: &str, app: Option<&str>, name: &str) -> String {
    // Passport requires the caller's AppContainer SID in the domain field
    // for isolated processes. Leave the GUID and subdomain fields empty.
    format!("{user}//{}//{name}", app.unwrap_or("rustik"))
}

fn container_name(provider: &str) -> Result<Vec<u16>> {
    let mut random = [0; 16];
    getrandom::fill(&mut random).map_err(|_| anyhow::anyhow!("Key name generation failed"))?;
    let name = format!("rustik-{}", hex(&random));
    // Use the same name for CNG and the certificate's key binding.
    if provider == HELLO {
        let user = token_sid(TokenUser)?.context("Missing Windows user SID")?;
        let app = token_sid(TokenAppContainerSid)?;
        return Ok(wide(&passport_name(&user, app.as_deref(), &name)));
    }
    Ok(wide(&name))
}

struct Provider(NCRYPT_PROV_HANDLE);
impl Provider {
    fn open(name: &[u16]) -> Result<Self> {
        ensure!(name.last() == Some(&0), "Unterminated provider name");
        let mut handle = NCRYPT_PROV_HANDLE::default();
        // SAFETY: name is terminated and the handle output is writable.
        unsafe { NCryptOpenStorageProvider(&mut handle, PCWSTR(name.as_ptr()), 0) }
            .context("NCryptOpenStorageProvider")?;
        Ok(Self(handle))
    }
    fn create(&self, name: &[u16], alg: PCWSTR, flags: u32) -> Result<PendingKey> {
        ensure!(name.last() == Some(&0), "Unterminated key name");
        let mut handle = NCRYPT_KEY_HANDLE::default();
        // SAFETY: live provider, static algorithm and terminated name. No overwrite flag.
        unsafe {
            NCryptCreatePersistedKey(
                self.0,
                &mut handle,
                alg,
                PCWSTR(name.as_ptr()),
                CERT_KEY_SPEC(0),
                NCRYPT_FLAGS(flags),
            )
        }
        .context("NCryptCreatePersistedKey")?;
        Ok(PendingKey {
            handle,
            keep: false,
        })
    }
    fn reopen(&self, name: &[u16]) -> Result<NCryptKey> {
        ensure!(name.last() == Some(&0), "Unterminated key name");
        let mut handle = NCRYPT_KEY_HANDLE::default();
        // SAFETY: name and provider remain live, output is writable.
        unsafe {
            NCryptOpenKey(
                self.0,
                &mut handle,
                PCWSTR(name.as_ptr()),
                CERT_KEY_SPEC(0),
                NCRYPT_FLAGS(0),
            )
        }
        .context("NCryptOpenKey for signing")?;
        Ok(NCryptKey::new_owned(handle.0))
    }
}
impl Drop for Provider {
    fn drop(&mut self) {
        // SAFETY: we own this open provider handle.
        unsafe {
            let _ = NCryptFreeObject(NCRYPT_HANDLE(self.0.0));
        }
    }
}

struct PendingKey {
    handle: NCRYPT_KEY_HANDLE,
    keep: bool,
}
impl Drop for PendingKey {
    fn drop(&mut self) {
        // SAFETY: only this newly created key is owned. Successful deletion frees its handle.
        unsafe {
            if self.keep || NCryptDeleteKey(self.handle, 0).is_err() {
                let _ = NCryptFreeObject(NCRYPT_HANDLE(self.handle.0));
            }
        }
    }
}

fn set(key: NCRYPT_KEY_HANDLE, name: PCWSTR, value: &[u8]) -> Result<()> {
    // SAFETY: internal callers supply live key handles and static NUL-terminated names.
    unsafe { NCryptSetProperty(NCRYPT_HANDLE(key.0), name, value, NCRYPT_FLAGS(0)) }
        .context("NCryptSetProperty")
}
fn property(handle: usize, name: PCWSTR) -> Result<Vec<u8>> {
    let mut bytes = vec![0u8; 2048];
    let mut n = 0;
    // SAFETY: fixed-capacity output, static property name and borrowed live object.
    unsafe {
        NCryptGetProperty(
            NCRYPT_HANDLE(handle),
            name,
            Some(&mut bytes),
            &mut n,
            Default::default(),
        )
    }
    .context("NCryptGetProperty")?;
    ensure!(n as usize <= bytes.len(), "Invalid CNG property length");
    bytes.truncate(n as usize);
    Ok(bytes)
}
fn number(key: usize, name: PCWSTR) -> Result<u32> {
    let raw = property(key, name)?;
    Ok(u32::from_ne_bytes(raw.as_slice().try_into()?))
}
fn string(key: usize, name: PCWSTR) -> Result<String> {
    let raw = property(key, name)?;
    ensure!(raw.len().is_multiple_of(2), "Invalid CNG string");
    let units: Vec<_> = raw
        .as_chunks::<2>()
        .0
        .iter()
        .map(|b| u16::from_le_bytes(*b))
        .take_while(|&u| u != 0)
        .collect();
    Ok(String::from_utf16(&units)?)
}

struct Details {
    provider: String,
    algorithm: String,
    policy: Option<u32>,
    isolated: Option<bool>,
    hardware: Option<bool>,
}
impl Details {
    fn read(key: usize) -> Result<Self> {
        let provider = usize::from_ne_bytes(
            property(key, NCRYPT_PROVIDER_HANDLE_PROPERTY)?
                .as_slice()
                .try_into()?,
        );
        let name = string(provider, NCRYPT_NAME_PROPERTY)?;
        let mut algorithm = string(key, NCRYPT_ALGORITHM_PROPERTY)?;
        if algorithm == "ML-DSA" {
            algorithm.push_str(&format!("-{}", string(key, PARAMETER_SET)?));
        } else if algorithm == "RSA" {
            algorithm.push_str(&format!("-{}", number(key, NCRYPT_LENGTH_PROPERTY)?));
        }
        let isolated = number(key, NCRYPT_USE_VIRTUAL_ISOLATION_PROPERTY)
            .ok()
            .map(|n| n != 0);
        let hardware = number(provider, NCRYPT_IMPL_TYPE_PROPERTY)
            .ok()
            .map(|n| n & NCRYPT_IMPL_HARDWARE_FLAG != 0);
        Ok(Self {
            provider: name,
            algorithm,
            policy: number(key, NCRYPT_EXPORT_POLICY_PROPERTY).ok(),
            isolated,
            hardware,
        })
    }
    fn summary(&self) -> String {
        let protection = match self.provider.as_str() {
            SOFTWARE => match self.isolated {
                Some(true) => "VBS protected",
                Some(false) => "software, no VBS",
                None => "VBS status unknown",
            },
            HELLO => "Windows Hello",
            TPM => "TPM",
            _ => "other KSP",
        };
        let policy = match self.policy {
            Some(0) => "non-exportable",
            Some(n) if n & NCRYPT_ALLOW_PLAINTEXT_EXPORT_FLAG != 0 => "plaintext export permitted",
            Some(n) if n & NCRYPT_ALLOW_EXPORT_FLAG != 0 => "encrypted export permitted",
            Some(_) => "restricted export",
            None => "export policy unknown",
        };
        let hardware = match self.hardware {
            Some(true) => "hardware provider",
            Some(false) => "software provider",
            None => "hardware status unknown",
        };
        format!(
            "{} · {} · {protection} · {hardware} · {policy}",
            self.provider, self.algorithm
        )
    }
}
fn find(der: &[u8]) -> Result<CertContext> {
    let store = CertStore::open(CertStoreType::CurrentUser, "MY")?;
    let mut certs = store.find_by_sha256(digest(&SHA256, der).as_ref())?;
    ensure!(
        certs.len() == 1 && certs[0].as_der() == der,
        "Expected a unique certificate in CurrentUser\\My"
    );
    Ok(certs.remove(0))
}
// rustls-cng owns the underlying Win32 context. Both Rust projections use
// the same native CERT_CONTEXT ABI. Never transfer ownership across this borrow.
fn context_ptr(cert: &CertContext) -> *const CERT_CONTEXT {
    from_ref(cert.inner()).cast()
}

pub(crate) fn acquire_key(cert: &CertContext, silent: bool) -> Result<NCryptKey> {
    let mut flags = CRYPT_ACQUIRE_ONLY_NCRYPT_KEY_FLAG;
    if silent {
        flags |= CRYPT_ACQUIRE_SILENT_FLAG;
    }
    let mut handle = HCRYPTPROV_OR_NCRYPT_KEY_HANDLE::default();
    let mut spec = CERT_KEY_SPEC::default();
    let mut owned = ::windows::core::BOOL::default();
    // SAFETY: the certificate and all three outputs live across this call.
    // No caching flags. The resulting signer can outlive the certificate context.
    unsafe {
        CryptAcquireCertificatePrivateKey(
            context_ptr(cert),
            flags,
            None,
            &mut handle,
            Some(&mut spec),
            Some(&mut owned),
        )
    }
    .context("CryptAcquireCertificatePrivateKey (CNG only)")?;
    ensure!(
        owned.as_bool(),
        "Windows returned a borrowed private key handle"
    );
    // ONLY_NCRYPT guarantees this is an owned CNG handle on success.
    let mut key = NCryptKey::new_owned(handle.0);
    ensure!(spec == CERT_NCRYPT_KEY_SPEC, "Expected a CNG key");
    key.set_silent(silent);
    Ok(key)
}

pub(super) fn label(cert: &CertContext) -> String {
    let mut buf = [0u16; 1024];
    // SAFETY: a live store or newly issued certificate owns the decoded CERT_INFO
    // and the subject blob. The output length counts u16 elements.
    let n = unsafe {
        CertNameToStrW(
            X509_ASN_ENCODING,
            &(*(*context_ptr(cert)).pCertInfo).Subject,
            CERT_X500_NAME_STR,
            Some(&mut buf),
        )
    };
    if n <= 1 || n as usize > buf.len() {
        return "Personal".into();
    }
    String::from_utf16_lossy(&buf[..n as usize - 1]).replace(char::is_control, " ")
}

pub(super) fn describe(der: &[u8]) -> Result<String> {
    let cert = find(der)?;
    let key = acquire_key(&cert, true)?;
    Ok(Details::read(key.inner())?.summary())
}

fn subject(opts: &Options) -> Vec<u8> {
    yasna::construct_der(|w| {
        w.write_sequence(|seq| {
            for (id, value) in &opts.subject {
                seq.next().write_set_of(|set| {
                    set.next().write_sequence(|rdn| {
                        rdn.next()
                            .write_oid(&yasna::models::ObjectIdentifier::from_slice(&[
                                2, 5, 4, *id,
                            ]));
                        if *id == 6 {
                            rdn.next().write_printable_string(value);
                        } else {
                            rdn.next().write_utf8_string(value);
                        }
                    })
                });
            }
        })
    })
}

fn algorithm(a: Algorithm) -> (PCWSTR, PCSTR, Option<u32>) {
    match a {
        Algorithm::P256 => (NCRYPT_ECDSA_P256_ALGORITHM, szOID_ECDSA_SHA256, None),
        Algorithm::P384 => (NCRYPT_ECDSA_P384_ALGORITHM, szOID_ECDSA_SHA384, None),
        Algorithm::P521 => (NCRYPT_ECDSA_P521_ALGORITHM, szOID_ECDSA_SHA512, None),
        Algorithm::Rsa2048 => (NCRYPT_RSA_ALGORITHM, szOID_RSA_SHA256RSA, Some(2048)),
        Algorithm::Rsa3072 => (NCRYPT_RSA_ALGORITHM, szOID_RSA_SHA384RSA, Some(3072)),
        Algorithm::Rsa4096 => (NCRYPT_RSA_ALGORITHM, szOID_RSA_SHA512RSA, Some(4096)),
        Algorithm::MlDsa(set) => (
            w!("ML-DSA"),
            match set {
                44 => s!("2.16.840.1.101.3.4.3.17"),
                65 => s!("2.16.840.1.101.3.4.3.18"),
                _ => s!("2.16.840.1.101.3.4.3.19"),
            },
            None,
        ),
    }
}

pub(super) fn create(opts: &Options) -> Result<Entry> {
    enroll(opts, |_| Ok(true))
}

fn enroll(opts: &Options, commit: impl FnOnce(&[u8]) -> Result<bool>) -> Result<Entry> {
    let (provider, flags) = match opts.provider.as_str() {
        "hello" => (HELLO, 0),
        "tpm" => (TPM, 0),
        "vbs" => (SOFTWARE, NCRYPT_USE_VIRTUAL_ISOLATION_FLAG),
        "software" if opts.exportable => (SOFTWARE, 0),
        "software" => (SOFTWARE, NCRYPT_PREFER_VIRTUAL_ISOLATION_FLAG),
        _ => anyhow::bail!("Unknown Windows provider"),
    };
    let mut prov_name = wide(provider);
    let ksp = Provider::open(&prov_name)?;
    let mut name = container_name(provider)?;
    let (alg, _, bits) = algorithm(opts.algorithm);
    let mut key = ksp.create(&name, alg, flags)?;
    let raw = key.handle;
    if let Some(bits) = bits {
        set(raw, NCRYPT_LENGTH_PROPERTY, &bits.to_ne_bytes())
            .context("NCryptSetProperty (RSA length)")?;
    }
    if let Algorithm::MlDsa(level) = opts.algorithm {
        let bytes: Vec<_> = wide(&level.to_string())
            .into_iter()
            .flat_map(u16::to_le_bytes)
            .collect();
        set(raw, PARAMETER_SET, &bytes).context("NCryptSetProperty (ML-DSA parameter set)")?;
    }
    set(
        raw,
        NCRYPT_KEY_USAGE_PROPERTY,
        &NCRYPT_ALLOW_SIGNING_FLAG.to_ne_bytes(),
    )
    .context("NCryptSetProperty (signing usage)")?;
    let policy = if opts.exportable {
        NCRYPT_ALLOW_EXPORT_FLAG
    } else {
        0
    };
    if provider == SOFTWARE {
        set(raw, NCRYPT_EXPORT_POLICY_PROPERTY, &policy.to_ne_bytes())
            .context("NCryptSetProperty (export policy)")?;
    }
    // SAFETY: the unfinalized, owned key is live.
    unsafe { NCryptFinalizeKey(raw, NCRYPT_FLAGS(0)) }.context("NCryptFinalizeKey")?;
    let verify = |handle| -> Result<()> {
        let details = Details::read(handle)?;
        ensure!(
            details.provider == provider && details.policy == Some(policy),
            "Cannot verify requested KSP and export policy"
        );
        ensure!(
            opts.provider != "vbs" || details.isolated == Some(true),
            "Required VBS protection could not be verified"
        );
        if let Algorithm::MlDsa(level) = opts.algorithm {
            ensure!(
                details.algorithm == format!("ML-DSA-{level}"),
                "ML-DSA parameter set mismatch"
            );
        }
        if let Some(bits) = bits {
            ensure!(
                number(handle, NCRYPT_LENGTH_PROPERTY)? == bits,
                "RSA length mismatch"
            );
        }
        Ok(())
    };
    verify(raw.0).context("Checking the new CNG key")?;
    let info = CRYPT_KEY_PROV_INFO {
        pwszContainerName: PWSTR(name.as_mut_ptr()),
        pwszProvName: PWSTR(prov_name.as_mut_ptr()),
        ..Default::default()
    };
    let cert = if provider == HELLO {
        let signing = ksp.reopen(&name)?;
        verify(signing.inner()).context("Checking the Windows Hello signing key")?;
        ensure!(
            signing.public_key_info()? == NCryptKey::new_borrowed(raw.0).public_key_info()?,
            "Reopened Windows Hello public key mismatch"
        );
        signing::issue(NCRYPT_KEY_HANDLE(signing.inner()), &info, opts)?
    } else {
        signing::issue(raw, &info, opts)?
    };
    let store = CertStore::open(CertStoreType::CurrentUser, "MY")?;
    let mut inserted = null_mut();
    // SAFETY: store and source context remain live. We own the newly inserted reference.
    unsafe {
        CertAddCertificateContextToStore(
            Some(HCERTSTORE(store.inner())),
            context_ptr(&cert),
            CERT_STORE_ADD_NEW,
            Some(&mut inserted),
        )
    }
    .context("Adding certificate to CurrentUser\\My")?;
    let check = || -> Result<()> {
        let stored = find(cert.as_der())?;
        let reopened =
            acquire_key(&stored, false).context("Reopening the stored certificate key")?;
        verify(reopened.inner()).context("Checking the stored CNG key")?;
        ensure!(
            string(reopened.inner(), NCRYPT_NAME_PROPERTY)? == string(raw.0, NCRYPT_NAME_PROPERTY)?
                && reopened.public_key_info()?
                    == NCryptKey::new_borrowed(raw.0).public_key_info()?,
            "Stored certificate key mismatch"
        );
        Ok(())
    };
    let result = check().and_then(|()| commit(cert.as_der()));
    if !matches!(result, Ok(true)) {
        // SAFETY: consumes the sole reference returned by our ADD_NEW, even on failure.
        unsafe { CertDeleteCertificateFromStore(inserted) }
            .context("Unable to roll back certificate insertion")?;
        result?;
    } else {
        drop(CertContext::new_owned(inserted.cast()));
        key.keep = true;
    }
    Ok(Entry {
        label: label(&cert),
        der: cert.as_der().to_vec().into(),
        kind: Kind::Windows,
    })
}

pub(super) fn exportable(der: &[u8]) -> Result<CertContext> {
    let cert = find(der)?;
    let key = acquire_key(&cert, true)?;
    let details = Details::read(key.inner())?;
    ensure!(
        details.provider == SOFTWARE
            && details
                .policy
                .is_some_and(|p| p & NCRYPT_ALLOW_EXPORT_FLAG != 0),
        "Not an exportable Software KSP key"
    );
    let leaf = rustls::pki_types::CertificateDer::from(der);
    let spki = rustls::server::ParsedCertificate::try_from(&leaf)?.subject_public_key_info();
    ensure!(
        key.public_key_info()? == spki.as_ref(),
        "Private key does not match certificate"
    );
    Ok(cert)
}

struct MemoryStore(HCERTSTORE);
impl Drop for MemoryStore {
    fn drop(&mut self) {
        // SAFETY: sole owner of this temporary memory store.
        unsafe {
            let _ = CertCloseStore(Some(self.0), 0);
        }
    }
}

// Ask Windows for an encrypted-only backup of this one key. The random
// transport password never leaves memory. Rewrap with the same PBES2
// parameters and UTF-8 password encoding used for file-backed identities.
pub(super) fn export(der: &[u8]) -> Result<pkcs8::der::SecretDocument> {
    use pkcs8::{EncryptedPrivateKeyInfo, der::Decode};
    let cert = exportable(der)?;
    // SAFETY: memory store provider takes no input parameters.
    let store = MemoryStore(unsafe {
        CertOpenStore(
            CERT_STORE_PROV_MEMORY,
            Default::default(),
            None,
            Default::default(),
            None,
        )
    }?);
    // SAFETY: both objects are live, no extra reference requested.
    unsafe {
        CertAddCertificateContextToStore(
            Some(store.0),
            context_ptr(&cert),
            CERT_STORE_ADD_NEW,
            None,
        )
    }?;
    let mut random = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *random).map_err(|_| anyhow::anyhow!("Random generation failed"))?;
    let password = Zeroizing::new(hex(&random[..]));
    let wide_password = Zeroizing::new(wide(&password));
    let params = PKCS12_PBES2_EXPORT_PARAMS {
        dwSize: size_of::<PKCS12_PBES2_EXPORT_PARAMS>() as u32,
        pwszPbes2Alg: PWSTR(PKCS12_PBES2_ALG_AES256_SHA256.0.cast_mut()),
        ..Default::default()
    };
    let backup = |blob: &mut CRYPT_INTEGER_BLOB| -> Result<()> {
        // SAFETY: the first call sizes a null buffer. The second uses that exact capacity.
        unsafe {
            PFXExportCertStoreEx(
                store.0,
                blob,
                PCWSTR(wide_password.as_ptr()),
                std::ptr::from_ref(&params).cast(),
                EXPORT_PRIVATE_KEYS
                    | REPORT_NO_PRIVATE_KEY
                    | REPORT_NOT_ABLE_TO_EXPORT_PRIVATE_KEY
                    | PKCS12_EXPORT_PBES2_PARAMS,
            )
        }
        .context("Encrypted Windows key export failed")
    };
    let mut blob = CRYPT_INTEGER_BLOB::default();
    backup(&mut blob)?;
    ensure!(
        (1..=1048576).contains(&blob.cbData),
        "Unexpected backup size"
    );
    let mut data = Zeroizing::new(vec![0u8; blob.cbData as usize]);
    blob.pbData = data.as_mut_ptr();
    backup(&mut blob)?;
    let wrapped = shrouded_key(
        data.get(..blob.cbData as usize)
            .context("Invalid backup length")?,
    )?;
    Ok(EncryptedPrivateKeyInfo::from_der(&wrapped)?.decrypt(password.as_bytes())?)
}

// RFC 7292: accept exactly one pkcs8ShroudedKeyBag from the data safes.
// Encrypted certificate bags aren't needed since we already have the leaf.
fn shrouded_key(data: &[u8]) -> Result<Vec<u8>> {
    use yasna::{Tag, parse_der};
    let unpack = |ci: &[u8]| {
        parse_der(ci, |r| {
            r.read_sequence(|seq| {
                let oid = seq.next().read_oid()?;
                if *oid.components() != [1, 2, 840, 113549, 1, 7, 1] {
                    seq.next().read_der()?;
                    return Ok(None);
                }
                seq.next()
                    .read_tagged(Tag::context(0), |r| r.read_bytes())
                    .map(Some)
            })
        })
    };
    let ci = parse_der(data, |r| {
        r.read_sequence(|seq| {
            seq.next().read_u64()?;
            let ci = seq.next().read_der()?;
            seq.read_optional(|r| r.read_der())?;
            Ok(ci)
        })
    })?;
    let safe = unpack(&ci)?.context("Missing authenticated safe")?;
    let mut keys = Vec::new();
    for ci in parse_der(&safe, |r| r.collect_sequence_of(|r| r.read_der()))? {
        let Some(contents) = unpack(&ci)? else {
            continue;
        };
        parse_der(&contents, |r| {
            r.read_sequence_of(|bag| {
                bag.read_sequence(|seq| {
                    let id = seq.next().read_oid()?;
                    let value = seq.next().read_tagged(Tag::context(0), |r| r.read_der())?;
                    if *id.components() == [1, 2, 840, 113549, 1, 12, 10, 1, 2] {
                        keys.push(value);
                    }
                    seq.read_optional(|r| r.read_der())?;
                    Ok(())
                })
            })
        })?;
    }
    ensure!(keys.len() == 1, "Expected one encrypted PKCS#8 key");
    Ok(keys.remove(0))
}

use rustls_cng::{config::CngCredentials, key::NCryptKey, signer::CngSigningKey};
use std::sync::Arc;
use tokio_rustls::rustls::{
    self, SignatureScheme,
    pki_types::SubjectPublicKeyInfoDer,
    sign::{CertifiedKey, Signer, SigningKey},
};

#[derive(Debug)]
pub(crate) struct Resolver(Arc<CertifiedKey>);
impl Resolver {
    pub(crate) fn new(c: CngCredentials) -> Result<Self> {
        let signer: Arc<dyn SigningKey> = if c.key.algorithm()? == "ML-DSA" {
            let scheme = match string(c.key.inner(), PARAMETER_SET)?.as_str() {
                "44" => SignatureScheme::ML_DSA_44,
                "65" => SignatureScheme::ML_DSA_65,
                "87" => SignatureScheme::ML_DSA_87,
                _ => anyhow::bail!("Unknown CNG ML-DSA parameter set"),
            };
            Arc::new(MlDsa {
                spki: c.key.public_key_info()?,
                key: c.key,
                scheme,
            })
        } else {
            Arc::new(CngSigningKey::new(c.key)?)
        };
        let certified = CertifiedKey::new(c.chain, signer);
        certified
            .keys_match()
            .context("CNG key does not match certificate")?;
        Ok(Self(Arc::new(certified)))
    }
}
impl rustls::client::ResolvesClientCert for Resolver {
    fn has_certs(&self) -> bool {
        true
    }
    fn resolve(
        &self,
        _issuers: &[&[u8]],
        schemes: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        self.0.key.choose_scheme(schemes).map(|_| self.0.clone())
    }
}

#[derive(Clone, Debug)]
struct MlDsa {
    key: NCryptKey,
    scheme: SignatureScheme,
    spki: Vec<u8>,
}
impl SigningKey for MlDsa {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        offered
            .contains(&self.scheme)
            .then(|| Box::new(self.clone()) as Box<dyn Signer>)
    }
    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        Some(self.spki.as_slice().into())
    }
    // No legacy TLS 1.2 SignatureAlgorithm exists for this TLS 1.3 scheme.
    fn algorithm(&self) -> rustls::SignatureAlgorithm {
        rustls::SignatureAlgorithm::Unknown(0xff)
    }
}
impl Signer for MlDsa {
    fn scheme(&self) -> SignatureScheme {
        self.scheme
    }
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        let expected = match self.scheme {
            SignatureScheme::ML_DSA_44 => 2420,
            SignatureScheme::ML_DSA_65 => 3309,
            SignatureScheme::ML_DSA_87 => 4627,
            _ => return Err(rustls::Error::General("Invalid ML-DSA scheme".into())),
        };
        signing::sign_ml_dsa(NCRYPT_KEY_HANDLE(self.key.inner()), message, expected)
            .map_err(|e| rustls::Error::General(format!("CNG ML-DSA signing failed ({e:#})")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::client::ResolvesClientCert;

    #[test]
    fn only_passport_uses_qualified_names() -> Result<()> {
        let sid = token_sid(TokenUser)?.context("Missing user SID")?;
        let app = token_sid(TokenAppContainerSid)?;
        ensure!(sid.starts_with("S-1-"), "Expected a Windows user SID");
        for provider in [HELLO, SOFTWARE, TPM] {
            let first = container_name(provider)?;
            assert!(first != container_name(provider)?);
            let name = String::from_utf16(first.strip_suffix(&[0]).context("Missing terminator")?)?;
            let prefix = if provider == HELLO {
                let domain = app.as_deref().unwrap_or("rustik");
                format!("{sid}//{domain}//rustik-")
            } else {
                "rustik-".to_string()
            };
            let suffix = name
                .strip_prefix(&prefix)
                .context("Wrong container namespace")?;
            assert_eq!(suffix.len(), 32);
            assert!(suffix.bytes().all(|b| b.is_ascii_hexdigit()));
        }
        Ok(())
    }

    #[test]
    fn passport_domain_is_scoped_to_the_process_identity() {
        assert_eq!(
            passport_name("S-1-5-21-42", None, "rustik-a"),
            "S-1-5-21-42//rustik//rustik-a"
        );
        assert_eq!(
            passport_name("S-1-5-21-42", Some("S-1-15-2-17"), "rustik-b"),
            "S-1-5-21-42//S-1-15-2-17//rustik-b"
        );
    }

    #[test]
    #[ignore = "run via tests/hello_appcontainer.py in an isolated process"]
    fn hello_appcontainer_preflight() -> Result<()> {
        crate::windows_security::initialize()?;
        let app = token_sid(TokenAppContainerSid)?.context("Expected AppContainer token")?;
        ensure!(
            app.starts_with("S-1-15-2-"),
            "Unexpected AppContainer identity"
        );
        only_passport_uses_qualified_names()?;
        hello_preflight()
    }

    #[test]
    #[ignore = "requires Windows Passport KSP, never finalizes or stores a key"]
    fn hello_preflight() -> Result<()> {
        setup::passport_preflight()?;
        let options = setup::options();
        eprintln!("{options:?}");
        ensure!(
            options
                .iter()
                .any(|s| s.contains("/cert create software ·")),
            "Software KSP unavailable"
        );
        Ok(())
    }

    #[test]
    #[ignore = "requires interactive Windows Hello consent, creates and rolls back a personal certificate"]
    fn hello_roundtrip() -> Result<()> {
        disposable("hello", "", SignatureScheme::RSA_PSS_SHA256)
    }

    fn disposable(provider: &str, args: &str, scheme: SignatureScheme) -> Result<()> {
        let opts = Options::parse(provider, args)?;
        let entry = enroll(&opts, |der| {
            let cert = find(der)?;
            let key = acquire_key(&cert, provider != "hello")?;
            eprintln!("{}", describe(der)?);
            let resolver = Resolver::new(CngCredentials {
                key,
                chain: vec![der.to_vec().into()],
            })?;
            ensure!(
                resolver.resolve(&[], &[SignatureScheme::ED25519]).is_none(),
                "Wrong signature scheme"
            );
            let signer = resolver
                .resolve(&[], &[scheme])
                .context("Missing requested signer")?;
            let signature = signer
                .key
                .choose_scheme(&[scheme])
                .context("No signing scheme")?
                .sign(b"test signature")?;
            ensure!(!signature.is_empty(), "Missing signature");
            if opts.exportable {
                use crate::cert::{Catalog, Edit};
                use base64::{Engine, engine::general_purpose::STANDARD};
                use pkcs8::{EncryptedPrivateKeyInfo, der::Decode};
                let e = Entry {
                    label: String::new(),
                    kind: Kind::Windows,
                    der: der.to_vec().into(),
                };
                let Edit::Export(target) = Catalog::default().export(&e)? else {
                    anyhow::bail!("Missing export")
                };
                let text = target.render("test-秘密")?;
                ensure!(
                    text.starts_with("-----BEGIN ENCRYPTED PRIVATE KEY-----")
                        && !text.contains("test-秘密"),
                    "Invalid PEM"
                );
                let data = STANDARD.decode(
                    text.lines()
                        .skip(1)
                        .take_while(|l| !l.starts_with('-'))
                        .collect::<String>(),
                )?;
                let info = EncryptedPrivateKeyInfo::from_der(&data)?;
                ensure!(info.decrypt("wrong").is_err(), "Wrong password accepted");
                let doc = info.decrypt("test-秘密")?;
                pkcs8::PrivateKeyInfo::from_der(doc.as_bytes())?;
                ensure!(
                    data.windows(9)
                        .any(|oid| oid == [0x60, 0x86, 0x48, 1, 0x65, 3, 4, 1, 42]),
                    "Missing AES-256-CBC OID"
                );
                let public = STANDARD.decode(
                    text.split("-----BEGIN CERTIFICATE-----")
                        .nth(1)
                        .context("Missing certificate")?
                        .lines()
                        .take_while(|l| !l.starts_with('-'))
                        .collect::<String>(),
                )?;
                ensure!(public == der, "Wrong certificate exported");
            } else {
                ensure!(exportable(der).is_err(), "Unexpectedly exportable key");
            }
            Ok(false)
        })?;
        ensure!(
            find(&entry.der).is_err(),
            "Temporary certificate still present"
        );
        Ok(())
    }

    #[test]
    #[ignore = "creates and rolls back a disposable personal certificate"]
    fn software_roundtrip() -> Result<()> {
        disposable(
            "software",
            r#"exportable alg=p384 cn="Rustik temporary Éva" c=US"#,
            SignatureScheme::ECDSA_NISTP384_SHA384,
        )?;
        disposable("software", "", SignatureScheme::ECDSA_NISTP256_SHA256)?;
        disposable("software", "p521", SignatureScheme::ECDSA_NISTP521_SHA512)?;
        disposable("software", "rsa2048", SignatureScheme::RSA_PSS_SHA256)?;
        disposable("software", "rsa3072", SignatureScheme::RSA_PSS_SHA384)?;
        disposable("software", "rsa4096", SignatureScheme::RSA_PSS_SHA512)
    }
    #[test]
    #[ignore = "requires ML-DSA and VBS, creates and rolls back a disposable personal certificate"]
    fn vbs_mldsa87() -> Result<()> {
        disposable("vbs", "ML-DSA-87", SignatureScheme::ML_DSA_87)
    }
    #[test]
    #[ignore = "requires ML-DSA, creates and rolls back a disposable personal certificate"]
    fn software_mldsa87() -> Result<()> {
        disposable("software", "ML-DSA-87", SignatureScheme::ML_DSA_87)
    }
    #[test]
    #[ignore = "requires ML-DSA, creates and rolls back disposable personal certificates"]
    fn software_mldsa44_and_65() -> Result<()> {
        disposable("software", "ML-DSA-44", SignatureScheme::ML_DSA_44)?;
        disposable("software", "ML-DSA-65", SignatureScheme::ML_DSA_65)
    }
}
