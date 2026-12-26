//! Native, per-user CNG enrollment. No shell, machine keys or trust-store updates.
#![allow(unsafe_code)]
use super::{
    Entry, Kind,
    create::{Algorithm, Options},
    hex,
};
use anyhow::{Context, Result, ensure};
use aws_lc_rs::digest::{SHA256, digest};
use rustls_cng::{
    cert::CertContext,
    store::{CertStore, CertStoreType},
};
use std::{
    io,
    ptr::{null, null_mut},
};
use windows_sys::{
    Win32::Security::Cryptography::*,
    core::{PCSTR, PCWSTR, s, w},
};
use zeroize::Zeroizing;

const SOFTWARE: &str = "Microsoft Software Key Storage Provider";
const HELLO: &str = "Microsoft Passport Key Storage Provider";
const TPM: &str = "Microsoft Platform Crypto Provider";
const PARAMETER_SET: PCWSTR = w!("ParameterSetName");

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}
fn status(code: i32) -> Result<()> {
    ensure!(code == 0, "CNG error 0x{code:08X}");
    Ok(())
}

struct Provider(usize);
impl Drop for Provider {
    fn drop(&mut self) {
        // SAFETY: we own this open provider handle.
        unsafe {
            NCryptFreeObject(self.0);
        }
    }
}

struct PendingKey {
    handle: usize,
    keep: bool,
}
impl Drop for PendingKey {
    fn drop(&mut self) {
        // SAFETY: only this newly created key is owned. Successful deletion frees its handle.
        unsafe {
            if self.keep || NCryptDeleteKey(self.handle, 0) != 0 {
                NCryptFreeObject(self.handle);
            }
        }
    }
}

fn set(key: usize, name: PCWSTR, value: &[u8]) -> Result<()> {
    // SAFETY: internal callers supply live key handles and static NUL-terminated names.
    status(unsafe { NCryptSetProperty(key, name, value.as_ptr(), value.len().try_into()?, 0) })
}
fn property(handle: usize, name: PCWSTR) -> Result<Vec<u8>> {
    let mut bytes = vec![0u8; 2048];
    let mut n = 0;
    // SAFETY: fixed-capacity output, static property name and borrowed live object.
    status(unsafe {
        NCryptGetProperty(
            handle,
            name,
            bytes.as_mut_ptr(),
            bytes.len() as u32,
            &mut n,
            0,
        )
    })?;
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
pub(super) fn label(cert: &CertContext) -> String {
    let mut buf = [0u16; 1024];
    // SAFETY: a live store or newly issued certificate owns the decoded CERT_INFO
    // and the subject blob. The output length counts u16 elements.
    let n = unsafe {
        CertNameToStrW(
            X509_ASN_ENCODING,
            &(*cert.inner().pCertInfo).Subject,
            CERT_X500_NAME_STR,
            buf.as_mut_ptr(),
            buf.len() as u32,
        )
    };
    if n <= 1 || n as usize > buf.len() {
        return "Personal".into();
    }
    String::from_utf16_lossy(&buf[..n as usize - 1]).replace(char::is_control, " ")
}

pub(super) fn describe(der: &[u8]) -> Result<String> {
    let cert = find(der)?;
    let key = cert.acquire_key(true)?;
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

fn sign(key: usize, info: &CRYPT_KEY_PROV_INFO, oid: PCSTR, opts: &Options) -> Result<CertContext> {
    fn extension(oid: PCSTR, critical: bool, der: &'static [u8]) -> CERT_EXTENSION {
        CERT_EXTENSION {
            pszObjId: oid.cast_mut(),
            fCritical: critical.into(),
            Value: CRYPT_INTEGER_BLOB {
                cbData: der.len() as u32,
                pbData: der.as_ptr().cast_mut(),
            },
        }
    }
    let mut name = subject(opts);
    let dn = CRYPT_INTEGER_BLOB {
        cbData: name.len().try_into()?,
        pbData: name.as_mut_ptr(),
    };
    let signature = CRYPT_ALGORITHM_IDENTIFIER {
        pszObjId: oid.cast_mut(),
        ..Default::default()
    };
    // clientAuth, digitalSignature and basicConstraints CA=false.
    let mut ext = [
        extension(
            szOID_ENHANCED_KEY_USAGE,
            false,
            b"\x30\x0a\x06\x08\x2b\x06\x01\x05\x05\x07\x03\x02",
        ),
        extension(szOID_KEY_USAGE, true, b"\x03\x02\x07\x80"),
        extension(szOID_BASIC_CONSTRAINTS2, true, b"\x30\x00"),
    ];
    let extensions = CERT_EXTENSIONS {
        cExtension: ext.len() as u32,
        rgExtension: ext.as_mut_ptr(),
    };
    // SAFETY: all nested pointers remain live for this synchronous call. Null times select one year.
    let raw = unsafe {
        CertCreateSelfSignCertificate(key, &dn, 0, info, &signature, null(), null(), &extensions)
    };
    if raw.is_null() {
        return Err(io::Error::last_os_error()).context("Self-signing the client certificate");
    }
    Ok(CertContext::new_owned(raw))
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
    let mut handle = 0;
    // SAFETY: the provider name is terminated and the output is writable.
    status(unsafe { NCryptOpenStorageProvider(&mut handle, prov_name.as_ptr(), 0) })?;
    let ksp = Provider(handle);
    let mut random = [0; 16];
    getrandom::fill(&mut random).map_err(|_| anyhow::anyhow!("Key name generation failed"))?;
    let mut name = wide(&format!("rustik-{}", hex(&random)));
    let (alg, oid, bits) = algorithm(opts.algorithm);
    let mut raw = 0;
    // SAFETY: live provider and terminated inputs. No overwrite flag, even on name collision.
    status(unsafe { NCryptCreatePersistedKey(ksp.0, &mut raw, alg, name.as_ptr(), 0, flags) })?;
    let mut key = PendingKey {
        handle: raw,
        keep: false,
    };
    if let Some(bits) = bits {
        set(raw, NCRYPT_LENGTH_PROPERTY, &bits.to_ne_bytes())?;
    }
    if let Algorithm::MlDsa(level) = opts.algorithm {
        let bytes: Vec<_> = wide(&level.to_string())
            .into_iter()
            .flat_map(u16::to_le_bytes)
            .collect();
        set(raw, PARAMETER_SET, &bytes)?;
    }
    set(
        raw,
        NCRYPT_KEY_USAGE_PROPERTY,
        &NCRYPT_ALLOW_SIGNING_FLAG.to_ne_bytes(),
    )?;
    let policy = if opts.exportable {
        NCRYPT_ALLOW_EXPORT_FLAG
    } else {
        0
    };
    if provider == SOFTWARE {
        set(raw, NCRYPT_EXPORT_POLICY_PROPERTY, &policy.to_ne_bytes())?;
    }
    // SAFETY: the unfinalized, owned key is live.
    status(unsafe { NCryptFinalizeKey(raw, 0) })?;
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
    verify(raw)?;
    let info = CRYPT_KEY_PROV_INFO {
        pwszContainerName: name.as_mut_ptr(),
        pwszProvName: prov_name.as_mut_ptr(),
        ..Default::default()
    };
    let cert = sign(raw, &info, oid, opts)?;
    let store = CertStore::open(CertStoreType::CurrentUser, "MY")?;
    let mut inserted = null_mut();
    // SAFETY: store and source context remain live. We own the newly inserted reference.
    if unsafe {
        CertAddCertificateContextToStore(
            store.inner(),
            cert.inner(),
            CERT_STORE_ADD_NEW,
            &mut inserted,
        )
    } == 0
    {
        return Err(io::Error::last_os_error()).context("Adding certificate to CurrentUser\\My");
    }
    let check = || -> Result<()> {
        let stored = find(cert.as_der())?;
        let reopened = stored.acquire_key(false)?;
        verify(reopened.inner())?;
        ensure!(
            string(reopened.inner(), NCRYPT_NAME_PROPERTY)? == string(raw, NCRYPT_NAME_PROPERTY)?,
            "Stored certificate key mismatch"
        );
        Ok(())
    };
    let result = check().and_then(|()| commit(cert.as_der()));
    if !matches!(result, Ok(true)) {
        // SAFETY: consumes the sole reference returned by our ADD_NEW, even on failure.
        if unsafe { CertDeleteCertificateFromStore(inserted) } == 0 {
            anyhow::bail!("Unable to roll back certificate insertion");
        }
        result?;
    } else {
        drop(CertContext::new_owned(inserted));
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
    let key = cert.acquire_key(true)?;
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
            CertCloseStore(self.0, 0);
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
    let raw = unsafe { CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, null()) };
    if raw.is_null() {
        return Err(io::Error::last_os_error().into());
    }
    let store = MemoryStore(raw);
    // SAFETY: both objects are live, no extra reference requested.
    if unsafe {
        CertAddCertificateContextToStore(store.0, cert.inner(), CERT_STORE_ADD_NEW, null_mut())
    } == 0
    {
        return Err(io::Error::last_os_error().into());
    }
    let mut random = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *random).map_err(|_| anyhow::anyhow!("Random generation failed"))?;
    let password = Zeroizing::new(hex(&random[..]));
    let wide_password = Zeroizing::new(wide(&password));
    let params = PKCS12_PBES2_EXPORT_PARAMS {
        dwSize: size_of::<PKCS12_PBES2_EXPORT_PARAMS>() as u32,
        pwszPbes2Alg: PKCS12_PBES2_ALG_AES256_SHA256.cast_mut(),
        ..Default::default()
    };
    let backup = |blob: &mut CRYPT_INTEGER_BLOB| -> Result<()> {
        // SAFETY: the first call sizes a null buffer. The second uses that exact capacity.
        let ok = unsafe {
            PFXExportCertStoreEx(
                store.0,
                blob,
                wide_password.as_ptr(),
                std::ptr::from_ref(&params).cast(),
                EXPORT_PRIVATE_KEYS
                    | REPORT_NO_PRIVATE_KEY
                    | REPORT_NOT_ABLE_TO_EXPORT_PRIVATE_KEY
                    | PKCS12_EXPORT_PBES2_PARAMS,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error()).context("Encrypted Windows key export failed");
        }
        Ok(())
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
        let mut signature = vec![0; expected];
        let mut n = 0;
        let len = message
            .len()
            .try_into()
            .map_err(|_| rustls::Error::General("Oversize signature input".into()))?;
        // SAFETY: the referenced key, input and exact-size output live through
        // the call. Pure ML-DSA signs the full CertificateVerify input, no prehash.
        let code = unsafe {
            NCryptSignHash(
                self.key.inner(),
                null(),
                message.as_ptr(),
                len,
                signature.as_mut_ptr(),
                expected as u32,
                &mut n,
                0,
            )
        };
        if code != 0 || n as usize != expected {
            return Err(rustls::Error::General(format!(
                "CNG ML-DSA signing failed (0x{code:08X})"
            )));
        }
        Ok(signature)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::client::ResolvesClientCert;
    fn disposable(provider: &str, args: &str, scheme: SignatureScheme) -> Result<()> {
        let opts = Options::parse(provider, args)?;
        let entry = enroll(&opts, |der| {
            let cert = find(der)?;
            let key = cert.acquire_key(true)?;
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
        disposable("software", "rsa2048", SignatureScheme::RSA_PSS_SHA256)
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
}
