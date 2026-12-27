//! Issue a client certificate without delegating signing policy to Crypt32.
use super::*;
use ::windows::{
    Win32::Foundation::FILETIME,
    core::{Error as WinError, PSTR},
};
use std::{
    ffi::c_void,
    time::{SystemTime, UNIX_EPOCH},
};

fn blob(bytes: &[u8]) -> Result<CRYPT_INTEGER_BLOB> {
    Ok(CRYPT_INTEGER_BLOB {
        cbData: bytes.len().try_into()?,
        pbData: bytes.as_ptr().cast_mut(),
    })
}

// SAFETY: caller must pair the encoding identifier with the correct native
// structure and keep all nested input data valid through both encoder calls.
unsafe fn encode(kind: PCSTR, input: *const c_void, flags: u32) -> Result<Vec<u8>> {
    let mut len = 0;
    let flags = CRYPT_ENCODE_OBJECT_FLAGS(flags);
    // SAFETY: the caller guarantees a valid input. First query the encoded size.
    unsafe { CryptEncodeObjectEx(X509_ASN_ENCODING, kind, input, flags, None, None, &mut len) }?;
    ensure!(
        (1..=1024 * 1024).contains(&len),
        "Invalid CryptEncodeObjectEx size"
    );
    let mut der = vec![0; len as usize];
    // SAFETY: the output capacity matches the length provided to the encoder.
    unsafe {
        CryptEncodeObjectEx(
            X509_ASN_ENCODING,
            kind,
            input,
            flags,
            None,
            Some(der.as_mut_ptr().cast()),
            &mut len,
        )
    }?;
    ensure!(
        len as usize == der.len(),
        "CryptEncodeObjectEx length changed"
    );
    Ok(der)
}

fn public_key(key: NCRYPT_KEY_HANDLE) -> Result<Vec<usize>> {
    let handle = HCRYPTPROV_OR_NCRYPT_KEY_HANDLE(key.0);
    let mut len = 0;
    // SAFETY: a live KSP key and a writable size. No private material is requested.
    unsafe {
        CryptExportPublicKeyInfo(
            handle,
            Some(CERT_NCRYPT_KEY_SPEC.0),
            X509_ASN_ENCODING,
            None,
            &mut len,
        )
    }?;
    ensure!(
        (size_of::<CERT_PUBLIC_KEY_INFO>()..=65536).contains(&(len as usize)),
        "Invalid public key size"
    );
    // Crypt32 embeds pointers into this allocation. Keep it aligned and stable.
    let mut storage = vec![0usize; (len as usize).div_ceil(size_of::<usize>())];
    // SAFETY: pointer-aligned output with at least the requested byte length.
    unsafe {
        CryptExportPublicKeyInfo(
            handle,
            Some(CERT_NCRYPT_KEY_SPEC.0),
            X509_ASN_ENCODING,
            Some(storage.as_mut_ptr().cast()),
            &mut len,
        )
    }?;
    Ok(storage)
}

fn filetime(unix_seconds: u64) -> Result<FILETIME> {
    let ticks = unix_seconds
        .checked_add(11_644_473_600)
        .and_then(|s| s.checked_mul(10_000_000))
        .context("Certificate time out of range")?;
    Ok(FILETIME {
        dwLowDateTime: ticks as u32,
        dwHighDateTime: (ticks >> 32) as u32,
    })
}

fn extension(oid: PCSTR, critical: bool, der: &'static [u8]) -> Result<CERT_EXTENSION> {
    Ok(CERT_EXTENSION {
        pszObjId: PSTR(oid.0.cast_mut()),
        fCritical: critical.into(),
        Value: blob(der)?,
    })
}

fn identifier(alg: Algorithm, pss: bool) -> Result<CRYPT_ALGORITHM_IDENTIFIER> {
    use rustls::pki_types::alg_id;
    let oid = if pss {
        szOID_RSA_SSA_PSS
    } else {
        algorithm(alg).1
    };
    // The algorithm identifiers in rustls are static DER OID + parameters.
    // Crypt32 takes the OID separately. RSA PKCS#1 requires explicit NULL.
    let params: &'static [u8] = match (alg, pss) {
        (Algorithm::Rsa2048, true) => alg_id::RSA_PSS_SHA256.as_ref(),
        (Algorithm::Rsa3072, true) => alg_id::RSA_PSS_SHA384.as_ref(),
        (Algorithm::Rsa4096, true) => alg_id::RSA_PSS_SHA512.as_ref(),
        (_, true) => anyhow::bail!("RSA-PSS requires an RSA key"),
        (Algorithm::Rsa2048 | Algorithm::Rsa3072 | Algorithm::Rsa4096, false) => b"\x05\x00",
        (_, false) => &[],
    };
    let params = if pss {
        params
            .strip_prefix(b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0a")
            .context("Invalid RSA-PSS parameters")?
    } else {
        params
    };
    Ok(CRYPT_ALGORITHM_IDENTIFIER {
        pszObjId: PSTR(oid.0.cast_mut()),
        Parameters: if params.is_empty() {
            Default::default()
        } else {
            blob(params)?
        },
    })
}

fn digest_for(alg: Algorithm, tbs: &[u8]) -> Result<(PCWSTR, Vec<u8>)> {
    let (name, handle, size) = match alg {
        Algorithm::Rsa2048 | Algorithm::P256 => {
            (BCRYPT_SHA256_ALGORITHM, BCRYPT_SHA256_ALG_HANDLE, 32)
        }
        Algorithm::Rsa3072 | Algorithm::P384 => {
            (BCRYPT_SHA384_ALGORITHM, BCRYPT_SHA384_ALG_HANDLE, 48)
        }
        Algorithm::Rsa4096 | Algorithm::P521 => {
            (BCRYPT_SHA512_ALGORITHM, BCRYPT_SHA512_ALG_HANDLE, 64)
        }
        Algorithm::MlDsa(_) => anyhow::bail!("Pure ML-DSA requires the original input"),
    };
    let mut hash = vec![0; size];
    // SAFETY: Windows hash pseudo-handle and matching output size, no secret.
    unsafe { BCryptHash(handle, None, tbs, &mut hash) }
        .ok()
        .context("BCryptHash (certificate)")?;
    Ok((name, hash))
}

enum Padding {
    None,
    Pkcs1(BCRYPT_PKCS1_PADDING_INFO),
    Pss(BCRYPT_PSS_PADDING_INFO),
}

fn sign_input(
    key: NCRYPT_KEY_HANDLE,
    input: &[u8],
    size: usize,
    padding: Padding,
) -> Result<Vec<u8>> {
    let (pad, flags) = match &padding {
        Padding::None => (None, NCRYPT_FLAGS(0)),
        Padding::Pkcs1(p) => (Some(from_ref(p).cast()), NCRYPT_PAD_PKCS1_FLAG),
        Padding::Pss(p) => (Some(from_ref(p).cast()), NCRYPT_PAD_PSS_FLAG),
    };
    ensure!(u32::try_from(input.len()).is_ok(), "Oversize signing input");
    // Use a known signature size so user-presence keys need only one signing call.
    let mut output = vec![0; size];
    let mut len = 0;
    // SAFETY: the live key, matching padding structure and input/output slices
    // remain valid until the synchronous provider call returns.
    unsafe { NCryptSignHash(key, pad, input, Some(&mut output), &mut len, flags) }?;
    ensure!(
        len as usize == size,
        "Unexpected NCryptSignHash signature length"
    );
    Ok(output)
}

pub(super) fn sign_ml_dsa(key: NCRYPT_KEY_HANDLE, message: &[u8], size: usize) -> Result<Vec<u8>> {
    sign_input(key, message, size, Padding::None)
}

fn sign(key: NCRYPT_KEY_HANDLE, alg: Algorithm, pss: bool, tbs: &[u8]) -> Result<Vec<u8>> {
    if let Algorithm::MlDsa(level) = alg {
        let size = match level {
            44 => 2420,
            65 => 3309,
            87 => 4627,
            _ => anyhow::bail!("Invalid ML-DSA parameter set"),
        };
        return sign_ml_dsa(key, tbs, size).context("NCryptSignHash (ML-DSA)");
    }
    let (hash_name, hash) = digest_for(alg, tbs)?;
    if let Some(bits) = algorithm(alg).2 {
        let padding = if pss {
            Padding::Pss(BCRYPT_PSS_PADDING_INFO {
                pszAlgId: hash_name,
                cbSalt: hash.len() as u32,
            })
        } else {
            Padding::Pkcs1(BCRYPT_PKCS1_PADDING_INFO {
                pszAlgId: hash_name,
            })
        };
        return sign_input(key, &hash, bits as usize / 8, padding).context(if pss {
            "NCryptSignHash (RSA-PSS)"
        } else {
            "NCryptSignHash (RSA PKCS#1)"
        });
    }
    let size = match alg {
        Algorithm::P256 => 64,
        Algorithm::P384 => 96,
        Algorithm::P521 => 132,
        _ => anyhow::bail!("Unsupported signing algorithm"),
    };
    let mut raw = sign_input(key, &hash, size, Padding::None).context("NCryptSignHash (ECDSA)")?;
    // CNG returns fixed-width big-endian r || s. Crypt32 takes little-endian integers.
    let (r, s) = raw.split_at_mut(size / 2);
    r.reverse();
    s.reverse();
    let sig = CERT_ECC_SIGNATURE {
        r: blob(r)?,
        s: blob(s)?,
    };
    // SAFETY: both integer blobs borrow live halves of the signature.
    unsafe { encode(X509_ECC_SIGNATURE, from_ref(&sig).cast(), 0) }
        .context("Encoding ECDSA signature")
}

fn retry_pss(opts: &Options, pss: bool, error: &anyhow::Error) -> bool {
    !pss && opts.provider == "hello"
        && algorithm(opts.algorithm).2.is_some()
        && error
            .downcast_ref::<WinError>()
            .is_some_and(|err| err.code() == TPM_20_E_ATTRIBUTES)
}

fn verified(der: &[u8]) -> Result<CertContext> {
    // SAFETY: Crypt32 copies the encoded certificate into a new owned context.
    let raw = unsafe { CertCreateCertificateContext(X509_ASN_ENCODING, der) };
    if raw.is_null() {
        return Err(io::Error::last_os_error()).context("CertCreateCertificateContext");
    }
    let cert = CertContext::new_owned(raw.cast());
    let ctx = context_ptr(&cert).cast();
    // SAFETY: subject and issuer borrow the same live context. This checks
    // the signature only, without trusting the certificate as a root.
    unsafe {
        CryptVerifyCertificateSignatureEx(
            None,
            X509_ASN_ENCODING,
            CRYPT_VERIFY_CERT_SIGN_SUBJECT_CERT,
            ctx,
            CRYPT_VERIFY_CERT_SIGN_ISSUER_CERT,
            Some(ctx),
            Default::default(),
            None,
        )
    }
    .context("CryptVerifyCertificateSignatureEx (self-signature)")?;
    Ok(cert)
}

pub(super) fn issue(
    key: NCRYPT_KEY_HANDLE,
    binding: &CRYPT_KEY_PROV_INFO,
    opts: &Options,
) -> Result<CertContext> {
    let der = build(key, opts, |pss, tbs| sign(key, opts.algorithm, pss, tbs))?;
    let cert = verified(&der)?;
    // SAFETY: Crypt32 copies the provider info while the key and both names
    // remain live. The certificate is still in memory, prior to store insertion.
    unsafe {
        CertSetCertificateContextProperty(
            context_ptr(&cert),
            CERT_KEY_PROV_INFO_PROP_ID,
            0,
            Some(from_ref(binding).cast()),
        )
    }
    .context("Binding the verified certificate to its KSP key")?;
    Ok(cert)
}

fn build(
    key: NCRYPT_KEY_HANDLE,
    opts: &Options,
    mut signer: impl FnMut(bool, &[u8]) -> Result<Vec<u8>>,
) -> Result<Vec<u8>> {
    let storage = public_key(key).context("CryptExportPublicKeyInfo")?;
    // SAFETY: the aligned allocation contains a complete public key info from
    // Crypt32 and remains live until the TBSCertificate has been encoded.
    let public = unsafe { *storage.as_ptr().cast::<CERT_PUBLIC_KEY_INFO>() };
    let name = subject(opts);
    let mut serial = [0u8; 16];
    getrandom::fill(&mut serial).map_err(|_| anyhow::anyhow!("Serial number generation failed"))?;
    // Positive, nonzero little-endian serial, with 126 random bits.
    serial[15] = (serial[15] & 0x3f) | 0x40;
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let mut ext = [
        extension(
            szOID_ENHANCED_KEY_USAGE,
            false,
            b"\x30\x0a\x06\x08\x2b\x06\x01\x05\x05\x07\x03\x02",
        )?,
        extension(szOID_KEY_USAGE, true, b"\x03\x02\x07\x80")?,
        extension(szOID_BASIC_CONSTRAINTS2, true, b"\x30\x00")?,
    ];
    let mut info = CERT_INFO {
        dwVersion: CERT_V3,
        SerialNumber: blob(&serial)?,
        Issuer: blob(&name)?,
        Subject: blob(&name)?,
        NotBefore: filetime(now)?,
        NotAfter: filetime(
            now.checked_add(365 * 86400)
                .context("Invalid certificate lifetime")?,
        )?,
        SubjectPublicKeyInfo: public,
        cExtension: ext.len() as u32,
        rgExtension: ext.as_mut_ptr(),
        ..Default::default()
    };
    let mut pss = false;
    loop {
        // A retry changes both AlgorithmIdentifiers, so encode a fresh TBS.
        info.SignatureAlgorithm = identifier(opts.algorithm, pss)?;
        // SAFETY: this scope keeps the serial, names, extensions, and public key live.
        let tbs = unsafe { encode(X509_CERT_TO_BE_SIGNED, from_ref(&info).cast(), 0) }
            .context("CryptEncodeObjectEx (TBSCertificate)")?;
        let signature = match signer(pss, &tbs) {
            Ok(sig) => sig,
            Err(e) if retry_pss(opts, pss, &e) => {
                pss = true;
                continue;
            }
            Err(e) if pss => {
                return Err(e).context("Hello signing retry after PKCS#1 returned 0x80280082");
            }
            Err(e) => return Err(e),
        };
        let signed = CERT_SIGNED_CONTENT_INFO {
            ToBeSigned: blob(&tbs)?,
            SignatureAlgorithm: info.SignatureAlgorithm,
            Signature: CRYPT_BIT_BLOB {
                cbData: signature.len().try_into()?,
                pbData: signature.as_ptr().cast_mut(),
                cUnusedBits: 0,
            },
        };
        // SAFETY: both input slices live through encoding. Signatures are already
        // in X.509 byte order, including the DER sequence for ECDSA.
        return unsafe {
            encode(
                X509_CERT,
                from_ref(&signed).cast(),
                CRYPT_ENCODE_NO_SIGNATURE_BYTE_REVERSAL_FLAG,
            )
        }
        .context("CryptEncodeObjectEx (signed certificate)");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ::windows::Win32::Foundation::{ERROR_CANCELLED, NTE_PERM};

    #[test]
    fn only_hello_rsa_attribute_errors_can_retry_once() -> Result<()> {
        for (provider, algorithm, code, expected) in [
            ("hello", "rsa2048", TPM_20_E_ATTRIBUTES, true),
            ("hello", "rsa3072", TPM_20_E_ATTRIBUTES, true),
            ("hello", "rsa4096", TPM_20_E_ATTRIBUTES, true),
            ("hello", "p256", TPM_20_E_ATTRIBUTES, false),
            ("tpm", "rsa2048", TPM_20_E_ATTRIBUTES, false),
            ("software", "rsa2048", TPM_20_E_ATTRIBUTES, false),
            ("hello", "rsa2048", NTE_PERM, false),
            ("hello", "rsa2048", ERROR_CANCELLED.to_hresult(), false),
        ] {
            let opts = Options::parse(provider, algorithm)?;
            let e = anyhow::Error::new(WinError::from_hresult(code)).context("NCryptSignHash");
            assert_eq!(retry_pss(&opts, false, &e), expected);
            assert!(!retry_pss(&opts, true, &e));
        }
        Ok(())
    }

    #[test]
    fn pss_retry_signs_and_verifies_with_cng() -> Result<()> {
        let provider = Provider::open(&wide(SOFTWARE))?;
        let mut handle = NCRYPT_KEY_HANDLE::default();
        // SAFETY: a null key name creates an ephemeral key, owned until test exit.
        unsafe {
            NCryptCreatePersistedKey(
                provider.0,
                &mut handle,
                NCRYPT_RSA_ALGORITHM,
                PCWSTR::null(),
                CERT_KEY_SPEC(0),
                NCRYPT_FLAGS(0),
            )
        }?;
        let _owned = NCryptKey::new_owned(handle.0);
        set(handle, NCRYPT_LENGTH_PROPERTY, &2048u32.to_ne_bytes())?;
        set(
            handle,
            NCRYPT_KEY_USAGE_PROPERTY,
            &NCRYPT_ALLOW_SIGNING_FLAG.to_ne_bytes(),
        )?;
        // SAFETY: handle refers to our live, unfinalized test key.
        unsafe { NCryptFinalizeKey(handle, NCRYPT_FLAGS(0)) }?;
        let opts = Options::parse("hello", "")?;
        let mut attempts = vec![];
        let mut der = build(handle, &opts, |pss, tbs| {
            attempts.push(pss);
            if !pss {
                return Err(WinError::from_hresult(TPM_20_E_ATTRIBUTES)).context("NCryptSignHash");
            }
            sign(handle, opts.algorithm, pss, tbs)
        })?;
        assert_eq!(attempts, [false, true]);
        let cert = verified(&der)?;
        assert_eq!(cert.as_der(), der);
        *der.last_mut().context("missing signature")? ^= 1;
        let error = verified(&der)
            .err()
            .context("Accepted modified signature")?;
        assert!(
            error
                .to_string()
                .contains("CryptVerifyCertificateSignatureEx")
        );
        Ok(())
    }
}
