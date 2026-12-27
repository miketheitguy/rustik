//! Advisory checks only. Never finalize a key, sign, or request user consent.
use super::*;
use ::windows::{
    Security::Credentials::KeyCredentialManager,
    Win32::System::WinRT::{RO_INIT_MULTITHREADED, RoInitialize, RoUninitialize},
};

fn hello_configured() -> Result<bool> {
    // The caller is a blocking worker. Keep initialization and all WinRT
    // references on this thread and balance even an S_FALSE result.
    struct Apartment;
    impl Drop for Apartment {
        fn drop(&mut self) {
            // SAFETY: the guard is constructed only after successful initialization.
            unsafe { RoUninitialize() };
        }
    }
    // SAFETY: this worker has no STA requirement. A conflicting mode fails closed.
    unsafe { RoInitialize(RO_INIT_MULTITHREADED) }?;
    let _apartment = Apartment;
    let configured = KeyCredentialManager::IsSupportedAsync()?.join()?;
    Ok(configured)
}

pub(super) fn passport_preflight() -> Result<()> {
    let name = container_name(HELLO)?;
    let ksp = Provider::open(&wide(HELLO))?;
    let mut key = ksp.create(&name, NCRYPT_RSA_ALGORITHM, 0)?;
    // Only free this unfinalized handle. No persisted key exists to delete.
    key.keep = true;
    set(key.handle, NCRYPT_LENGTH_PROPERTY, &2048u32.to_ne_bytes())?;
    set(
        key.handle,
        NCRYPT_KEY_USAGE_PROPERTY,
        &NCRYPT_ALLOW_SIGNING_FLAG.to_ne_bytes(),
    )?;
    let details = Details::read(key.handle.0)?;
    ensure!(
        details.provider == HELLO && details.algorithm == "RSA-2048" && details.policy == Some(0),
        "Passport signing policy unavailable"
    );
    Ok(())
}

fn software_preflight(isolated: bool) -> Result<()> {
    let ksp = Provider::open(&wide(SOFTWARE))?;
    let flags = if isolated {
        ensure!(
            number(ksp.0.0, NCRYPT_IMPL_TYPE_PROPERTY)? & NCRYPT_IMPL_VIRTUAL_ISOLATION_FLAG != 0,
            "No virtual isolation provider"
        );
        NCRYPT_USE_VIRTUAL_ISOLATION_FLAG
    } else {
        NCRYPT_PREFER_VIRTUAL_ISOLATION_FLAG
    };
    let mut key = ksp.create(
        &container_name(SOFTWARE)?,
        NCRYPT_ECDSA_P256_ALGORITHM,
        flags,
    )?;
    key.keep = true;
    set(
        key.handle,
        NCRYPT_KEY_USAGE_PROPERTY,
        &NCRYPT_ALLOW_SIGNING_FLAG.to_ne_bytes(),
    )?;
    set(
        key.handle,
        NCRYPT_EXPORT_POLICY_PROPERTY,
        &0u32.to_ne_bytes(),
    )?;
    ensure!(
        !isolated || number(key.handle.0, NCRYPT_USE_VIRTUAL_ISOLATION_PROPERTY)? != 0,
        "Cannot confirm VBS isolation"
    );
    Ok(())
}

pub(crate) fn options() -> Vec<String> {
    let hello = hello_configured().unwrap_or(false) && passport_preflight().is_ok();
    ranked(
        hello,
        software_preflight(true).is_ok(),
        software_preflight(false).is_ok(),
    )
}

fn ranked(hello: bool, vbs: bool, software: bool) -> Vec<String> {
    let mut rows = Vec::new();
    for (available, provider, label) in [
        (hello, "hello", "Windows Hello · RSA-2048"),
        (vbs, "vbs", "VBS required · P-256"),
        (software, "software", "Software KSP · P-256 · prefers VBS"),
    ] {
        if available {
            let prefix = if rows.is_empty() {
                "Recommended · "
            } else {
                ""
            };
            rows.push(format!("{prefix}/cert create {provider} · {label}"));
        }
    }
    if rows.is_empty() {
        rows.push("No default signing provider could be verified on this device.".into());
    }
    rows.push("Keys default to non-exportable · /cert create for TPM and advanced options · /cert list for existing certificates".into());
    rows
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn recommend_only_the_first_available_method() {
        for (hello, vbs, software, expected) in [
            (true, true, true, vec!["hello", "vbs", "software"]),
            (false, true, true, vec!["vbs", "software"]),
            (false, false, true, vec!["software"]),
            (true, false, true, vec!["hello", "software"]),
            (false, false, false, vec![]),
        ] {
            let rows = ranked(hello, vbs, software);
            assert_eq!(
                rows.iter().filter(|s| s.starts_with("Recommended")).count(),
                usize::from(!expected.is_empty())
            );
            let methods: Vec<_> = rows
                .iter()
                .filter_map(|s| {
                    let row = s.strip_prefix("Recommended · ").unwrap_or(s);
                    let (method, _) = row.strip_prefix("/cert create ")?.split_once(" · ")?;
                    Some(method)
                })
                .collect();
            assert_eq!(methods, expected);
        }
    }
}
