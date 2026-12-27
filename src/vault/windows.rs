//! WebAuthn.dll owns the consent UI and the FIDO PIN. No CNG import.
#![allow(unsafe_code)]
use super::{auth::*, *};
use ::windows::{
    Win32::{Networking::WindowsWebServices::*, System::Console::GetConsoleWindow},
    core::{BOOL, w},
};
#[cfg(test)]
mod tests;

pub(super) struct Token {
    report: Option<String>,
}
impl Token {
    pub fn open(_: &str) -> Result<Self> {
        ensure!(
            // SAFETY: No arguments or ownership transfer.
            unsafe { WebAuthNGetApiVersionNumber() } >= 6,
            "Windows WebAuthn API 6 or later required"
        );
        Ok(Self { report: None })
    }

    // SAFETY: p is a live attestation returned by WebAuthn, valid until the caller frees it.
    unsafe fn registration_data(
        &mut self,
        p: *const WEBAUTHN_CREDENTIAL_ATTESTATION,
    ) -> Result<Vec<u8>> {
        ensure!(!p.is_null(), "Missing WebAuthn attestation");
        // SAFETY: The version is in the common prefix. Never borrow the full
        // current structure from a result that may only contain an older prefix.
        let version = unsafe { (*p).dwVersion };
        // SAFETY: Windows added used transport in v3 and the PRF hint in v5.
        let (transport, prf) = unsafe {
            (
                (version >= WEBAUTHN_CREDENTIAL_ATTESTATION_VERSION_3)
                    .then(|| (*p).dwUsedTransport),
                (version >= WEBAUTHN_CREDENTIAL_ATTESTATION_VERSION_5)
                    .then(|| (*p).bPrfEnabled.as_bool()),
            )
        };
        let flag = match prf {
            Some(true) => "true",
            Some(false) => "false",
            None => "unavailable",
        };
        let used = transport
            .map(transport_name)
            .unwrap_or_else(|| "unavailable".into());
        self.report = Some(format!(
            "WebAuthn attestation v{version} · PRF flag {flag} · transport {used}"
        ));
        ensure!(
            transport == Some(WEBAUTHN_CTAP_TRANSPORT_USB),
            "Windows must confirm USB for enrollment"
        );
        // The registration flag is diagnostic. Only subsequent verified
        // assertions can establish usable, reproducible PRF output.
        // SAFETY: The v1 fields refer to a live Windows-owned buffer.
        unsafe { copy((*p).pbAuthenticatorData, (*p).cbAuthenticatorData, MAX_AUTH) }
    }
}

fn transport_name(value: u32) -> String {
    let name = match value {
        WEBAUTHN_CTAP_TRANSPORT_USB => "USB",
        WEBAUTHN_CTAP_TRANSPORT_NFC => "NFC",
        WEBAUTHN_CTAP_TRANSPORT_BLE => "Bluetooth",
        WEBAUTHN_CTAP_TRANSPORT_INTERNAL => "internal",
        WEBAUTHN_CTAP_TRANSPORT_HYBRID => "hybrid",
        _ => "unknown",
    };
    format!("{name} (0x{value:08X})")
}

// Keep the Win32 BOOL and extension descriptor alive through the synchronous call.
fn with_registration_options<T>(
    exclude: &[u8],
    call: impl FnOnce(&WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS) -> T,
) -> T {
    let mut excluded = credential(exclude);
    let mut enabled = BOOL::from(true);
    let mut extension = WEBAUTHN_EXTENSION {
        pwszExtensionIdentifier: WEBAUTHN_EXTENSIONS_IDENTIFIER_HMAC_SECRET,
        cbExtension: size_of::<BOOL>() as u32,
        pvExtension: (&raw mut enabled).cast(),
    };
    call(&WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS {
        dwVersion: WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS_VERSION_6,
        dwTimeoutMilliseconds: 60000,
        CredentialList: list(&mut excluded),
        Extensions: WEBAUTHN_EXTENSIONS {
            cExtensions: 1,
            pExtensions: &raw mut extension,
        },
        dwAuthenticatorAttachment: WEBAUTHN_AUTHENTICATOR_ATTACHMENT_CROSS_PLATFORM,
        dwUserVerificationRequirement: WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED,
        dwAttestationConveyancePreference: WEBAUTHN_ATTESTATION_CONVEYANCE_PREFERENCE_NONE,
        bEnablePrf: true.into(),
        ..Default::default()
    })
}
fn client_data(data: &[u8]) -> WEBAUTHN_CLIENT_DATA {
    WEBAUTHN_CLIENT_DATA {
        dwVersion: 1,
        cbClientDataJSON: data.len() as u32,
        pbClientDataJSON: data.as_ptr().cast_mut(),
        pwszHashAlgId: WEBAUTHN_HASH_ALGORITHM_SHA_256,
    }
}
fn credential(id: &[u8]) -> WEBAUTHN_CREDENTIAL {
    WEBAUTHN_CREDENTIAL {
        dwVersion: 1,
        cbId: id.len() as u32,
        pbId: id.as_ptr().cast_mut(),
        pwszCredentialType: WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY,
    }
}
fn list(cred: &mut WEBAUTHN_CREDENTIAL) -> WEBAUTHN_CREDENTIALS {
    if cred.cbId == 0 {
        return WEBAUTHN_CREDENTIALS::default();
    }
    WEBAUTHN_CREDENTIALS {
        cCredentials: 1,
        pCredentials: cred,
    }
}

// SAFETY: p must be from a live WebAuthn result and readable for the reported length.
unsafe fn copy(p: *const u8, len: u32, max: usize) -> Result<Vec<u8>> {
    ensure!(
        !p.is_null() && (1..=max).contains(&(len as usize)),
        "Invalid WebAuthn buffer"
    );
    // SAFETY: Caller holds the result live until after the bounded copy.
    Ok(unsafe { std::slice::from_raw_parts(p, len as usize) }.to_vec())
}

impl Device for Token {
    fn enrollment_report(&self) -> Option<&str> {
        self.report.as_deref()
    }

    fn register(&mut self, client: &[u8], user: &[u8; 32], exclude: &[u8]) -> Result<Vec<u8>> {
        self.report = None;
        let rp = WEBAUTHN_RP_ENTITY_INFORMATION {
            dwVersion: 1,
            pwszId: w!("rustik.invalid"),
            pwszName: w!("Rustik IRC"),
            ..Default::default()
        };
        let user = WEBAUTHN_USER_ENTITY_INFORMATION {
            dwVersion: 1,
            cbId: 32,
            pbId: user.as_ptr().cast_mut(),
            pwszName: w!("Rustik"),
            pwszDisplayName: w!("Rustik IRC client"),
            ..Default::default()
        };
        let mut es = WEBAUTHN_COSE_CREDENTIAL_PARAMETER {
            dwVersion: 1,
            pwszCredentialType: WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY,
            lAlg: -7,
        };
        let params = WEBAUTHN_COSE_CREDENTIAL_PARAMETERS {
            cCredentialParameters: 1,
            pCredentialParameters: &mut es,
        };
        let p = with_registration_options(exclude, |opts| {
            // SAFETY: All descriptors and nested input buffers live for this synchronous call.
            unsafe {
                WebAuthNAuthenticatorMakeCredential(
                    GetConsoleWindow(),
                    &rp,
                    &user,
                    &params,
                    &client_data(client),
                    Some(opts),
                )
            }
        })
        .context("Windows FIDO2 enrollment")?;
        ensure!(!p.is_null(), "Missing WebAuthn attestation");
        // SAFETY: The attestation stays live until the matching free below.
        let result = unsafe { self.registration_data(p) };
        // SAFETY: Free exactly once using the matching WebAuthn allocator.
        unsafe { WebAuthNFreeCredentialAttestation(Some(p)) };
        result
    }
    fn assertion(&mut self, client: &[u8], cred: &Credential) -> Result<Assertion> {
        let mut allowed = credential(&cred.id);
        let mut salt = WEBAUTHN_HMAC_SECRET_SALT {
            cbFirst: 32,
            pbFirst: cred.input.as_ptr().cast_mut(),
            ..Default::default()
        };
        let mut values = WEBAUTHN_HMAC_SECRET_SALT_VALUES {
            pGlobalHmacSalt: &mut salt,
            ..Default::default()
        };
        let opts = WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS {
            dwVersion: 6,
            dwTimeoutMilliseconds: 60000,
            CredentialList: list(&mut allowed),
            dwAuthenticatorAttachment: WEBAUTHN_AUTHENTICATOR_ATTACHMENT_CROSS_PLATFORM,
            dwUserVerificationRequirement: WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED,
            pHmacSecretSaltValues: &mut values,
            ..Default::default()
        };
        // SAFETY: The call borrows the descriptor tree and all backing input slices until return.
        let p = unsafe {
            WebAuthNAuthenticatorGetAssertion(
                GetConsoleWindow(),
                w!("rustik.invalid"),
                &client_data(client),
                Some(&opts),
            )
        }
        .context("Windows FIDO2 verification")?;
        ensure!(!p.is_null(), "Missing assertion");
        // SAFETY: The assertion stays live until the matching free below.
        let result = unsafe { assertion_data(p) };
        // SAFETY: WebAuthn owns the original buffers. No borrowed data escapes.
        unsafe { WebAuthNFreeAssertion(p) };
        result
    }
}

// SAFETY: p must point to a live Windows assertion and its nested buffers.
unsafe fn assertion_data(p: *const WEBAUTHN_ASSERTION) -> Result<Assertion> {
    // SAFETY: The version is always present. Only read v4 fields after checking it.
    let version = unsafe { (*p).dwVersion };
    ensure!(
        version >= WEBAUTHN_ASSERTION_VERSION_4,
        "WebAuthn assertion v{version} cannot confirm USB transport"
    );
    // SAFETY: These fields are present in v4 and the caller retains the backing storage.
    unsafe {
        let transport = (*p).dwUsedTransport;
        ensure!(
            transport == WEBAUTHN_CTAP_TRANSPORT_USB,
            "WebAuthn assertion v{version} · transport {} · USB required",
            transport_name(transport)
        );
        let s = (*p).pHmacSecret;
        ensure!(
            !s.is_null(),
            "WebAuthn assertion v{version} returned no PRF output"
        );
        ensure!(
            (*s).cbFirst == 32 && !(*s).pbFirst.is_null() && (*s).cbSecond == 0,
            "WebAuthn assertion v{version} requires one 32-byte PRF result · returned lengths {} and {}",
            (*s).cbFirst,
            (*s).cbSecond
        );
        Ok(Assertion {
            id: copy((*p).Credential.pbId, (*p).Credential.cbId, 1023)?,
            data: copy((*p).pbAuthenticatorData, (*p).cbAuthenticatorData, MAX_AUTH)?,
            signature: copy((*p).pbSignature, (*p).cbSignature, 72)?,
            prf: Zeroizing::new(copy((*s).pbFirst, 32, 32)?),
        })
    }
}
