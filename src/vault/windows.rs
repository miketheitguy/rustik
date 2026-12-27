//! WebAuthn.dll owns the consent UI and the FIDO PIN. No CNG import.
#![allow(unsafe_code)]
use super::{auth::*, *};
use ::windows::{
    Win32::{Networking::WindowsWebServices::*, System::Console::GetConsoleWindow},
    core::w,
};

pub(super) struct Token;
impl Token {
    pub fn open(_: &str) -> Result<Self> {
        ensure!(
            // SAFETY: No arguments or ownership transfer.
            unsafe { WebAuthNGetApiVersionNumber() } >= 6,
            "Windows WebAuthn API 6 or later required"
        );
        Ok(Self)
    }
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
    fn register(&mut self, client: &[u8], user: &[u8; 32], exclude: &[u8]) -> Result<Vec<u8>> {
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
        let mut excluded = credential(exclude);
        let opts = WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS {
            dwVersion: 6,
            dwTimeoutMilliseconds: 60000,
            CredentialList: list(&mut excluded),
            dwAuthenticatorAttachment: WEBAUTHN_AUTHENTICATOR_ATTACHMENT_CROSS_PLATFORM,
            dwUserVerificationRequirement: WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED,
            dwAttestationConveyancePreference: WEBAUTHN_ATTESTATION_CONVEYANCE_PREFERENCE_NONE,
            bEnablePrf: true.into(),
            ..Default::default()
        };
        // SAFETY: All descriptors and nested input buffers live for this synchronous call.
        let p = unsafe {
            WebAuthNAuthenticatorMakeCredential(
                GetConsoleWindow(),
                &rp,
                &user,
                &params,
                &client_data(client),
                Some(&opts),
            )
        }
        .context("Windows FIDO2 enrollment")?;
        ensure!(!p.is_null(), "Missing WebAuthn attestation");
        // SAFETY: Read individual fields only after checking the returned ABI version.
        let result = (|| unsafe {
            ensure!(
                (*p).dwVersion >= 5
                    && (*p).bPrfEnabled.as_bool()
                    && (*p).dwUsedTransport == WEBAUTHN_CTAP_TRANSPORT_USB,
                "USB security key with PRF required"
            );
            copy((*p).pbAuthenticatorData, (*p).cbAuthenticatorData, MAX_AUTH)
        })();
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
        // SAFETY: Only read fields available in this version, before freeing the OS buffers.
        let result = (|| unsafe {
            ensure!(
                (*p).dwVersion >= 4 && (*p).dwUsedTransport == WEBAUTHN_CTAP_TRANSPORT_USB,
                "USB assertion required"
            );
            let s = (*p).pHmacSecret;
            ensure!(
                !s.is_null() && (*s).cbFirst == 32 && (*s).cbSecond == 0,
                "Missing Windows PRF result"
            );
            Ok(Assertion {
                id: copy((*p).Credential.pbId, (*p).Credential.cbId, 1023)?,
                data: copy((*p).pbAuthenticatorData, (*p).cbAuthenticatorData, MAX_AUTH)?,
                signature: copy((*p).pbSignature, (*p).cbSignature, 72)?,
                prf: Zeroizing::new(copy((*s).pbFirst, 32, 32)?),
            })
        })();
        // SAFETY: WebAuthn owns the original buffers. No borrowed data escapes.
        unsafe { WebAuthNFreeAssertion(p) };
        result
    }
}
