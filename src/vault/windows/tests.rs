use super::*;

#[test]
fn registration_requests_both_extensions() {
    for exclude in [vec![], vec![vec![1, 2, 3], vec![8]]] {
        for api in [6, 7, 8, 9] {
            let input = [9; 32];
            with_registration_options(&exclude, api, &input, |full| {
                let opts = &full.base;
                assert_eq!(opts.dwVersion, if api >= 8 { 8 } else { 6 });
                assert_eq!(full.prf_global_eval.is_null(), api < 8);
                if api >= 8 {
                    // SAFETY: the test callback runs with the options and salt in scope.
                    let salt = unsafe { &*full.prf_global_eval };
                    assert_eq!(salt.pbFirst, input.as_ptr().cast_mut());
                    assert_eq!(salt.cbFirst, 32);
                    assert_eq!(opts.dwFlags, 0);
                }
                assert!(opts.bEnablePrf.as_bool());
                assert_eq!(
                    opts.dwUserVerificationRequirement,
                    WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED
                );
                assert_eq!(
                    opts.dwAuthenticatorAttachment,
                    WEBAUTHN_AUTHENTICATOR_ATTACHMENT_CROSS_PLATFORM
                );
                assert_eq!(opts.CredentialList.cCredentials, exclude.len() as u32);
                assert_eq!(opts.Extensions.cExtensions, 1);
                assert!(!opts.Extensions.pExtensions.is_null());
                // SAFETY: The callback runs while the descriptor, its static UTF-16
                // identifier and the stack BOOL are live.
                unsafe {
                    let ext = &*opts.Extensions.pExtensions;
                    assert_eq!(
                        ext.pwszExtensionIdentifier.to_string().unwrap(),
                        "hmac-secret"
                    );
                    assert_eq!(ext.cbExtension, 4);
                    assert!(!ext.pvExtension.is_null());
                    assert!((*ext.pvExtension.cast::<BOOL>()).as_bool());
                }
            });
        }
    }
}

#[test]
fn registration_prf_requires_versioned_output() -> Result<()> {
    let mut auth = [4; 37];
    let mut secret = [6; 32];
    let mut salt = WEBAUTHN_HMAC_SECRET_SALT {
        cbFirst: 32,
        pbFirst: secret.as_mut_ptr(),
        ..Default::default()
    };
    let mut result = AttestationV7 {
        base: WEBAUTHN_CREDENTIAL_ATTESTATION {
            dwVersion: 7,
            dwUsedTransport: WEBAUTHN_CTAP_TRANSPORT_USB,
            pbAuthenticatorData: auth.as_mut_ptr(),
            cbAuthenticatorData: 37,
            ..Default::default()
        },
        hmac_secret: &raw mut salt,
        ..Default::default()
    };
    let check = |att: &AttestationV7| {
        // SAFETY: The test owns a complete v7 structure and all nested buffers.
        unsafe { Token { report: None }.registration_data(std::ptr::from_ref(att).cast()) }
    };
    assert_eq!(check(&result)?.prf.unwrap().as_slice(), &secret);
    result.base.dwVersion = 6;
    assert!(check(&result)?.prf.is_none());
    result.base.dwVersion = 7;
    salt.cbFirst = 31;
    result.hmac_secret = &raw mut salt;
    assert!(check(&result).is_err());
    result.hmac_secret = std::ptr::null_mut();
    assert!(check(&result)?.prf.is_none());
    Ok(())
}

#[test]
fn registration_reports_flags_and_requires_usb() {
    let mut token = Token { report: None };
    let mut data = [7u8; 37];
    for (version, enabled, flag) in [
        (2, true, "unavailable"),
        (3, false, "unavailable"),
        (4, true, "unavailable"),
        (5, false, "false"),
        (5, true, "true"),
        (6, false, "false"),
    ] {
        for used in [
            0,
            WEBAUTHN_CTAP_TRANSPORT_USB,
            WEBAUTHN_CTAP_TRANSPORT_NFC,
            WEBAUTHN_CTAP_TRANSPORT_INTERNAL,
            WEBAUTHN_CTAP_TRANSPORT_USB | WEBAUTHN_CTAP_TRANSPORT_NFC,
        ] {
            let att = WEBAUTHN_CREDENTIAL_ATTESTATION {
                dwVersion: version,
                bPrfEnabled: enabled.into(),
                dwUsedTransport: used,
                pbAuthenticatorData: data.as_mut_ptr(),
                cbAuthenticatorData: data.len() as u32,
                ..Default::default()
            };
            // SAFETY: att and its only data buffer remain live throughout the copy.
            let result = unsafe { token.registration_data(&att) };
            assert_eq!(
                result.is_ok(),
                version >= 3 && used == WEBAUTHN_CTAP_TRANSPORT_USB
            );
            let report = token.enrollment_report().unwrap();
            assert!(report.contains(&format!("attestation v{version}")));
            assert!(report.contains(&format!("PRF flag {flag}")));
            assert!(report.contains(&if version < 3 {
                "transport unavailable".into()
            } else {
                format!("transport {}", transport_name(used))
            }));
        }
    }
}

#[test]
fn assertion_requires_usb_and_exact_prf_output() {
    let mut output = [7u8; 33];
    let mut auth = [1u8; 37];
    let mut signature = [2u8; 64];
    let mut salt = WEBAUTHN_HMAC_SECRET_SALT {
        cbFirst: 32,
        pbFirst: output.as_mut_ptr(),
        ..Default::default()
    };
    let mut result = WEBAUTHN_ASSERTION {
        dwVersion: 4,
        dwUsedTransport: WEBAUTHN_CTAP_TRANSPORT_USB,
        Credential: credential(&[1]),
        pbAuthenticatorData: auth.as_mut_ptr(),
        cbAuthenticatorData: auth.len() as u32,
        pbSignature: signature.as_mut_ptr(),
        cbSignature: signature.len() as u32,
        ..Default::default()
    };
    let check = |p: &WEBAUTHN_ASSERTION| {
        // SAFETY: All non-null pointers refer to live fixtures in this test.
        // The largest advertised first output fits in the 33-byte buffer.
        unsafe { assertion_data(p) }
    };
    assert!(check(&result).is_err());
    result.pHmacSecret = &raw mut salt;
    assert_eq!(check(&result).unwrap().prf.len(), 32);
    for (first, second) in [(0, 0), (31, 0), (33, 0), (32, 32)] {
        salt.cbFirst = first;
        salt.cbSecond = second;
        result.pHmacSecret = &raw mut salt;
        assert!(check(&result).is_err());
    }
    salt.cbFirst = 32;
    salt.cbSecond = 0;
    salt.pbFirst = std::ptr::null_mut();
    result.pHmacSecret = &raw mut salt;
    assert!(check(&result).is_err());
    salt.pbFirst = output.as_mut_ptr();
    result.pHmacSecret = &raw mut salt;
    assert!(check(&result).is_ok());
    result.dwVersion = 3;
    assert!(check(&result).is_err());
    result.dwVersion = 4;
    for transport in [
        0,
        WEBAUTHN_CTAP_TRANSPORT_INTERNAL,
        WEBAUTHN_CTAP_TRANSPORT_NFC,
    ] {
        result.dwUsedTransport = transport;
        assert!(check(&result).is_err());
    }
}
