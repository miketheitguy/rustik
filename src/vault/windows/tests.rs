use super::*;

#[test]
fn registration_requests_both_extensions() {
    for exclude in [&[][..], &[1, 2, 3][..]] {
        with_registration_options(exclude, |opts| {
            assert_eq!(opts.dwVersion, 6);
            assert!(opts.bEnablePrf.as_bool());
            assert_eq!(
                opts.dwUserVerificationRequirement,
                WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED
            );
            assert_eq!(
                opts.dwAuthenticatorAttachment,
                WEBAUTHN_AUTHENTICATOR_ATTACHMENT_CROSS_PLATFORM
            );
            assert_eq!(
                opts.CredentialList.cCredentials,
                u32::from(!exclude.is_empty())
            );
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
