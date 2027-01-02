# Set up a YubiKey

[Documentation](../README.md) / [Accounts](README.md)

**Table of contents**

- [Check prerequisites](#check-prerequisites)
- [Replace a version 1 identity](#replace-a-version-1-identity)
- [Enroll an identity](#enroll-an-identity)
- [Back up the certificate](#back-up-the-certificate)
- [Share an identity explicitly](#share-an-identity-explicitly)

Use a USB FIDO2 credential to unlock an encrypted IRC signing key on Windows or Linux. You need **both** the authenticator and the matching Rustik file. For YubiKey PIV on Linux, see [PKCS#11](certificates.md#configure-pkcs11-on-linux).

## Check prerequisites

Use a USB security key with FIDO2, a configured PIN, and HMAC-secret support. Never enter the PIN in chat or a slash command.

- **Windows.** Follow the system WebAuthn prompt. Rustik requires WebAuthn API 6 or later.
- **Linux.** Install the system libfido2 runtime, allow access to the FIDO interface, and attach keys before launch. Rustik checks up to four matching Yubico USB interfaces. Use the local PIN dialog or press **Esc** to cancel.

## Replace a version 1 identity

> [!WARNING]
> Version 1 files from Rustik 0.1.21 and earlier use random PRF inputs. Format v2 cannot unlock or convert them. Keep the earlier client, its exact files, and a working account recovery method.

1. Verify you can sign in using the old identity or another method. Back up the profile and encrypted files before changing anything.
2. Remove the obsolete selection with `/cert clear` or `/cert unassign Libera.Chat` for a named assignment. Restart.
3. Enroll a replacement and register its **new** fingerprint while signed in to the account.
4. Test a fresh login and confirm the account in **F2**. Retire the old fingerprint only after recovery works.

Rustik leaves version 1 files untouched. To use the previous identity again, restore the original profile and matching file with the earlier client.

## Enroll an identity

1. Run `/cert create yubikey alg=P-384`. Use `alg=ML-DSA-87` only with a compatible TLS 1.3 server.
2. Approve the request on the authenticator. A key that returns a PRF result during enrollment needs one registration. Otherwise Rustik requests one additional signed assertion. The platform controls PIN prompts.
3. Check `/cert yubikey list` and `/cert show 1` using the actual catalogue number. [Register the fingerprint and select the identity](authentication.md#set-up-sasl-external).
4. Restart, connect to the assigned network, and confirm successful account authentication in **F2**. The local check before saving verifies encryption and certificate matching. The first independent unlock checks hardware recovery.

Each additional identity has a fresh signing key and fingerprint. If there is one known credential, Rustik reuses it automatically. Reuse requires one assertion.

| Goal | Command |
| --- | --- |
| Reuse the authenticator credential shown for certificate 1 | `/cert create yubikey reuse=1` |
| Enroll a different physical key | `/cert create yubikey new` |
| Close all five-second reuse windows | `/cert yubikey lock` |

With multiple credentials, specify `reuse=NUMBER` or `new`. The number refers to an entry in the certificate catalogue. It is independent of the device number on the Linux PIN screen.

## Back up the certificate

1. Attach a separate PIN-configured USB key. On Linux, attach both keys before starting Rustik.
2. Run `/cert yubikey add-backup 1 new` for a fresh backup credential. To reuse a credential already on the backup key, replace `new` with `reuse=2` using its catalogue number.
3. Unlock the source, then approve the backup on the other device. Verify both entries have the same certificate fingerprint and different credential labels.
4. Select the backup, close Rustik, and disconnect the original key. Restart Rustik with the backup attached and verify that you can sign in.

Keep each `yubikey-<SHA-256>.json` file byte-for-byte intact. Desktop Windows uses `%USERPROFILE%\.rustik`, MSIX uses package LocalState, and Linux uses `~/.rustik`. Copy the files to protected storage. Reformatting JSON changes its hash. Losing every usable file and hardware pair loses access. Private-key export is disabled.

## Share an identity explicitly

Prefer [separate assignments](authentication.md#assign-certificates-to-networks) to avoid linking accounts. To present the selected startup YubiKey certificate to two named servers, replace both sample URLs in this command.

```text
/connectcert ircs://irc.one.example ircs://irc.two.example
```

Both servers can correlate the public certificate. Rustik refuses a conflicting assignment. Sharing leaves the startup password, authorization ID, and autojoin list scoped to the original endpoint.
