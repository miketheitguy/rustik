# Windows resource boundaries

## Profile selection and editing

Trace `src/config.rs` and `src/config/{setup,editor,package_registry}.rs`. Reproduce access failures using [package diagnostics](../../../../packaging/windows/README.md#diagnose-registry-access-errors). Report the operation and Windows error code without profile values.

| Path | Selection and persistence |
| --- | --- |
| Desktop | Honor an explicit absolute existing `RUSTIK_CONFIG` first. Otherwise try `HKCU\Software\rustik`, then `%APPDATA%\rustik\config.json`, then setup. Preserve the desktop registry transaction path where applicable. Ordinary data lives under `%USERPROFILE%\.rustik`. |
| Installed MSIX | Resolve the package-local folder first. Ignore `RUSTIK_CONFIG`. Use `GetAppContainerRegistryLocation` and one `REG_SZ` called `RustikProfile` containing the complete JSON profile. Only if absent try legacy HKCU, then `LocalState\config.json`, then setup. Resolve package-relative files, themes and server data inside LocalState. |

- Keep the AppContainer registry separate from HKCU. Never depend on merged views. Request `KEY_QUERY_VALUE` to read and add `KEY_SET_VALUE` only to save. Reopen and verify initialization. Offer JSON explicitly only when first-run registry creation failed and the private value remains absent. Preserve the chosen store on edits and errors.
- Use ordinary registry calls for packaged legacy HKCU, avoiding transacted calls that produced error 6801. On partial multi-value failure check for competing changes before rollback. A crash can interrupt an update. Test malformed data, access denial, concurrent change and missing-value fallback independently.
- Keep passwords outside profiles. Verify required environment credentials are available to the alias, without printing them. Use `/config` to check which source won.

## Client identity and export

Inspect `src/cert/windows.rs`, `src/cert/windows/{setup,signing}.rs` and `src/tls.rs` with [credential guidance](../../../../docs/security/credentials.md).

- Store-backed identities come exclusively from `CurrentUser\My` with CNG private keys. Reject client PEM paths even in JSON. Require exactly one SHA-1 store thumbprint or SHA-256/SHA-512 fingerprint match. Hash public DER first for SHA-512, then acquire only the matching key. Send every store-backed TLS signature through the selected KSP. Isolation can change certificate visibility.
- Rank usable Passport/Hello first, then required VBS isolation, then Software KSP. Keep TPM via Platform Crypto Provider explicit. Check current-user Hello availability and probe unfinalized keys without persisting them. Require positive isolation for `vbs`. Software prefers isolation when compatible. Report observed protection, export policy and unknowns in `/cert show`. Never promise consent prompts or hardware residency based on provider name.
- Use Windows cryptography APIs for enrollment. Keep provider-specific subjects and algorithms. Hello and TPM default to RSA-2048. Reopen the finalized Hello key and verify its public key. Sign explicitly with `NCryptSignHash` and verify the certificate before persistence. Avoid implicit self-signing defaults. Retry only Hello PKCS#1 error `0x80280082` once with RSA-PSS on the same key, rebuilding both algorithm identifiers. Preserve API names and codes. Never retry denied consent or silently weaken providers.
- Software and VBS can offer ML-DSA-44/65/87 where supported. Require TLS 1.3 and a matching signature scheme for TLS use. Only explicitly exportable Software KSP keys qualify for the shared encrypted export flow. Reject hardware, token and non-exportable keys.
- The portable `src/vault/windows.rs` path uses WebAuthn to gate a software key. Keep PIN entry with Windows. Request `bEnablePrf` and an explicit Win32 BOOL `hmac-secret`. Pass the logical input directly because Windows performs the transform. Request registration PRF on API 8+. Gate fields by returned version, including attestation version 7+ for the PRF pointer. Require confirmed USB for enrollment and assertions. Report only safe diagnostics such as version, PRF flag and transport. Treat the flag as diagnostic. Test missing, malformed and zero results against the [shared vault checks](../../rustik-security.md#key-lifecycle-and-usb-authorization).

## Input, ident and Downloads

- In `src/windows_input.rs` and `src/windows_input/vt.rs` filter ConPTY key releases before combining UTF-16 surrogates. Test interleaved releases, combining marks, emoji, paste, terminal-cell cursor positions and capture release. Keep remote escape sequences inert.
- In `src/ident.rs` retain the asynchronous in-process worker under the same package token. Apply the [shared peer and gateway checks](../../rustik-security.md#temporary-ident). Capability declarations alone cannot authenticate a peer.
- `src/attachment.rs` implements only the Windows save boundary. DCC remains disabled. A future caller must obtain consent, use a blocking worker and verify completion before `PendingDownload::finish`. Accept a single safe leaf, reject reserved device names, path tricks, excessive lengths and reparse points. Stage privately under the data directory's `downloads` folder and clean up on drop.
- Reserve a new `Windows.Storage.DownloadsFolder` file with `FailIfExists`. Verify the path and empty reservation. For direct access submit the written destination to `IAttachmentExecute::Save`. For broker-only access review the staged file with its original name first, then copy only approved content to the reservation. Verify copy length, flush and final size. Keep the existing client GUID, real local path and unset source and referrer. Never retry rejected review or execute content. Clean failed reservations and report cleanup failures. Check Mark of the Web in native tests. Windows policy controls marking and scanning.
