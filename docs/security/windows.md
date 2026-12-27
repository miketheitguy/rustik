# Windows isolation

Both Windows builds apply process mitigations. The installed MSIX build adds a Windows-enforced AppContainer and app silo. Choose the isolated build when you need a package identity and restricted resource access.

[Security model](README.md) · [Package and install](../../packaging/windows/README.md) · [Build protections](builds.md)

## Activation boundary

The [manifest](../../packaging/windows/AppxManifest.xml) declares app silo activation, AppContainer trust, the console subsystem, and an execution alias. Launch the installed alias from a terminal as the intended user. The desktop executable runs under the ordinary user token.

Before reading a packaged profile, [the startup guard](../../src/isolation.rs) queries both `TokenIsAppContainer` and `TokenIsAppSilo`. A missing flag or failed query stops startup. Copying and directly starting the packaged executable cannot silently run it as the desktop client.

Use [Microsoft’s Win32 app isolation model](https://learn.microsoft.com/en-us/windows/win32/secauthz/app-isolation-overview) to interpret the boundary. Package identity, capabilities, resource access control lists, and broker decisions all affect access. Start in a directory without sensitive files.

## Capability budget

The bundle includes the same [capabilities](https://learn.microsoft.com/en-us/windows/apps/package-and-deploy/app-capability-declarations) on x64 and ARM64.

| Manifest capability | Required behavior | Limit |
| --- | --- | --- |
| `internetClientServer` | Outbound IRC and inbound ident callbacks | Broader than one port. The [ident worker](ident.md) checks the connecting server. |
| `privateNetworkClientServer` | LAN servers and local gateway protocols | Does not identify a trusted router. Gateway checks still apply. |
| `sharedUserCertificates` | Use the current user's certificates for EXTERNAL | The KSP, key permissions, and user consent still govern signing. |

Disabling ident in a profile avoids opening its listener. It does not change the installed manifest. The application uses a broker for Downloads instead of requesting broad filesystem access.

## Profile access

Desktop and packaged profiles use distinct storage decisions.

- **Desktop.** [Registry code](../../src/config.rs) reads individual values in `HKCU\Software\rustik`. External JSON is an alternative. Windows permissions still apply.
- **MSIX.** [Package registry code](../../src/config/package_registry.rs) opens the current token’s [AppContainer registry location](https://learn.microsoft.com/en-us/windows/win32/api/userenv/nf-userenv-getappcontainerregistrylocation). It saves the whole profile in one `REG_SZ` value, `RustikProfile`. One value avoids a partly updated group of settings.
- **Legacy profiles.** Only a missing primary value allows the legacy HKCU and LocalState lookup. Unreadable or malformed primary data stops startup to avoid choosing a different identity. Existing profiles keep their original store. An edit failure never silently changes the active store.

A legacy HKCU multi-value update can be interrupted. A private registry location also does not encrypt the profile. Keep passwords outside it. Use `/config` to find the actual source and [follow the registry diagnostics](../../packaging/windows/README.md#diagnosing-a-registry-denial) before changing permissions.

## Process mitigations

[Startup](../../src/windows_security.rs) applies and verifies required policies before profile loading. Failure stops the client.

| Policy | Reason |
| --- | --- |
| Restrict default DLL searches | Remove the working directory and PATH from default runtime searches. Static imports have already loaded. |
| Block remote and low-integrity images, prefer System32 | Reduce opportunities to substitute native code during later library loads |
| Prohibit dynamic code, thread opt-out, and remote downgrade | Rustik needs no runtime code generator. A process compromise should not permit ordinary writable memory to become executable code. |
| Permanent strict handle checking | Surface invalid handle use immediately |

Run `/security` to inspect policy state. The [installed alias test](../../packaging/windows/test-installed.ps1) and [native tests](../../tests/README.md#windows-native-checks) answer different questions from inspecting a PE file.

## Attachment review boundary

**DCC transfers are disabled.** The [save API](../../src/attachment.rs) is available for future receivers. It validates a single filename, stages data privately, and requests a new file from [DownloadsFolder](https://learn.microsoft.com/en-us/uwp/api/windows.storage.downloadsfolder). A name collision fails.

With direct access, Rustik submits the destination to [Attachment Manager](https://learn.microsoft.com/en-us/windows/win32/api/shobjidl_core/nf-shobjidl_core-iattachmentexecute-save). With broker-only access, it submits the staged file before copying it into the empty reservation. Rejection stops publication. Rustik attempts cleanup and never launches the file.

An IRC offer supplies no trustworthy URL. The API leaves source and referrer unset. Windows and the storage broker control scanning and zone marking. Successful saving does not guarantee a particular Mark of the Web or SmartScreen outcome.
