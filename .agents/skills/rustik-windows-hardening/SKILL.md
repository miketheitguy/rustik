---
name: rustik-windows-hardening
description: Review, implement or verify Rustik Windows hardening on x64 and ARM64. Use for process mitigations, MSIX app silo isolation, registry or Downloads access, CNG and WebAuthn custody, and hardened MSVC releases.
---

# Harden Rustik on Windows

Identify the target architecture and launch path first. Desktop, a test process in a temporary AppContainer and the installed `rustik.exe` alias have different access. Check [repository decisions](../../../AGENTS.md), [Windows isolation](../../../docs/security/windows.md) and the affected code. Paths and commands below start at the repo root.

- For any boundary change, trace the affected [shared Rustik checks](../rustik-security.md), including native lifetimes, endpoint scoping, TLS, vault grants, input privacy and ident. For a full audit cover that checklist and both references below.
- For storage, authentication, terminal input, ident or attachment changes use [Windows resource boundaries](references/resources.md).
- For compiler flags, packaging, release checks and native test selection use [Windows build and verification](references/verification.md). Follow Rustik's scripts over generic MSVC examples.

## Enforce startup policy

Trace `src/main.rs` → `src/windows_security.rs` → `src/config.rs`. Both desktop and MSIX must initialize protections before profile access, WinRT and workers. Fail startup on required policy errors.

1. Call `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_DEFAULT_DIRS)`. Keep application, system and explicitly registered directories, excluding CWD and PATH. Static imports already loaded before `main`.
2. For each supported DWORD policy, read current bits, preserve unrelated flags, set missing requirements, clear forbidden bits and re-read to verify the effective result. Check each API return. Keep pseudo-handles borrowed and policy sizes exact.
3. Require image loading to reject remote and low-integrity images and prefer System32. Require permanent strict handle checking with exceptions on invalid references. Require Arbitrary Code Guard with dynamic code prohibited and both thread opt-out and remote downgrade disabled.
4. Keep `/security` local. Query current image, handle, dynamic-code, CFG and Strict CFG policies, plus x64 user shadow stack or ARM64 user pointer authentication. Report failed queries as unknown. DLL search records startup success. Distinguish observed hardware and CFG settings from the required startup checks.

## Enforce package identity

- Check `packaging/windows/AppxManifest.xml` for `Rustik.Client`, Windows Desktop 11 24H2 minimum build `10.0.26100.2161`, matching VCLibs UWPDesktop, `Isolated.App`, `appSilo`, AppContainer trust, multi-instance console activation and the `rustik.exe` execution alias. Keep one bundle with matching x64 and ARM64 behavior.
- Preserve exactly `internetClientServer` for IRC and inbound ident, `privateNetworkClientServer` for LAN and gateways, and `sharedUserCertificates` for current-user certificates. Keep Downloads brokered. Refuse full-trust fallbacks, broad file access and broad registry grants.
- In `src/isolation.rs` require successful, correctly sized `TokenIsAppContainer` and `TokenIsAppSilo` queries with both flags true before any packaged profile, credential or connection access. Require an absolute `ApplicationData.Current.LocalFolder`. Direct activation outside isolation must fail. Reproduce package denials under the installed alias as the intended ordinary user before changing permissions.

## Verify a change

Pair the successful path with a refusal test at the same boundary. Use a fresh process for irreversible policies. For code changes run the base and MSIX checks in the verification reference. Update relevant tests, user docs and `AGENTS.md` together when a decision changes. Report evidence by architecture and launch path, including skipped signing, consent, installation, device and hardware checks.
