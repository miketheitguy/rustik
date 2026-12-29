# Windows isolation

To limit which files and services Rustik can reach, install the [MSIX bundle](../../packaging/windows/README.md) on Windows 11 24H2 (build 26100.2161 or later) and run `rustik` in Windows Terminal. Run `/security` to see the build and process protections. **Windows · MSIX build** identifies the packaged build. **Windows · desktop** identifies the standalone build.

[Security guide](README.md) · [Profile settings](../configuration.md) · [Windows troubleshooting](../troubleshooting.md#startup-and-storage)

## How Windows starts Rustik

The installed `rustik.exe` alias starts the console app in a restricted environment. Windows checks the app's permissions as well as yours. The desktop and MSIX builds share [process protections](#process-protections), but only MSIX adds this [Windows sandbox](https://learn.microsoft.com/en-us/windows/win32/secauthz/app-isolation-overview).

![Windows launches Rustik through the installed alias using the AppContainer and app silo settings in the manifest. The isolated process has three permissions for public networks, private networks, and user certificates.](windows-msix.drawio.png)

**AppContainer.** The [manifest](../../packaging/windows/AppxManifest.xml) sets `TrustLevel="appContainer"` to keep the client from automatically getting access to everything you can open. It requests no general file access or full-trust helper. Start in a folder without sensitive files because the launch folder can affect access.

**App silo.** Windows starts `Isolated.App` with `RuntimeBehavior="appSilo"`. Windows applies the isolation settings from the package manifest. Rustik does not query the process token to confirm AppContainer or app silo activation. The `/security` build label alone cannot confirm isolation.

## Why the package asks for three permissions

Both x64 and ARM64 packages declare the same [Windows capabilities](https://learn.microsoft.com/en-us/windows/apps/package-and-deploy/app-capability-declarations). Your profile controls which features Rustik uses. Turning a feature off leaves the installed permissions in place.

**Public networks (`internetClientServer`).** Rustik connects to IRC servers on the internet. Some servers also connect back during sign-in to ask for an alias. This optional check, called [ident](ident.md), needs permission to accept connections. Leave ident off unless your network needs it. Rustik then opens no ident listener.

**Private networks (`privateNetworkClientServer`).** Rustik needs two-way access to reach IRC servers on a home or work network and answer local ident checks. If you choose Auto for ident, Rustik also asks your router for temporary access. Rustik checks the gateway address because Windows grants access to the network as a whole.

**Personal certificates (`sharedUserCertificates`).** Rustik uses your Windows Personal store (`CurrentUser\My`) to create or find a certificate for [SASL EXTERNAL](../authentication.md). The permission covers more than your chosen certificate. Rustik selects one matching fingerprint, and the key provider controls signing and any consent prompt. A certificate visible inside the package may be absent from the desktop certificate manager.

## Profile access

Run `/config` to find the active profile. The [package registry](../../src/config/package_registry.rs) stores the whole profile in one `RustikProfile` string so related login settings change together. Only a missing value lets Rustik try `HKCU\Software\rustik`, then `LocalState\config.json`, then first-run setup. A damaged or unreadable profile stops startup so you don't sign in with another identity.

Existing profiles stay in their original store. The desktop registry stores settings separately, so an interrupted save can leave only some changes in place. MSIX keeps themes, the server list, and profile-relative files in `LocalState` and ignores `RUSTIK_CONFIG`. Private storage doesn't encrypt the profile. Keep [passwords](../authentication.md#password-sources) separate. For access errors, follow the [registry checks](../../packaging/windows/README.md#diagnosing-a-registry-denial).

## Process protections

Both builds [set these policies at startup](../../src/windows_security.rs) before loading your profile. Rustik stops if a required setting fails. Use `/security` to inspect the results. `unknown` means Windows didn't return a result.

**Library search.** Rustik removes the current folder and `PATH` from default searches for libraries (DLLs). This makes it harder for a file beside a download to stand in for a trusted library. Windows has already loaded the program's initial dependencies by then.

**Library sources.** Windows blocks code loaded from remote locations and files marked as low integrity. It prefers system libraries in `System32`. These checks reduce the chance that Rustik loads code from an untrusted location.

**Arbitrary Code Guard.** Rustik doesn't need to generate programs in memory. Windows blocks making ordinary data executable, with no thread opt-out or remote override. This makes it harder to run instructions hidden in received data.

**Strict handle checks.** A handle is a reference to an open resource, such as a file. Windows raises an error when Rustik misuses an invalid handle so the mistake surfaces immediately. The check stays on for the life of the process.

## What this protects

Suppose a malformed message lets someone control Rustik. Windows still checks whether the app can open a document or change another program's files. The package requests no blanket permission to do either. The process protections also make it harder to load a replacement library or run new code.

The attacker could still read live chats, change writable app data, or use the network permissions. Windows doesn't limit those permissions to your IRC server or TCP port 113. Ident runs inside this same process. Its checks on peers and ports are application checks, so they can't contain a takeover of the client.

**File transfers are disabled.** The [Windows save code](../../src/attachment.rs) asks Windows to reserve one new Downloads file and refuses a name collision. It submits the destination or a private staged copy for review, stops on rejection, and never launches the file. Windows controls scanning and zone marking. See [attachment handling](../../packaging/windows/README.md#attachment-handling-for-future-dcc-receives) for the limits.

For release checks, see the [installed alias test](../../packaging/windows/test-installed.ps1), [Windows native tests](../../tests/README.md#windows-native-checks), and [binary protections](builds.md#windows).
