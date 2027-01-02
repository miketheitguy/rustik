# Resolve common problems

[Documentation](README.md)

**Table of contents**

- [Fix startup and storage errors](#fix-startup-and-storage-errors)
  - [Check Linux startup restrictions](#check-linux-startup-restrictions)
- [Resolve connection and login failures](#resolve-connection-and-login-failures)
- [Check devices and certificates](#check-devices-and-certificates)
- [Fix terminal problems](#fix-terminal-problems)

Start with the failing stage. If Rustik opens, use `/config` for the active profile, **F2** for connection and account state, and `/go 0` for server replies. Record the exact operation and error code. Remove personal information and secrets before sharing output.

## Fix startup and storage errors

| Symptom | Check | Next action |
| --- | --- | --- |
| Missing `config.json` | On unpackaged builds, look for an explicit `RUSTIK_CONFIG` pointing to a missing file. | Correct the absolute path or remove the override to restore [profile lookup](settings/configuration.md#profile-lookup-order). |
| Existing settings appear to be ignored | Compare `/config` with the file or registry key you edited. | Edit the active source. MSIX checks its private value before HKCU. Restart after external edits. |
| `Missing MSIX application data` at startup | Check the installed package and alias with `Get-AppxPackage Rustik.Client` and `Get-Command rustik`. | Launch the installed alias as the intended user. Check [package deployment](../packaging/windows/README.md#build-the-bundle). |
| Windows shows `Opening HKCU\Software\rustik` with error 5 at launch | Version 0.1.28 displays a warning. Earlier builds may stop. | Upgrade to 0.1.29 or later. Rustik silently checks for a JSON profile and offers setup if none exists. Desktop setup can create a missing key. MSIX uses its private registry. |
| Other registry errors | Record the failing operation and whether the profile is private or in HKCU. | Follow [registry diagnostics](../packaging/windows/README.md#diagnose-registry-access-errors). Avoid broad permissions on HKCU. |
### Check Linux startup restrictions

| Symptom | Check | Next action |
| --- | --- | --- |
| Linux stops during sandbox setup | Identify the missing feature or permission in the startup error. | Check [Strict mode requirements](security/linux.md#strict-and-compatibility-modes), procfs, and locked memory. Review the tradeoffs before opting into compatibility mode. |
| Ubuntu reports permission denied after installation | Check whether AppArmor logged a denial for the client or worker. | Review [custom file rules](security/apparmor.md#allow-a-custom-file) for the exact path, reload the policy and restart Rustik. |

## Resolve connection and login failures

| Symptom | Next action |
| --- | --- |
| A network uses plaintext | Check `/servers show Libera.Chat` with your network name. Choose a documented TLS endpoint. Changing the port alone cannot upgrade an explicit `irc://` URL. |
| TLS validation fails | Check the hostname and system time. Remove `CaFile` from the profile. Check the Windows trust store or the [Linux system CA bundle](security/linux.md#certificates-and-native-libraries). Restart Rustik after Linux trust updates. |
| F2 shows X25519 | The server selected a classical group from the [offered list](security/transport.md#tls-policy). This is permitted by policy. |
| A newly added Linux port fails | Restart to reload the directory and sandbox port list. For a port outside that list, [add it to `LinuxSandbox.ExtraPorts`](settings/sandbox.md#allow-extra-linux-ports). |
| SASL is unavailable or rejected | Check the advertised mechanism, account, and password source or fingerprint. A failed PLAIN login stops registration. After an EXTERNAL failure, check F2 for the account before assuming you are signed in. |
| The wrong certificate appears | Verify the number with `/cert show 1`, then check `/cert assignments` and the actual host and port. Restart after changing a selection. |
| The connection closed without a reason | Read **F2** before reconnecting. Rustik records the last server error or observed timeout or closure and successful PONG writes. |
| Ident times out | Check the alias, direct peer, firewall, port mapping, and [TCP 113 reachability](settings/identd.md#check-network-access). IRC can continue without ident. |

## Check devices and certificates

- **No YubiKey prompt.** Rustik waits for a verified server and compatible signing request. A recent authorization for the same slot can cover five seconds. Use `/cert yubikey lock` before a fresh test.
- **No USB key on Linux.** Attach the PIN-configured device before launch. Check libfido2 and access to its FIDO interface. Restart after hot-plugging.
- **Repeated PIN or touch requests.** Registration can need one additional assertion. Distinct certificate slots authorize separately. See [enrollment](accounts/yubikey.md#enroll-an-identity).
- **Invalid or obsolete file.** Restore the exact encrypted file matching the saved hash. For format v1, follow [the replacement procedure](accounts/yubikey.md#replace-a-version-1-identity).
- **Windows key creation fails.** Record the KSP, algorithm, and failing CNG operation. Check `/cert setup` and the [provider requirements](accounts/certificates.md#select-a-windows-key). A provider probe cannot guarantee enrollment.
- **A store certificate is missing.** Compare `/cert list` in the same build and Windows account that created it. Confirm a unique fingerprint match and usable private key under the actual application token.

## Fix terminal problems

Use a UTF-8 terminal and a font covering the text you need. Invalid incoming UTF-8 lines are discarded. **F3** pauses the visible screen for selection. Press it again to resume. In **F2** the arrows scroll status. Return to chat for input history or use **Ctrl+↑/↓** for the channel nicklist. See [keyboard and mouse](chat/keyboard.md#keyboard-and-mouse-controls).
