# Get started

Connect to Libera.Chat and join a channel using a guest nickname. You need a UTF-8 terminal and outbound access to TCP port 6697. No IRC account is required for this walkthrough. Some channels restrict participation to registered accounts.

[Documentation](README.md) · [Troubleshooting](troubleshooting.md)

## Choose a build

Choose the build for your system. The [release workflow](development.md#publish-a-github-release) produces unsigned Windows packages, Ubuntu packages, and `SHA256SUMS`. If you’re building from source, follow [Build Rustik](development.md#build-rustik).

| Build | Before launch | Start |
| --- | --- | --- |
| Windows desktop, built locally | Install the Visual C++ runtime for x64 or ARM64 if needed. | Open the folder containing the [desktop build](development.md#build-rustik) in PowerShell and run `.\rustik.exe` |
| Windows MSIX | Use Windows 11 24H2 with app silo support and the matching VCLibs framework. Install the [unsigned development bundle](../packaging/windows/README.md#unsigned-development-bundle) only if you have verified it. | Open Windows Terminal as the installing user and run `rustik` |
| Ubuntu | [Install the Debian package](../packaging/linux/README.md#start-a-packaged-build) for amd64 or arm64. It includes the ident worker and both AppArmor profiles. | Run `rustik` as your regular user |

On Windows, use `rustik.msixbundle` for upgrades. It contains both architectures. If you have a [signed bundle](../packaging/windows/README.md#sign-and-verify-on-a-test-system), follow the instructions for that publisher. Back up your profile before changing package families.

## Create a profile

Start Rustik without arguments. If a profile exists, Rustik uses it immediately. Run `/config` to check the active source.

On first launch, press **Enter** at each prompt to use the suggestions. Type `/quit` at any prompt to cancel before saving.

| Prompt | What to enter |
| --- | --- |
| Nickname | Pick a public name or keep the generated guest nickname. |
| Alternate nickname | Pick a different name. If the server rejects your first choice during registration, Rustik tries this one once. |
| IRC username | A short name without spaces, such as `rustik`. Other users may see it. |
| Real name | An alias is fine. This field can appear in a WHOIS reply. |
| Email | For privacy, keep the generated address ending in `@example.invalid`. You can enter another address. Rustik saves it locally and never sends it during IRC registration. |
| Network | Press **Enter** for **Libera.Chat** (recommended), type another listed number or name, or enter `0` for a custom TLS host and port. |

Rustik saves the profile and stays offline. Type `/connect` to connect to the saved server. Use **F4** or `/networks` to [choose networks for future launches](servers.md#autoconnect). Press **F2** to check the network, TLS version and registration status. Press **Esc** to return to chat. Use `/go 0` for server replies.

## Join a channel

Enter each command on its own line in Rustik.

```text
/join #rust
/names #rust
```

Look for the channel tab and nicklist. Read the topic before posting. An explicit `/names` request prints the list. Automatic join replies update the sidebar quietly.

| To… | Use |
| --- | --- |
| Switch conversations | **Tab** or **Shift+Tab** |
| Return to the channel | `/go #rust` |
| Save the channel for future launches | `/set Join #rust` replaces the autojoin list |
| Leave the channel | `/part` in the channel |
| End all sessions | `/quit` |

To keep your guest session while you set up an account, see [Authentication](authentication.md). To connect elsewhere, see [Servers and sessions](servers.md).
