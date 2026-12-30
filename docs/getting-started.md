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

1. Start Rustik without arguments. If a profile exists, Rustik uses it immediately. Run `/config` to check the active source.
2. At first launch, accept `irc.libera.chat` and port `6697`, or enter your network's TLS host and port.
3. Enter a nickname or accept the generated guest name. Rustik saves the profile and connects. To cancel setup before saving, type `/quit`.
4. Press **F2**. Check the network, TLS version, and registration status. A guest connection can succeed without SASL.
5. Press **Esc** to return to chat. Use `/go 0` for server replies.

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
