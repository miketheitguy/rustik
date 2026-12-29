# Get started

Connect to Libera.Chat and join a channel using a guest nickname. You need a UTF-8 terminal and outbound access to TCP port 6697. No IRC account is required for this walkthrough. Some channels restrict participation to registered accounts.

[Documentation](README.md) · [Troubleshooting](troubleshooting.md)

## Choose a build

Use the x64 or ARM64 build matching your system. If you have the source tree, follow [Build Rustik](development.md#build-rustik) first.

| Build | Before launch | Start |
| --- | --- | --- |
| Windows desktop ZIP | Extract the archive. Install the matching Visual C++ runtime if needed. | In PowerShell, open the extracted folder and run `.\rustik.exe` |
| Windows isolated MSIX bundle | Use Windows 11 24H2 with app silo support and the matching VCLibs framework. Follow the [package installation guide](../packaging/windows/README.md#sign-and-verify-on-a-test-system). | Open Windows Terminal as the installing user and run `rustik` |
| GNU/Linux archive | Extract the archive. Keep `rustik-ident` beside the client if you use ident. Check [kernel requirements](../packaging/linux/README.md#policy). | Run `./rustik` as your regular user |

The MSIX bundle contains both Windows architectures. An [unsigned development bundle](../packaging/windows/README.md#unsigned-development-bundle) needs a separate deployment procedure. Use a verified signed bundle for the standard installation steps. Use the installed `rustik` alias so Windows can apply the package settings and provide access to local app data.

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
