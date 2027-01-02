# Install Rustik

[Documentation](README.md)

Rustik runs on x86-64 and ARM64. On Windows, choose the installed MSIX package for [package isolation](security/windows.md) or build the desktop executable locally. On Ubuntu, the Debian package includes the client and its optional ident helper.

> [!IMPORTANT]
> If you used a YubiKey with Rustik 0.1.21 or earlier, [plan the migration](accounts/yubikey.md#replace-a-version-1-identity) before upgrading.

## Choose a build

Choose the build for your system. The [release workflow](development/releases.md#publish-a-github-release) produces unsigned Windows packages, Ubuntu packages, and `SHA256SUMS`. If you’re building from source, follow [Build Rustik](development/build.md#build-rustik).

| Build | Before launch | Start |
| --- | --- | --- |
| Windows desktop, built locally | Install the Visual C++ runtime for x64 or ARM64 if needed. | Open the folder containing the [desktop build](development/build.md#build-rustik) in PowerShell and run `.\rustik.exe` |
| Windows MSIX | Use Windows 11 24H2 with app silo support and the matching VCLibs framework. Install the [unsigned development bundle](../packaging/windows/README.md#unsigned-development-bundle) only if you have verified it. | Open Windows Terminal as the installing user and run `rustik` |
| Ubuntu | [Install the Debian package](../packaging/linux/README.md#start-a-packaged-build) for amd64 or arm64. It includes the ident worker and both AppArmor profiles. | Run `rustik` as your regular user |

On Windows, use `rustik.msixbundle` for upgrades. It contains both architectures. If you have a [signed bundle](../packaging/windows/README.md#sign-and-verify-on-a-test-system), follow the instructions for that publisher. Back up your profile before changing package families.

After launch, [create your profile](getting-started.md#create-a-profile).
