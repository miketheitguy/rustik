# Release Rustik

[Documentation](../README.md) / [Development](README.md)

**Table of contents**

- [Publish a GitHub release](#publish-a-github-release)
  - [Publication safeguards](#publication-safeguards)
- [Update data and versions](#update-data-and-versions)

A manual build produces files for review. Publishing requires a version tag on the reviewed commit.

## Publish a GitHub release

The [Release packages workflow](../../.github/workflows/release.yml) builds the Windows x64 and ARM64 packages together on Windows Server 2025. It builds each Debian package on a native Ubuntu 24.04 runner for that CPU. Both Linux jobs run entirely on Linux. The release workflow uses the same pinned Rust nightly, rebuilt standard library and package checks as the local scripts.

1. Include the workflow, `tools/release_assets.py` and both platforms' packaging and test scripts in the release commit. The repository must allow GitHub Actions and the official GitHub actions used by the workflow. Keep the repository setting under maintainer control.
2. For a rehearsal, select **Actions → Release packages → Run workflow** once the workflow is on the default branch. Download `release-assets` and check `SHA256SUMS`. Manual runs never publish, including runs on a tag.
3. For publication, synchronize the Rust package and lockfile versions with the four-part MSIX manifest version. For example, Rust `0.1.26` needs MSIX `0.1.26.0` and a new Git tag `v0.1.26`. Push that tag on the reviewed release commit. A branch push alone cannot publish.
4. Check the project's [Releases](https://github.com/miketheitguy/rustik/releases) page for `rustik-x64.msix`, `rustik-arm64.msix`, `rustik.msixbundle`, `rustik_<version>_amd64.deb`, `rustik_<version>_arm64.deb` and `SHA256SUMS`. Windows files use the unsigned development publisher. Use the bundle for Windows upgrades.

### Publication safeguards

Publishing a new tag requires the Windows and Linux checks from the same commit as well as package assembly. A manual build skips publication and the tag checks. Only the publish job requests `contents: write`. It uses the workflow token, checks that the tag still resolves to the built commit and calls [GitHub CLI release create](https://cli.github.com/manual/gh_release_create) with the files attached. No personal access token or code-signing key is required. If publication fails, check for a draft or existing release before retrying. The workflow does not replace a published release. Use a new patch version and tag for replacements.

## Update data and versions

- [The network importer](../../tools/networks.py) reads [netsplit.de](https://netsplit.de/networks/) and operator TLS data. Run `python tools/networks.py` to regenerate [servers.json](../../servers.json). Inspect the diff before building. The importer caches pages in `target/netsplit`. Existing user directories remain unchanged.
- Follow [the inventory procedure](../../tests/README.md#rebuild-the-offline-inventory) when changing the protocol corpus. Keep the [compatibility policy](../../COMPATIBILITY.md) separate from [dated test results](../../CONFORMANCE.md).
- For each replacement package, increment the patch version in `Cargo.toml`, synchronize `Cargo.lock`, and set the matching four-part version in [AppxManifest.xml](../../packaging/windows/AppxManifest.xml). Verify both payload versions and the publisher.
- Keep generated binaries, real profiles, and credentials out of Git. Record native, cross-compiled, simulated, and physical test results separately.
