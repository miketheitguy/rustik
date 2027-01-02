# Test Rustik

[Development guide](../docs/development/README.md) · [Security model](../docs/security/README.md)

**Table of contents**

- [Run baseline checks](#run-baseline-checks)
- [Verify release files](#verify-release-files)
- [Test certificates](#test-certificates)
- [Test the terminal](#test-the-terminal)
  - [Chat and account tests](#chat-and-account-tests)
  - [Test on Windows](#test-on-windows)
  - [Test on Linux](#test-on-linux)
  - [Check Linux isolation](#check-linux-isolation)
  - [Test the ident worker](#test-the-ident-worker)
  - [Verify binary safeguards](#verify-binary-safeguards)
- [Verify installed AppArmor profiles](#verify-installed-apparmor-profiles)
- [Test YubiKey authorization](#test-yubikey-authorization)
  - [Verify TLS behavior](#verify-tls-behavior)
  - [Test physical keys](#test-physical-keys)
- [Run Windows checks](#run-windows-checks)
  - [Check the installed package](#check-the-installed-package)
  - [Test file safeguards](#test-file-safeguards)
  - [Run optional certificate tests](#run-optional-certificate-tests)
  - [Interpret provider results](#interpret-provider-results)
- [Interoperability fixtures](#interoperability-fixtures)
- [Audit protocol support](#audit-protocol-support)
  - [Test independent servers](#test-independent-servers)
  - [Rebuild the offline inventory](#rebuild-the-offline-inventory)
- [Run security checks](#run-security-checks)
  - [Verify process policies](#verify-process-policies)
  - [Run AddressSanitizer](#run-addresssanitizer)

## Run baseline checks

Run these commands from the repository root.

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
python tests/documentation.py
```

The documentation check resolves local Markdown links and headings, parses JSON examples, and compares the documented downloads with the release workflow.

Before running terminal tests, build the release binaries with [the Windows release script](../docs/development/build.md#build-the-windows-executable) or [the Linux release script](../packaging/linux/README.md).

For [both Debian packages](../packaging/linux/README.md#build-a-debian-package), run `bash packaging/linux/build-deb.sh --all` on Linux. Check `dpkg-deb -c` and `dpkg-deb -f` for the expected pair of executables, architecture, permissions and target runtime dependencies. The cross-target CFI probe uses `tests/cfi.py <probe> enabled --qemu x86_64` or `--qemu aarch64`. Require the matching call to pass and the mismatched call to trap, even under emulation. Report native client and worker policy tests separately.

## Verify release files

Exercise the Linux release on hosts with both Clang and GCC available. Target C objects must still use GCC. Verify the link and both CFI probe outcomes before packaging.

After building both Debian packages and the Windows bundle, rehearse the [release workflow](../docs/development/releases.md#publish-a-github-release) on Linux with Python 3.11+ and `dpkg-deb`. The output directory must be new.

```bash
python3 tools/release_assets.py --output target/release-preview
(cd target/release-preview && sha256sum --check SHA256SUMS)
```

Check that both MSIX files match their bundle members and that the two Debian files retain their original bytes. Passing `--tag v0.0.0` against a different version must fail. A missing package or a renamed package with the wrong architecture must also fail before publication.

## Test certificates

On Windows, `python tests/certificates.py <binary>` checks that the client lists the Personal store and rejects Linux PEM creation without creating a directory or changing the profile.

On Linux, use the [terminal test commands](#test-the-terminal) below. The test creates a disposable PEM identity through the UI, selects it, restarts and checks the exact certificate received by a loopback TLS server during SASL EXTERNAL. For token tests, install SoftHSM2 and OpenSC and insert `env RUSTIK_TEST_SOFTHSM=/usr/lib/softhsm/libsofthsm2.so` before `python3` in the certificate test command. Use the absolute path of the **SoftHSM test module only**. The test creates a temporary store, generates P-256 and P-384 signing keys on that token and checks fingerprint selection on TLS 1.3 and URI selection on TLS 1.2. Run against the hardened release to exercise the CFI boundary.

## Test the terminal

The harness runs the compiled application in a pseudo-terminal. It checks that initial startup and saving network preferences leave all three loopback listeners idle. On restart only the two selected networks receive registrations. TLS scenarios explicitly issue `/connect`. A temporary server binds to IPv4 loopback on an ephemeral port. It uses the OpenSSL command-line tool to generate a short-lived ECDSA certificate with a loopback IP subject alternative name. The client trusts that certificate for this test process only. The test exercises TLS 1.3 and TLS 1.2, registration, early PING, multi-line capability negotiation, autojoin, roster, timestamps, RGB input and output, control-character filtering, invalid UTF-8 recovery, multilingual keyboard input, actions and QUIT.

The first TLS 1.3 scenario also checks disconnect, reconnect, handling a server ERROR, network selection from a temporary home directory, an explicit plaintext session without credentials, a channel URL, moderation, ignores and aliases. It exercises a Ratatui redraw via Ctrl+L. The harness enables colors in the child process even if the test environment sets `NO_COLOR`.

### Chat and account tests

The chat scenarios open `/status` from a joined channel, check the SASL result, current account, server software and MOTD, and verify that PING still works while the status window is open. The tests also exercise editable input recall, private conversation isolation, UTF-8 draft restoration, sensitive service commands, and Ctrl+arrow nicklist scrolling.

PLAIN sessions use synthetic UTF-8 credentials. TLS 1.2 runs exercise each of the three symmetric ciphers separately. With Python `SSLContext.set_groups` and OpenSSL 3.5 or newer, additional runs require each of X25519MLKEM768, SecP384r1MLKEM1024, SecP256r1MLKEM768 and conventional X25519 separately. Two more runs require a separate client certificate and verify the SASL EXTERNAL exchange over TLS 1.3 and 1.2. The OpenSSL executable must be on PATH or in the default Git for Windows installation.

### Test on Windows

On Windows use Python with [pywinpty](https://pypi.org/project/pywinpty/) in a test environment. The terminal, ident and conformance scripts first check that the supplied release executable rejects the self-signed loopback server. For successful TLS sessions the terminal, ident and conformance scripts use Cargo’s Windows test executable. Only that executable accepts the temporary server certificate in memory. The scripts leave Windows trust stores unchanged.

```powershell
python -m pip install pywinpty==3.1.2
python tests/terminal.py target/release/rustik.exe
python tests/ident.py target/release/rustik.exe
```

### Test on Linux

On Linux use Python 3.11 or newer, OpenSSL, util-linux and `ca-certificates`. Run the TLS tests through `tests/linux_trust.sh`. It needs root to create a private mount namespace and mount a temporary filesystem over `/etc/ssl/certs` there. The script creates a disposable CA and server certificate, makes the mount read-only and runs the tests as your regular user. It leaves the host trust store unchanged. The release client must reject an unrelated certificate even with `SSL_CERT_FILE` set, then accept the certificate signed by the temporary system CA.

For paired x86-64 and ARM64 release checks, boot both guests from the same kernel source package and revision. The 0.1.15 comparison uses Debian `linux` version `7.4-1~exp1` with images `7.4-amd64` and `7.4-arm64`. Record `uname -mrv` inside each guest and compare the Debian revision and the Landlock ABI reported by the client and ident policy tests. Keep older-kernel coverage separate from the architecture comparison.

```sh
binary=target/linux/$(rustc -vV | sed -n 's/^host: //p')/release/rustik
python3 tests/elf.py "$binary"
python3 tests/cfi.py "$(dirname "$binary")/examples/cfi_probe" enabled
# Use a separate process per policy test. Landlock before ABI 8
# requires a single thread when the policy is installed.
(
export RUSTFLAGS="-Cpanic=abort -Zpanic-abort-tests"
cargo +nightly-2026-10-01 test --locked -Zpanic-abort-tests --bin rustik -- --ignored --exact linux::tests::strict_policy --nocapture
cargo +nightly-2026-10-01 test --locked -Zpanic-abort-tests --bin rustik-ident -- --ignored --exact helper_policy --nocapture
)
# This also starts the adjacent ident worker on an unprivileged port
# and checks the capabilities, no_new_privs and seccomp state of each thread.
python3 tests/linux_setup.py "$binary"
sudo bash tests/linux_trust.sh "$(id -un)" python3 tests/terminal.py "$binary"
sudo bash tests/linux_trust.sh "$(id -un)" python3 tests/certificates.py "$binary"
sudo bash tests/linux_trust.sh "$(id -un)" python3 tests/conformance.py "$binary"
sudo bash tests/linux_trust.sh "$(id -un)" python3 tests/ident.py "$binary"
```

### Check Linux isolation

The ident fixture uses loopback only and requires the matching `rustik-ident` beside the client on Linux. It tests a second source IP with the correct port pair, a callback before TLS, independent simultaneous registrations, IPv4 and IPv6, session switching and listener shutdown. It uses Direct on TCP 9113 by default. Set `RUSTIK_TEST_IDENT_PORT=113` to test Auto on loopback where binding TCP 113 is permitted. Loopback skips gateway discovery. The Rust worker tests exercise PCP, NAT-PMP and UPnP IGD against local simulators and check stale callbacks, cancellation and deadlines.

The Linux setup test uses a temporary home directory and pseudo-terminal. It checks first launch, UTF-8 profile creation, directory and file permissions, profile editing after confinement and the running client's capability sets. The client policy test checks Landlock separately before testing the combined sandbox. It exercises allowed and denied TCP connections, denied listeners, UDP filtering, theme enumeration, write-only enrollment and read access to individual managed keys. It also verifies that the loaded roots remain available while Landlock blocks reopening the system bundle.

### Test the ident worker

The Linux helper policy test uses fresh subprocesses for Direct, Auto and Auto with an empty gateway list. It verifies outbound TCP permissions against IPv4 and IPv6 loopback listeners, bind restrictions, denied file reads, UNIX socket and executable memory restrictions, and UDP filtering on ABI 10 or later. It needs no privileged port.

On Linux, `tests/ident.py` also starts the release worker with a private socket pair and checks its effective, permitted, inherited and ambient capability sets in procfs. It checks that seccomp filtering and `no_new_privs` are active while the listener is open. Run on a host with the default procfs visibility or in a disposable guest.

### Verify binary safeguards

The [ELF](elf.py) and [PE](msix.py) checks reject known build paths, writable executable sections or segments, and missing Rust safety diagnostics. The Windows checks distinguish the desktop startup DLL search policy from MSIX package resolution. The diagnostics are a smoke test for the pinned compiler. Recheck them when updating Rust.

The CFI probe runs separately with the client's release flags. It checks that a matching indirect call succeeds and a mismatched pointer type triggers a trap. For the GNU ld fallback, run the probe from that build with `disabled` and expect both calls to return. Run cross-built binaries on the target architecture.

The harness launches rustik without arguments and supplies a temporary UTF-8 JSON profile through `RUSTIK_CONFIG`. It leaves normal profiles untouched.

## Verify installed AppArmor profiles

Use a **disposable Ubuntu guest** with AppArmor enabled, Strict mode prerequisites, passwordless sudo for the test user, Python 3.11+, OpenSSL, libfido2, SoftHSM2 and OpenSC. The following test installs a package, changes AppArmor policy, creates synthetic homes, removes Rustik and purges its conffiles. Discard the guest afterward. Run on both amd64 and arm64.

```sh
bash packaging/linux/build-deb.sh
bash tests/apparmor_install.sh --disposable-guest target/deb/rustik_*_$(dpkg --print-architecture).deb
```

Use a clean build directory with only one matching version. The test checks actual process labels, separates AppArmor denials from Landlock, exercises complain and enforce modes and repeats the terminal, certificate, ident and conformance suites. It queries the loaded policy for Yubico and unrelated USB device paths and initializes libfido2. Run the hardware checks below separately. The isolated fixture overrides are for tests only. The build also runs `tests/apparmor_package.py` without installing anything. That test reports when the offline parser is unavailable.

The script builds two lower-version fixtures from the supplied package. They reuse its binaries so the test isolates `dpkg` and AppArmor behavior. The first has no policy. The second adds an older client profile. The final upgrade checks both running processes, replacement of the unmodified client profile, preservation of a locally edited worker profile, and an administrator override. Separate probes use an ordinary home directory to check vault and theme filenames, then verify a password file is readable only after adding an exact read rule for the client.

## Test YubiKey authorization

Run `cargo test --locked --bin rustik assign` for endpoint pinning, assignment edits and isolation of concurrent requests. The opt-in Windows `config::registry::native_registry_profile` test uses a disposable HKCU key and also exercises the packaged profile format with `--features msix`. On Linux, `tests/certificates.py` saves a named network assignment through the TUI, checks the serialized endpoint and SHA-512 fingerprint, restarts and verifies the actual leaf and SASL EXTERNAL on loopback.

Run `cargo test --locked --bin rustik vault` on both platforms. Linux can additionally run `cargo test --locked --bin rustik vault::linux::ffi::runtime_abi -- --ignored --exact` with libfido2 installed. The synthetic device generates real ES256 signatures over fresh challenges. Loopback tests verify TLS signatures independently with AWS-LC, negotiate EXTERNAL and check that failed server verification sends no IRC registration. Simulated prompt refusal and signing errors exercise one fresh TLS connection without a client certificate. A server rejection of EXTERNAL must still allow CAP END and welcome 001. The tests cover cancellation, one-use signers, grace expiry, metadata and ciphertext changes, wrong certificates, malformed COSE and two independent TLS hostnames.

### Verify TLS behavior

The TLS 1.2 and TLS 1.3 loopback tests count unlock attempts. On Windows desktop and MSIX, the tests use the Windows verifier with a temporary in-memory trust anchor for positive cases. A fresh self-signed server must fail with ordinary Windows trust. No test root is installed. Missing client requests, incompatible schemes, wrong hostnames and future-dated server certificates must cause zero prompts. Concurrent connections to two hostnames must share one unlock. A blocked simulated authenticator lets the current-thread runtime advance past the TLS network deadline, handle `/status` and answer PING before releasing the signer.

On Windows, `python tests/yubikey_appcontainer.py` runs the WebAuthn availability check, registration options, versioned result parsing and synthetic signing tests in disposable AppContainers. It never opens a consent prompt or enrolls a credential. The vault suite checks that a false or absent PRF flag still permits verification over USB, rejects unconfirmed transports and malformed PRF results, and verifies that invalid outputs and mismatched signing keys leave no file. Simulated tokens cover PRF at registration, the single-assertion fallback, shared credentials, separate SPKI inputs, backup exclusion and rejection of v1 files.

### Test physical keys

Hardware qualification requires disposable real keys, a test account and a controlled TLS server. Keep PINs and decrypted secrets out of logs. Repeat on native Windows desktop, MSIX and Linux with the sandbox enabled.

1. Attach two PIN-configured USB keys before launch. Enroll P-384 on one. Count registration and assertion requests separately. Expect a single registration plus one assertion only if registration returns no PRF output. Create a second identity with `reuse=1` using the actual catalogue number. Verify one assertion, distinct fingerprints and independent unlocks. Check OS or local prompts and verify cancellation leaves the profile unchanged. Select the credential and restart Rustik. Compare the leaf SHA-512 seen by the server with `/cert show`. A reconnect keeps the previous selection.
2. Confirm an unrelated key cannot unlock the copied file. Cancel a pending request and confirm there is no fallback or automatic PIN retry. Never deliberately exhaust a key's PIN attempts.
3. Open two controlled TLS URLs with `/connectcert`. Confirm one unlock prompt and independent CertificateVerify messages. Repeat after five seconds and after `/cert yubikey lock`. Verify `/connect` to a different host sends no certificate.
4. Enroll the backup and verify both slots work with their respective keys, including after restart. Copy each immutable file to the other platform and repeat in both directions. Test ML-DSA-87 with a compatible TLS 1.3 server. Confirm an incompatible server receives no IRC registration.
5. Test unplugging during a touch prompt, PIN cancellation, timeout while typing, and rejection of a modified file before prompting. Check terminal scrollback, profile and logs for secret disclosure. Confirm `/cert export` refuses the slot.

## Run Windows checks

Run `python tests/msix.py` after building the bundle. It inspects the x64 and ARM64 binaries and checks each manifest for AppContainer trust, the app silo runtime, the alias and the required capabilities without launching either binary.

Run `python tests/windows_isolation.py` as an ordinary user. A disposable AppContainer reads a shared fixture and writes in a scratch directory. Windows must deny reads and writes to a separate private file, edits to the shared fixture and requests for memory access to the test parent. The test never reads or writes process memory.

### Check the installed package

After installation, run [test-installed.ps1](../packaging/windows/test-installed.ps1) on each native architecture for alias activation. To check actual confinement, start one installed Rustik client normally. After the interface appears, run the following in another PowerShell window from the repository.

```powershell
./packaging/windows/test-installed.ps1 -RunningProcessId (Get-Process -Name rustik).Id
```

The live check matches the package full name against registration and queries the process token for Low integrity, AppContainer and app silo. It verifies dynamic code, image load, extension point, strict handle and CFG policies. This mode leaves the client running. The temporary test covers file and process denials separately and does not establish installed app silo activation.

### Test file safeguards

The regular unit suite covers unsafe attachment names, cancellation, rejection, scanner removal and destination collisions. On Windows with NTFS zone marking enabled, these optional checks submit disposable text files to Attachment Manager. Zone checks are test-only.

- `cargo test --locked --bin rustik attachment::tests::native_save -- --ignored --exact` checks a Unicode-named file and Restricted Sites mark in a temporary folder.
- `cargo test --locked --bin rustik attachment::tests::native_downloads -- --ignored --exact` creates and removes a unique text file in the actual Downloads folder. It checks the contents, mark, duplicate refusal and staging cleanup.
- `python tests/downloads_appcontainer.py` exercises the same Downloads path in a temporary AppContainer without installing an MSIX. The parent checks the actual Downloads file for an Internet or Restricted Sites mark, then removes the test file. Only the scratch directory gets a write grant. Installed Win32 App Silo activation requires separate testing.

The [Windows MSIX build](../packaging/windows/README.md#build-the-bundle) runs `tests/msix.py --bundle <candidate> --publisher <publisher>` before publishing the unsigned bundle. Use `python tests/msix.py` to repeat inspection of the default output. The test checks that the bundle contains exactly the x64 and ARM64 packages, with matching identities, the full capability set, isolated app declarations and the console alias. It compares both executables to the hardened builds, checks the Windows minimum version, PE security flags and x64 CET compatibility, and inspects ARM64 instructions for signed returns and branch landing pads. To include the desktop tools, build them with `./packaging/windows/release.ps1` and `./packaging/windows/release.ps1 -Architecture arm64`, then run `python tests/msix.py --desktop`. Native ARM64 runtime tests require an ARM64 machine.

### Run optional certificate tests

Run these optional checks in PowerShell after building the release binaries and installing pywinpty. The registry test creates a unique volatile test key under HKCU\Software and removes it afterward. Run it with both feature sets to check registry reads, writes, resets, SASL transitions, JSON fallback and certificate path rules. These tests run outside AppContainer. The [installed alias test](../packaging/windows/README.md#sign-and-verify-the-bundle) checks alias activation and profile selection after signing and installation. Use the live PID check above to verify the installed token. The store test runs `/cert setup` and creates a disposable Software KSP certificate. It verifies that the profile stays unchanged until `/cert use`, compares the displayed SHA-512 fingerprint with the saved value, clears the selection, then tests SASL EXTERNAL by Windows thumbprint, SHA-256 fingerprint and SHA-512 fingerprint. It deletes the newly generated client certificate and private key in a cleanup block. It never enrolls Windows Hello or provisions TPM keys.

```powershell
cargo test --locked --bin rustik config::registry::native_ -- --ignored
cargo test --locked --features msix --bin rustik config::registry::native_ -- --ignored
.\tests\windows-store.ps1
.\tests\windows-store.ps1 -Exportable
# With VBS, ML-DSA and a compatible OpenSSL server
.\tests\windows-store.ps1 -MlDsa
cargo test --locked --bin rustik cert::windows::tests::software_roundtrip -- --ignored --exact
cargo test --locked --bin rustik cert::windows::signing::tests
cargo test --locked --bin rustik cert::windows::tests::software_mldsa -- --ignored
cargo test --locked --bin rustik cert::windows::tests::vbs_mldsa87 -- --ignored --exact
cargo test --locked --bin rustik cert::windows::tests::hello_preflight -- --ignored --exact
python tests/hello_appcontainer.py
```

### Interpret provider results

`pss_retry_signs_and_verifies_with_cng` simulates the initial TPM attribute error, signs with an ephemeral Software KSP key and checks that Windows rejects a modified signature. It runs without installing a certificate. The optional store tests cover P-256, P-384, P-521, RSA-2048/3072/4096, ML-DSA-44/65/87 and VBS-protected ML-DSA-87 on supported Windows builds.

`hello_preflight` asks the Microsoft Passport KSP to accept a fresh user-qualified container name and signing settings. It releases the handle before finalization and leaves the certificate store untouched.

`hello_appcontainer.py` runs this check with a temporary AppContainer profile and the package’s `sharedUserCertificates` capability. It checks the child token, the app-scoped Passport name, RSA-2048 and the export policy. It also runs the provider checks used by `/cert setup`, including the Windows Hello availability query. It removes the profile and test executable afterward. This exercises AppContainer restrictions without installing an MSIX. Installed app silo activation and Windows Hello consent need separate tests.

The separate `hello_roundtrip` test requires an enrolled Windows Hello user and may prompt for consent. It creates a temporary personal certificate, reopens it, requests an RSA-PSS signature and rolls back the certificate and key.

## Interoperability fixtures

The four JSON files are UTF-8 conversions of the `tests` arrays in the corresponding YAML files from [ircdocs/parser-tests at 6b417e6](https://github.com/ircdocs/parser-tests/tree/6b417e666de20ba677b14e0189213b3706009df6/tests). Daniel Oaks and contributors released these fixtures under [CC0 1.0](https://creativecommons.org/publicdomain/zero/1.0/). Upstream credits include grawity, Mozilla and Sadie. Conversion used Python's PyYAML safe loader and JSON encoder with Unicode preserved. No download is required to run the tests.

`src/vectors.rs` checks all 35 message splits, 18 message joins, 7 userhost splits and 6 wildcard groups. Comparisons normalize the command to uppercase on input. Tag values, source text and parameter whitespace are compared exactly.

## Audit protocol support

Run [the audit](../CONFORMANCE.md) separately from the ordinary regression suite. It uses the same Python, OpenSSL and PTY dependencies as the terminal test. It runs all comparisons and exits with status 1 on a mismatch. A traceback indicates a test setup or execution error. Run Python with assertions enabled.

Windows

```powershell
python tests/conformance.py target/release/rustik.exe
```

Linux

```sh
sudo bash tests/linux_trust.sh "$(id -un)" python3 tests/conformance.py "$binary"
```

### Test independent servers

For the independent server tests, the following Ubuntu 26.04 commands unpack the daemons without installing system services. The binaries need the usual runtime libraries, including GnuTLS. Run as an ordinary user. The script starts each server on IPv4 loopback with a temporary configuration, runs a second client as an observer, then stops the server.

```sh
cargo build --locked
mkdir -p target/interop
(
    cd target/interop
    apt download ngircd inspircd libident0
    for package in ngircd*.deb inspircd*.deb libident0*.deb
    do
        dpkg-deb -x "$package" local
    done
)
python3 tests/interop.py target/debug/rustik target/interop/local
```

The WSL audit used `CARGO_TARGET_DIR=target/linux` and the corresponding binary path `target/linux/debug/rustik`. The tested Ubuntu packages were `ngircd 27-2build1`, `inspircd 4.7.0+ds1-2build2` and `libident0 0.32-5build1`.

The [numeric examples](numerics.txt) use the form `NNN me parameters` with no source. Keep exactly one synthetic example per code in the inventory, including placeholders for reserved numerics. The Rust suite verifies this mapping, then runs each row with three source and tag variants. The terminal audit replays the same examples over TLS and checks that a following PING succeeds without spurious responses. A numeric example does not establish a server's authorization policy.

The independent server test uses two accounts on a temporary loopback-only network. The first account grants channel operator privileges to the test client so that TOPIC, bans, KICK, INVITE and rejoining can be exercised without public traffic.

### Rebuild the offline inventory

Save the unmodified [Modern IRC HTML](https://modern.ircdocs.horse/) as `target/spec/modern.html` and the RFC Editor text files from `https://www.rfc-editor.org/rfc/rfcNNNN.txt` as `target/spec/rfcNNNN.txt` for 1459, 2810, 2811 and 2812. Run `python tools/spec_index.py` and review the diff in `tests/spec-index.json` against the source changes before accepting new expectations.

## Run security checks

Run `python tools/security.py` on Windows x64 and `python3 tools/security.py` on Linux x86-64 from the repository root. These local checks work independently of GitHub Actions. Install `cargo-deny`, the pinned `nightly-2026-10-01` toolchain with `rust-src` and `miri`, and the normal platform build tools. On Windows, install the C++ AddressSanitizer component in Visual Studio Installer. Linux needs `cargo-fuzz` and a C++ compiler.

The runner checks the application and fuzz lockfiles against RustSec and source policy, runs parser mutations, and executes the wire tests under Miri. Windows additionally runs the AddressSanitizer suite. Linux runs 10,000 coverage-guided libFuzzer cases with AddressSanitizer against the actual wire and ISUPPORT parsers. The seeds are tracked. Generated corpus entries and crash files stay local. Reproduce a failure with `cargo +nightly-2026-10-01 fuzz run irc <artifact>` and add a minimized regression case.

### Verify process policies

A Windows unit test simulates policy read and write failures and checks that Rustik still tries later protections. A disposable child tests the effective policy bits after two startup attempts. The opt-in temporary AppContainer tests also request these protections before Passport preflight and Downloads review. The Linux strict sandbox test checks the startup notice and exercises allowed and denied operations in a child process.

### Run AddressSanitizer

Run `cargo deny --locked check advisories`, `cargo clippy --locked --all-targets -- -D warnings` and `cargo test --locked`. For Windows releases use an x64 Visual Studio developer shell with the Windows SDK and the pinned nightly with rust-src. Run the optional AddressSanitizer (ASan) test from the repository root with Python 3 on `PATH`.

```powershell
cargo test-release
./packaging/windows/release.ps1
cargo +nightly-2026-10-01 --config .cargo/windows-nightly.toml --config .cargo/asan.toml test --locked --profile asan --target-dir target/asan
dumpbin /headers /loadconfig target\release\rustik.exe
```

The [Windows ASan runner](../tools/windows_asan.py) uses an existing x64 runtime on `PATH` or finds it with Visual Studio's `vswhere.exe`. It adds the compiler folder only to the test process's environment. If the [MSVC runtime DLL](https://learn.microsoft.com/en-us/cpp/sanitizers/asan-known-issues?view=msvc-170) is missing, the runner stops in the terminal before Windows can display a missing-DLL dialog. Run ASan tests through Cargo with the configuration shown above. Launching the test executable directly skips this check.

Inspect both executable headers for high entropy ASLR, dynamic base, NX compatibility, CET compatibility and populated Guard CF tables. The Windows release scripts rebuild the Rust standard library and request stack protectors on all functions. The `hardened` feature checks the effective target flags in `build.rs`. PE headers alone cannot establish stack canary coverage. EH continuation guard is omitted because the AWS-LC assembly objects lack the required metadata. No linker override suppresses that diagnostic. ASan covers instrumented Rust code and the rebuilt standard library. Native dependencies use their own compiler settings.
