# Binary hardening and evidence

Use this page to review a release candidate. The build scripts, executable metadata, and live process each provide different evidence. Start with [the build instructions](../development.md#build-rustik).

[Security model](README.md) · [Windows isolation](windows.md) · [Linux isolation](linux.md)

## Shared baseline

- [Cargo policy](../../Cargo.toml) denies unsafe code by default. Narrow exceptions isolate platform calls. Unsafe operations inside unsafe functions and undocumented unsafe blocks have separate lint checks.
- Release overflow checks catch arithmetic errors. Panic abort stops execution after a failed invariant, at the cost of skipping normal destructor cleanup. Zeroization on drop cannot cover an abort.
- The release scripts rebuild the Rust standard library with the pinned nightly and stack protection. [Build checks](../../build.rs) reject missing required options in hardened builds. An ordinary release profile build lacks this evidence.

## Windows

[Windows release script](../../packaging/windows/release.ps1) · [Compiler configuration](../../.cargo/windows-nightly.toml)

| Mechanism | Purpose | Evidence |
| --- | --- | --- |
| ASLR, high-entropy VA, NX | Randomize image placement and restrict execution from data pages | PE characteristics |
| Control Flow Guard (CFG) | Restrict indirect call targets | Compiler instrumentation and load configuration metadata |
| Stack protection | Detect selected stack overwrites | Rust stack-protector flags, native compiler flags, and security cookie |
| x64 CET compatibility | Declare compatibility with hardware shadow stacks | Linker flag and PE inspection. Enforcement depends on Windows and hardware. |
| ARM64 BTI and PAC-RET | Restrict branch landing sites and sign return addresses using the B key | Inspect emitted landing pads and signed returns. Assembly needs independent review. |

Run `python tests/msix.py --desktop` after building both desktop architectures and the bundle. [The test](../../tests/msix.py) compares packaged binaries with the hardened builds and checks the manifest. It cannot establish native ARM64 runtime enforcement on an x64 host.

## Linux

[Linux release script](../../packaging/linux/release.sh) · [ELF checks](../../tests/elf.py) · [CFI probe](../../tests/cfi.py)

The release script checks position-independent executables, full RELRO, a non-executable stack, no writable executable segments, and stack-check support. These checks apply to the client and ident helper.

LLVM control-flow integrity (CFI) checks types at indirect calls. Rustik enables it by default on both architectures with linker-plugin LTO and LLD. A runtime probe exercises a valid call and a deliberately mismatched one. A successful negative test traps the latter.

**Coverage limits.** The Rust instrumentation excludes native AWS-LC code. [The exception list](../../packaging/linux/cfi.ignore) covers specific dynamically resolved functions and provider boundaries where matching LLVM type metadata is unavailable. Review it whenever the toolchain or native dependencies change. The pinned LLD lacks the GNU memory-seal ELF property. Runtime MDWE and `mseal` remain separate controls.

x86-64 requests branch and return protection. ARM64 requests branch protection. A compiler request cannot establish that every linked object has a given property or that hardware enforces it. Rustik does not require ARM64 Guarded Control Stack.

## Release checks

1. Run the [Rust checks](../development.md#check-a-change) for the target platform and feature set.
2. Build with the release scripts. Inspect the actual PE or ELF files and test the packaged paths.
3. Run a loopback TLS session, verify `/security`, and compare **F2** with the server-side result.
4. Record which checks used a guest, an installed package, a native CPU, and a physical authenticator. Keep skipped hardware checks separate from passed tests.

See [test procedures](../../tests/README.md) for the exact commands and prerequisites.
