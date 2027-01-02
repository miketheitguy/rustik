# Binary protections

[Documentation](../README.md) / [Security](README.md)

**Table of contents**

- [Trace an indirect call](#trace-an-indirect-call)
- [Shared safeguards](#shared-safeguards)
  - [Release build protections](#release-build-protections)
- [Windows safeguards](#windows-safeguards)
  - [Native code safeguards](#native-code-safeguards)
- [Linux safeguards](#linux-safeguards)
  - [Compiler safeguards](#compiler-safeguards)
  - [Control-flow integrity](#control-flow-integrity)
- [Experimental options](#experimental-options)
- [Verify release protections](#verify-release-protections)

A bug can change where a program sends the processor next. Rustik's release builds add checks that can stop the program before it follows some damaged instructions or addresses. Losing a chat session is preferable to continuing under someone else's control.

Compare [build options](../development/build.md), executable metadata and active process protections. Each provides different evidence.

## Trace an indirect call

An indirect call gets its destination from a function pointer. Suppose a bug changes that pointer. The CPU sees an address. The compiler can add a check before the CPU jumps there.

![Windows CFG checks valid call targets. The Linux CFI probe traps when the expected pointer type differs from the function signature.](media/calls.drawio.png)

| Question | Windows | Linux |
| --- | --- | --- |
| What does the check compare? | [Control Flow Guard](https://learn.microsoft.com/en-us/cpp/build/reference/guard-enable-control-flow-guard) checks the target address against valid call targets. | [LLVM CFI](https://clang.llvm.org/docs/ControlFlowIntegrity.html) checks the function type at an instrumented call site. |
| How does Rustik request it? | `-C control-flow-guard=yes` instruments Rust code. `/GUARD:CF` tells the linker to emit the necessary metadata. | `-Z sanitizer=cfi` and `-C linker-plugin-lto` let LLVM check calls across compiled modules. |
| What evidence should I look for? | Inspect the PE load configuration with [the MSIX checks](../../tests/msix.py). | Run the [CFI probe](../../examples/cfi_probe.rs) through [its test driver](../../tests/cfi.py). The matching call must pass before the mismatched call traps. |

A pointer can still name a valid destination with unintended behavior. That is why the [sandbox](README.md#protection-layers) checks the eventual resource request separately.

## Shared safeguards

- [Cargo policy](../../Cargo.toml) denies unsafe code by default. Narrow exceptions isolate platform calls. Unsafe operations inside unsafe functions and undocumented unsafe blocks have separate lint checks.
- Release overflow checks catch arithmetic errors. Panic abort stops execution after a failed invariant, at the cost of skipping normal destructor cleanup. Zeroization on drop cannot cover an abort.
- The release scripts rebuild the Rust standard library with the pinned nightly and stack protection. [Build checks](../../build.rs) reject missing required options in hardened builds. An ordinary release profile build lacks this evidence.

**Worked example.** A length stored as `u8` reaches 255. Ordinary addition of one exceeds that type. With [overflow checks](https://doc.rust-lang.org/stable/rustc/codegen-options/#overflow-checks), this operation panics and the release process aborts. Explicit wrapping arithmetic still wraps. If invalid input is routine, reject it before reaching this operation.

A [stack protector](https://doc.rust-lang.org/unstable-book/compiler-flags/stack-protector.html) handles a different failure. The compiler places a marker in a stack frame and checks it before return. An overwrite that changes the marker triggers a failure. Rustik requests `-Z stack-protector=all` for Rust, [`/GS`](https://learn.microsoft.com/en-us/cpp/build/reference/gs-buffer-security-check) for native Windows x64 C and `-fstack-protector-all` for native Linux C.

### Release build protections

These protections apply to the distributed executables. They complement the permissions Windows and Linux enforce when Rustik runs.

| Protection | What it guards against | Why it helps |
| --- | --- | --- |
| [Source path remapping](https://doc.rust-lang.org/rustc/remap-source-paths.html) | A panic message or native source reference revealing the builder's account and directory names. | A report can still identify the source file and line without exposing a personal folder. |
| [Rust safety checks](https://doc.rust-lang.org/unstable-book/compiler-flags/ub-checks.html) | Some invalid uses of unsafe operations, such as a misaligned pointer. | The program can stop before using invalid data. A failed check ends the process without normal cleanup. |
| Fatal linker warnings | Shipping a program after the linker reports a problem with its security metadata. | The build fails so the maintainer can investigate the warning. |

The release profiles use Cargo's `trim-paths = "object"` and `-Z ub-checks=yes`. The [path check](../../tests/build_paths.py) looks for known build directories and common home-directory source paths in the final bytes. It can't detect every custom path. The PE and ELF tests also look for the pinned Rust library's safety diagnostics. Finding a diagnostic doesn't prove every unsafe operation has a check.

## Windows safeguards

[Windows release script](../../packaging/windows/release.ps1) · [Compiler configuration](../../.cargo/windows-nightly.toml)

| Mechanism | Purpose | Evidence |
| --- | --- | --- |
| `/DYNAMICBASE` and `/HIGHENTROPYVA` | Make fixed addresses less reliable by letting Windows randomize image placement over a wider range | PE image characteristics |
| `/NXCOMPAT` | Mark compatibility with Data Execution Prevention. A jump into a non-executable data page faults. | PE image characteristics and runtime page permissions |
| Control Flow Guard (CFG) | Restrict indirect call targets | Compiler instrumentation and load configuration metadata |
| Stack protection | Detect selected stack overwrites | Rust stack-protector flags, native compiler flags, and security cookie |
| x64 [`/CETCOMPAT`](https://learn.microsoft.com/en-us/cpp/build/reference/cetcompat) | Declare compatibility with hardware shadow stacks | Linker flag and PE inspection. Enforcement depends on Windows and hardware. |
| ARM64 BTI and PAC-RET | Restrict branch landing sites and sign return addresses using the B key | Inspect emitted landing pads and signed returns. Assembly needs independent review. |

### Native code safeguards

| Mechanism | Purpose | Evidence |
| --- | --- | --- |
| Native x64 [`/sdl`](https://learn.microsoft.com/en-us/cpp/build/reference/sdl-enable-additional-security-checks?view=msvc-170) | Catch additional C mistakes and apply stricter stack checks | Inspect the MSVC compilation of AWS-LC |
| Native ARM64 [automatic initialization](https://clang.llvm.org/docs/UsersManual.html) | Reduce accidental disclosure of old stack contents | Check Clang's `-ftrivial-auto-var-init=zero` option |
| Native x64 [`/Qspectre`](https://learn.microsoft.com/en-us/cpp/build/reference/qspectre) | Add barriers at selected speculative bounds checks in AWS-LC C code | Check the compiler flags and look for an LFENCE sample in the executable |
| Native ARM64 `-mharden-sls=retbr` | Limit straight-line speculation after returns and indirect branches in AWS-LC C code | Look for a return followed by DSB SY and ISB in the executable |
| Desktop [startup DLL search](https://learn.microsoft.com/en-us/cpp/build/reference/dependentloadflag?view=msvc-170) | Loading an unexpected library from the working directory or `PATH` before Rustik starts | Check `DependentLoadFlags` for `0x1000` on desktop and the default value on MSIX |

The desktop search includes the application folder, Windows system directory and explicitly registered directories. A System32-only search would also remove the application folder from that list. MSIX keeps the [packaged search order](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order#search-order-for-packaged-apps) so Windows can resolve the VCLibs dependency. Both builds use `/WX` at link time.

Run `python tests/msix.py --desktop` after building both desktop architectures and the bundle. [The test](../../tests/msix.py) compares packaged binaries with the hardened builds and checks the manifest. It cannot establish native ARM64 runtime enforcement on an x64 host.

## Linux safeguards

[Linux release script](../../packaging/linux/release.sh) · [ELF checks](../../tests/elf.py) · [CFI probe](../../tests/cfi.py)

The client and ident worker are separate ELF binaries. Inspect each executable. The [linker options](https://sourceware.org/binutils/docs/ld/Options.html) protect different stages of loading and execution.

| Option | What changes | How to check |
| --- | --- | --- |
| `-C relocation-model=pic` | Position-independent code lets the loader vary the executable base. | Confirm the output is a position-independent executable (PIE). |
| `-z now` and `-z relro` | Resolve imports at startup so relocation data can become read-only. A later write to that protected data fails. | Look for both `GNU_RELRO` and immediate binding. |
| `-z noexecstack` and `-z separate-code` | Keep the stack non-executable and code in its own segment. | Inspect the stack and load segment permissions. Reject writable executable segments. |
| `-z text` and `--fatal-warnings` | Reject text relocations and fail the build on linker warnings. | Check linker output and the final dynamic tags. |
| `-fstack-clash-protection` | Native C probes growing stack allocations to avoid jumping past guard pages on supported targets. | Inspect native compilation and generated code for the target. |

The [ELF test](../../tests/elf.py) also checks for the stack failure handler. It cannot prove that every handwritten assembly routine has a protected stack frame.

### Compiler safeguards

GCC [initializes eligible C variables to zero](https://gcc.gnu.org/onlinedocs/gcc/Optimize-Options.html#index-ftrivial-auto-var-init). This reduces the chance of sending old stack contents when native code forgets to fill in a field. It doesn't wipe a password after use or cover handwritten assembly.

For native C code, [`-fzero-call-used-regs=used-gpr`](https://gcc.gnu.org/onlinedocs/gcc/Optimize-Options.html#index-fzero-call-used-regs) clears eligible caller-saved general-purpose registers used by the function on return. Inspect GCC output separately for x86-64 and ARM64. These flags apply to compiled C functions only.

### Control-flow integrity

LLVM control-flow integrity (CFI) checks types at indirect calls. Rustik enables it by default on both architectures with linker-plugin LTO and LLD. A runtime probe exercises a valid call and a deliberately mismatched one. A successful negative test traps the latter.

**Coverage limits.** The Rust instrumentation excludes native AWS-LC code. [The exception list](../../packaging/linux/cfi.ignore) covers specific dynamically resolved functions and provider boundaries where matching LLVM type metadata is unavailable. Review it whenever the toolchain or native dependencies change. The pinned LLD lacks the GNU memory-seal ELF property. Runtime MDWE and `mseal` remain separate controls.

x86-64 requests branch and return protection. ARM64 requests [return address signing](https://doc.rust-lang.org/unstable-book/compiler-flags/branch-protection.html) even in leaf functions, which call no other functions. A changed return address is harder to use to redirect execution. Rust and GCC also request branch target identification. Rust requests Guarded Control Stack (GCS) support, and GCC does so when the target compiler accepts it. The final ELF properties depend on all the linked objects. Rustik doesn't require GCS.

## Experimental options

Keep each experiment separate from production until it passes the release checks.

| Option | What still needs verification |
| --- | --- |
| Windows [exception continuation protection](https://learn.microsoft.com/en-us/cpp/build/reference/guard-enable-eh-continuation-metadata?view=msvc-170) | Even with the C compiler option, x64 AWS-LC assembly triggers `LNK2047`. Retry after the dependency supplies compatible metadata. Never force the link. |
| Linux native CFI and ELF sealing | Extending CFI to AWS-LC needs compatible native LLVM objects and provider tests. The bundled LLD rejects `-z memory-seal`. The GNU ld comparison build can emit it but lacks Rust CFI. |

## Verify release protections

1. Run the [Rust checks](../development/testing.md#run-local-checks) for the target platform and feature set.
2. Build with the release scripts. Inspect the actual PE or ELF files and test the packaged paths.
3. Run a loopback TLS session and compare **F2** with the server-side result.
4. Record which checks used a guest, an installed package, a native CPU, and a physical authenticator. Keep skipped hardware checks separate from passed tests.

See [test procedures](../../tests/README.md) for the exact commands and prerequisites.
