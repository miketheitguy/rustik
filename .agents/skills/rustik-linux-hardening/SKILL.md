---
name: rustik-linux-hardening
description: Review, implement or verify Rustik GNU/Linux hardening on x86-64 and ARM64. Use for client and ident worker isolation, Landlock, seccomp, memory protection, PEM, PKCS#11 and libfido2 custody, and hardened ELF or LLVM CFI releases.
---

# Harden Rustik on GNU/Linux

Identify the binary, architecture, runtime ABI and configured mode. Read [repository decisions](../../../AGENTS.md), [Linux isolation](../../../docs/security/linux.md) and the affected code. Paths and commands below start at the repo root.

- For any boundary change trace the affected [shared Rustik checks](../rustik-security.md), including native lifetimes, endpoint scoping, TLS, vault grants, input and ident. For a full audit cover that checklist and all three references.
- For a denied operation or new resource use [client and worker policy](references/policy.md). Identify whether a pre-opened descriptor, filesystem right, port, syscall argument or application check controls access. Preserve the smallest grant for that binary.
- For profiles, secrets and device access use [storage and providers](references/providers.md).
- For runtime tests, release flags or artifact inspection use [Linux build and verification](references/verification.md). Keep `msix` off on Linux.

## Preserve startup order

Trace `src/main.rs` → `src/config.rs` → `src/linux.rs`. Check the helper separately in `src/bin/rustik-ident.rs`.

1. Start as an ordinary user with a terminal and no unrelated inherited descriptors. Before profile access or threads use `src/linux/capabilities.rs` to clear effective, permitted, inheritable and ambient client capabilities. Verify changes. Never provision root or `CAP_NET_BIND_SERVICE` on the IRC client.
2. Load the selected profile and pin its descriptor for edits where possible. Build the current-thread runtime. Prepare the certificate catalogue, assigned signers and trusted modules. Start the optional adjacent ident worker over a private inherited stream before client confinement. Account for provider-created threads.
3. Capture hardware status. Set `no_new_privs` and disable dumps. Pre-open eligible USB devices, apply MDWE and executable seals, protect configured passwords, validate state directories and freeze allowed ports. Install Landlock before synchronized seccomp-BPF. Start the IRC session and terminal loop only after success.
4. In `src/linux/kernel.rs` keep `PR_MDWE_REFUSE_EXEC_GAIN` and `mseal`. Match private nonwritable mappings to the main executable by device and inode after relocation. Require a sealed executable segment. Exclude heap and stacks. Preserve the seccomp prohibition on executable mappings too.
5. Record installation results for local `/security` before confinement completes. Use the cached report without reopening procfs or adding syscalls. Report startup-thread x86 shadow stack or ARM GCS and MTE fault checking as active, inactive or unavailable. Never enable shadow stacks mid-execution. Preserve warnings for missing ABI features.

## Decide whether startup may continue

| Mode | Required behavior |
| --- | --- |
| Strict, default on both CPUs | Linux 6.12+ baseline, usable procfs, Landlock ABI 6+, MDWE, executable seals, synchronized seccomp and protected storage for configured passwords. Probe actual features. Fail on missing requirements. |
| Explicit `LinuxSandbox.Mode = Compatibility` | Warn on reduced or absent Landlock, unavailable MDWE or seals, or unlocked password storage. Enforce supported rights. Only documented unsupported Landlock probe errors permit the absent case. |
| Both client modes | Require capability removal, `no_new_privs`, dumps off and synchronized syscall filtering. Errors applying any detected Landlock policy are fatal. Never silently change modes. |
| Ident worker | Independently require ABI 6+, memory controls, `no_new_privs`, dumps off, capability reduction, Landlock and synchronized seccomp even with a Compatibility client. Report ident failure while preserving ordinary IRC. |

## Verify a change

Test the intended operation and its closest denied neighbor in fresh subprocesses. Check Landlock alone and combined with seccomp. Recheck resolver, terminal, TLS and provider behavior after tightening. Update affected tests, user docs and `AGENTS.md` together for decision changes. Report actual kernel revision and ABI, mode, binary, architecture, runtime checks, cross-build evidence and missing hardware coverage separately.
