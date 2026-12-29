//! Best-effort process policies. Attempt before profile access, WinRT, or starting workers.
//! The loader has already resolved static imports when Rust reaches main.
use std::sync::OnceLock;
use windows::Win32::System::{
    LibraryLoader::{LOAD_LIBRARY_SEARCH_DEFAULT_DIRS, SetDefaultDllDirectories},
    Threading::{
        GetCurrentProcess, GetProcessMitigationPolicy, PROCESS_MITIGATION_POLICY,
        ProcessControlFlowGuardPolicy, ProcessDynamicCodePolicy, ProcessImageLoadPolicy,
        ProcessStrictHandleCheckPolicy, SetProcessMitigationPolicy,
    },
};
use windows::core::Result;

// Each policy used below is a single DWORD union in winnt.h. Keep selectors
// private so a larger structure (e.g. PROCESS_MITIGATION_DEP_POLICY) cannot
// accidentally be passed through these bindings.
#[derive(Clone, Copy)]
struct Policy(PROCESS_MITIGATION_POLICY);

const DYNAMIC: Policy = Policy(ProcessDynamicCodePolicy);
const IMAGE: Policy = Policy(ProcessImageLoadPolicy);
const HANDLE: Policy = Policy(ProcessStrictHandleCheckPolicy);
const CFG: Policy = Policy(ProcessControlFlowGuardPolicy);
const PROHIBIT_DYNAMIC: u32 = 1;
const THREAD_OPT_OUT: u32 = 2;
const REMOTE_DOWNGRADE: u32 = 4;
const NO_REMOTE: u32 = 1;
const NO_LOW_LABEL: u32 = 2;
const SYSTEM_FIRST: u32 = 4;
const RAISE_INVALID: u32 = 1;
const PERMANENT: u32 = 2;
static DLL_SEARCH: OnceLock<bool> = OnceLock::new();

impl Policy {
    #[allow(unsafe_code)]
    fn read(self) -> Result<u32> {
        let mut flags = 0u32;
        // SAFETY: current process pseudo-handle is borrowed. The selected
        // DWORD is initialized, writable and alive for this synchronous call.
        unsafe {
            GetProcessMitigationPolicy(
                GetCurrentProcess(),
                self.0,
                (&raw mut flags).cast(),
                size_of::<u32>(),
            )
        }?;
        Ok(flags)
    }

    #[allow(unsafe_code)]
    fn write(self, flags: u32) -> Result<()> {
        // SAFETY: selector and length match the readable DWORD. Windows
        // copies it synchronously and does not retain the pointer.
        unsafe { SetProcessMitigationPolicy(self.0, (&raw const flags).cast(), size_of::<u32>()) }
    }
}

fn apply_policies(
    mut read: impl FnMut(Policy) -> Result<u32>,
    mut write: impl FnMut(Policy, u32) -> Result<()>,
) {
    for (policy, required, forbidden) in [
        (IMAGE, NO_REMOTE | NO_LOW_LABEL | SYSTEM_FIRST, 0),
        (HANDLE, RAISE_INVALID | PERMANENT, 0),
        (DYNAMIC, PROHIBIT_DYNAMIC, THREAD_OPT_OUT | REMOTE_DOWNGRADE),
    ] {
        // Without the current bits we could overwrite unrelated protections.
        let Ok(current) = read(policy) else {
            continue;
        };
        let requested = (current | required) & !forbidden;
        if current != requested {
            // A refusal affects only this policy. /security reads live settings.
            let _ = write(policy, requested);
        }
    }
}

#[allow(unsafe_code)]
pub fn initialize() {
    // SAFETY: this documented search mask takes no pointers. Keep system,
    // application and explicitly registered directories, dropping CWD/PATH.
    let search = unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_DEFAULT_DIRS) };
    let _ = DLL_SEARCH.set(search.is_ok());
    apply_policies(Policy::read, Policy::write);
}

fn status(name: &str, flags: &Result<u32>, mask: u32, expected: u32) -> String {
    let value = match flags {
        Ok(bits) if bits & mask == expected => "on",
        Ok(_) => "off",
        Err(_) => "unknown",
    };
    format!("{name} · {value}")
}

pub fn report() -> Vec<String> {
    let image = IMAGE.read();
    let cfg = CFG.read();
    let mut rows = vec![
        format!(
            "Windows · {}",
            if cfg!(feature = "msix") {
                "MSIX build"
            } else {
                "desktop"
            }
        ),
        status(
            "Arbitrary Code Guard (no opt-out)",
            &DYNAMIC.read(),
            PROHIBIT_DYNAMIC | THREAD_OPT_OUT | REMOTE_DOWNGRADE,
            PROHIBIT_DYNAMIC,
        ),
        status("Block remote images", &image, NO_REMOTE, NO_REMOTE),
        status(
            "Block low-integrity images",
            &image,
            NO_LOW_LABEL,
            NO_LOW_LABEL,
        ),
        status("Prefer System32", &image, SYSTEM_FIRST, SYSTEM_FIRST),
        status(
            "Strict handles",
            &HANDLE.read(),
            RAISE_INVALID,
            RAISE_INVALID,
        ),
        status("Control Flow Guard", &cfg, 1, 1),
        status("Strict CFG", &cfg, 4, 4),
    ];
    let search = match DLL_SEARCH.get() {
        Some(true) => "set at startup",
        Some(false) => "setup failed",
        None => "unknown",
    };
    rows.push(format!("Restricted DLL search · {search}"));
    #[cfg(target_arch = "aarch64")]
    let hardware = (
        "User pointer authentication",
        Policy(windows::Win32::System::Threading::ProcessUserPointerAuthPolicy),
    );
    #[cfg(target_arch = "x86_64")]
    let hardware = (
        "User shadow stack",
        Policy(windows::Win32::System::Threading::ProcessUserShadowStackPolicy),
    );
    #[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
    rows.push(status(hardware.0, &hardware.1.read(), 1, 1));
    rows
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_failures_do_not_skip_later_protections() {
        let mut reads = Vec::new();
        let mut writes = Vec::new();
        apply_policies(
            |policy| {
                reads.push(policy.0);
                if policy.0 == IMAGE.0 {
                    return Err(windows::core::Error::empty());
                }
                Ok(if policy.0 == DYNAMIC.0 { 0b1110 } else { 0 })
            },
            |policy, flags| {
                writes.push((policy.0, flags));
                Err(windows::core::Error::empty())
            },
        );
        assert_eq!(reads, [IMAGE.0, HANDLE.0, DYNAMIC.0]);
        assert_eq!(writes, [(HANDLE.0, 3), (DYNAMIC.0, 0b1001)]);
    }

    #[test]
    fn isolation_in_disposable_process() {
        const NAME: &str = "windows_security::tests::isolation_in_disposable_process";
        if std::env::var_os("RUSTIK_TEST_MITIGATION_CHILD").is_some() {
            initialize();
            initialize();
            assert_eq!(DYNAMIC.read().unwrap() & 7, 1);
            assert_eq!(IMAGE.read().unwrap() & 7, 7);
            assert_eq!(HANDLE.read().unwrap() & 3, 3);
            let rows = report();
            #[cfg(feature = "msix")]
            assert_eq!(rows[0], "Windows · MSIX build");
            #[cfg(not(feature = "msix"))]
            assert_eq!(rows[0], "Windows · desktop");
            assert!(
                rows.iter()
                    .any(|s| s == "Restricted DLL search · set at startup")
            );
            return;
        }
        let result = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", NAME, "--nocapture"])
            .env("RUSTIK_TEST_MITIGATION_CHILD", "1")
            .output()
            .unwrap();
        assert!(result.status.success(), "{result:?}");
    }
}
