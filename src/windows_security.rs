//! Best-effort process policies. Attempt before profile access, WinRT, or starting workers.
//! The loader has already resolved static imports when Rust reaches main.
use windows::Win32::System::{
    LibraryLoader::{LOAD_LIBRARY_SEARCH_DEFAULT_DIRS, SetDefaultDllDirectories},
    Threading::{
        GetCurrentProcess, GetProcessMitigationPolicy, PROCESS_MITIGATION_POLICY,
        ProcessDynamicCodePolicy, ProcessImageLoadPolicy, ProcessStrictHandleCheckPolicy,
        SetProcessMitigationPolicy,
    },
};
use windows::core::Result;

#[cfg(feature = "msix")]
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "LPAC declarations only; no process creation")
)]
mod lpac;

// Each policy used below is a single DWORD union in winnt.h. Keep selectors
// private so a larger structure (e.g. PROCESS_MITIGATION_DEP_POLICY) cannot
// accidentally be passed through these bindings.
#[derive(Clone, Copy)]
struct Policy(PROCESS_MITIGATION_POLICY);

const DYNAMIC: Policy = Policy(ProcessDynamicCodePolicy);
const IMAGE: Policy = Policy(ProcessImageLoadPolicy);
const HANDLE: Policy = Policy(ProcessStrictHandleCheckPolicy);
const PROHIBIT_DYNAMIC: u32 = 1;
const THREAD_OPT_OUT: u32 = 2;
const REMOTE_DOWNGRADE: u32 = 4;
const NO_REMOTE: u32 = 1;
const NO_LOW_LABEL: u32 = 2;
const SYSTEM_FIRST: u32 = 4;
const RAISE_INVALID: u32 = 1;
const PERMANENT: u32 = 2;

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
            // A refusal affects only this policy.
            let _ = write(policy, requested);
        }
    }
}

#[allow(unsafe_code)]
pub fn initialize() {
    // SAFETY: this documented search mask takes no pointers. Keep system,
    // application and explicitly registered directories, dropping CWD/PATH.
    let _ = unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_DEFAULT_DIRS) };
    apply_policies(Policy::read, Policy::write);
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
