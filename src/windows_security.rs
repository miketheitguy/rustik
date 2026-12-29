//! Process-wide policies. Install before profile access, WinRT, or starting workers.
//! The loader has already resolved static imports when Rust reaches main.
use anyhow::{Context, Result, ensure};
use std::sync::OnceLock;
use windows::Win32::System::{
    LibraryLoader::{LOAD_LIBRARY_SEARCH_DEFAULT_DIRS, SetDefaultDllDirectories},
    Threading::{
        GetCurrentProcess, GetProcessMitigationPolicy, PROCESS_MITIGATION_POLICY,
        ProcessControlFlowGuardPolicy, ProcessDynamicCodePolicy, ProcessImageLoadPolicy,
        ProcessStrictHandleCheckPolicy, SetProcessMitigationPolicy,
    },
};

// Each policy used below is a single DWORD union in winnt.h. Keep selectors
// private so a larger structure (e.g. PROCESS_MITIGATION_DEP_POLICY) cannot
// accidentally be passed through these bindings.
#[derive(Clone, Copy)]
struct Policy(PROCESS_MITIGATION_POLICY, &'static str);

const DYNAMIC: Policy = Policy(ProcessDynamicCodePolicy, "dynamic code");
const IMAGE: Policy = Policy(ProcessImageLoadPolicy, "image loading");
const HANDLE: Policy = Policy(ProcessStrictHandleCheckPolicy, "strict handle checks");
const CFG: Policy = Policy(ProcessControlFlowGuardPolicy, "control flow guard");
const PROHIBIT_DYNAMIC: u32 = 1;
const THREAD_OPT_OUT: u32 = 2;
const REMOTE_DOWNGRADE: u32 = 4;
const NO_REMOTE: u32 = 1;
const NO_LOW_LABEL: u32 = 2;
const SYSTEM_FIRST: u32 = 4;
const RAISE_INVALID: u32 = 1;
const PERMANENT: u32 = 2;
static INITIALIZED: OnceLock<()> = OnceLock::new();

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
        }
        .with_context(|| format!("Reading Windows {} policy", self.1))?;
        Ok(flags)
    }

    #[allow(unsafe_code)]
    fn require(self, required: u32, forbidden: u32) -> Result<()> {
        let current = self.read()?;
        let requested = (current | required) & !forbidden;
        if current != requested {
            // SAFETY: selector and length match the readable DWORD. Windows
            // copies it synchronously and does not retain the pointer.
            unsafe {
                SetProcessMitigationPolicy(self.0, (&raw const requested).cast(), size_of::<u32>())
            }
            .with_context(|| format!("Setting Windows {} policy", self.1))?;
        }
        ensure!(
            self.read()? & (required | forbidden) == required,
            "Windows {} policy failed verification",
            self.1
        );
        Ok(())
    }
}

#[allow(unsafe_code)]
pub fn initialize() -> Result<()> {
    // SAFETY: this documented search mask takes no pointers. Keep system,
    // application and explicitly registered directories, dropping CWD/PATH.
    unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_DEFAULT_DIRS) }
        .context("Restricting Windows DLL search directories")?;
    IMAGE.require(NO_REMOTE | NO_LOW_LABEL | SYSTEM_FIRST, 0)?;
    HANDLE.require(RAISE_INVALID | PERMANENT, 0)?;
    DYNAMIC.require(PROHIBIT_DYNAMIC, THREAD_OPT_OUT | REMOTE_DOWNGRADE)?;
    let _ = INITIALIZED.set(());
    Ok(())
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
    if INITIALIZED.get().is_some() {
        rows.push("Restricted DLL search · set at startup".into());
    }
    #[cfg(target_arch = "aarch64")]
    let hardware = Policy(
        windows::Win32::System::Threading::ProcessUserPointerAuthPolicy,
        "User pointer authentication",
    );
    #[cfg(target_arch = "x86_64")]
    let hardware = Policy(
        windows::Win32::System::Threading::ProcessUserShadowStackPolicy,
        "User shadow stack",
    );
    #[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
    rows.push(status(hardware.1, &hardware.read(), 1, 1));
    rows
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn isolation_in_disposable_process() {
        const NAME: &str = "windows_security::tests::isolation_in_disposable_process";
        if std::env::var_os("RUSTIK_TEST_MITIGATION_CHILD").is_some() {
            initialize().unwrap();
            initialize().unwrap();
            assert_eq!(DYNAMIC.read().unwrap() & 7, 1);
            assert_eq!(IMAGE.read().unwrap() & 7, 7);
            assert_eq!(HANDLE.read().unwrap() & 3, 3);
            let rows = report();
            #[cfg(feature = "msix")]
            assert_eq!(rows[0], "Windows · MSIX build");
            #[cfg(not(feature = "msix"))]
            assert_eq!(rows[0], "Windows · desktop");
            assert!(rows.iter().any(|s| s.contains("Restricted DLL search")));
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
