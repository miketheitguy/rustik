//! Only built into the isolated MSIX. Check the Windows process token
//! before reading configuration, credentials, or starting a connection.
use anyhow::{Context, Result, ensure};
use std::path::PathBuf;
use windows::{
    Storage::ApplicationData,
    Win32::{
        Foundation::HANDLE,
        Security::{
            GetTokenInformation, TOKEN_INFORMATION_CLASS, TokenIsAppContainer, TokenIsAppSilo,
        },
    },
};

#[allow(unsafe_code)]
fn token_flag(class: TOKEN_INFORMATION_CLASS) -> Result<bool> {
    ensure!(
        class == TokenIsAppContainer || class == TokenIsAppSilo,
        "Unexpected token class"
    );
    // GetCurrentProcessToken is an inline SDK helper defined in
    // processthreadsapi.h. It returns (HANDLE)(LONG_PTR)-4 on Windows 8+.
    // The process owns this pseudo-handle. It must never be closed.
    let token = HANDLE((-4isize) as *mut _);
    let mut value = 0u32;
    let mut written = 0u32;
    let size = std::mem::size_of::<u32>() as u32;
    // SAFETY: Both selected information classes return one DWORD. Both initialized,
    // aligned DWORDs are distinct and exclusively borrowed for this
    // synchronous call. Windows retains neither pointer.
    unsafe {
        GetTokenInformation(
            token,
            class,
            Some((&raw mut value).cast()),
            size,
            &raw mut written,
        )
    }
    .context("Cannot verify isolation token")?;
    ensure!(written == size, "Unexpected AppContainer token size");
    Ok(value != 0)
}

pub fn state_dir() -> Result<PathBuf> {
    ensure!(
        token_flag(TokenIsAppContainer)? && token_flag(TokenIsAppSilo)?,
        "Isolated rustik requires Win32 app isolation and AppContainer activation through its installed MSIX alias"
    );
    let folder = ApplicationData::Current()
        .context("Missing MSIX application data")?
        .LocalFolder()?;
    let root = PathBuf::from(folder.Path()?.to_os_string());
    ensure!(root.is_absolute(), "Invalid package-local folder");
    Ok(root)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unpackaged_test_host_is_denied() {
        assert!(!token_flag(TokenIsAppContainer).unwrap());
        // Older test hosts can reject the newer information class.
        assert!(!token_flag(TokenIsAppSilo).unwrap_or(false));
        assert!(state_dir().is_err());
    }
}
