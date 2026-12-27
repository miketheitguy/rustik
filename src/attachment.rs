//! Save-only Windows Attachment Manager boundary for future DCC receives.
//! The receiver must obtain consent and verify transfer completion before finish.
#![allow(unsafe_code)]

use anyhow::{Context, Result, ensure};
use std::{
    fs::{self, File, OpenOptions},
    os::windows::{
        ffi::OsStrExt,
        fs::{MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
};
use windows::{
    Storage::{
        CreationCollisionOption, DownloadsFolder, FileAccessMode, StorageDeleteOption, StorageFile,
        StorageOpenOptions, Streams::RandomAccessStream,
    },
    Win32::{
        Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT,
        System::{
            Com::{CLSCTX_INPROC_SERVER, CoCreateInstance},
            WinRT::{
                RO_INIT_MULTITHREADED, RO_INIT_SINGLETHREADED, RO_INIT_TYPE, RoInitialize,
                RoUninitialize,
            },
        },
        UI::Shell::{AttachmentServices, IAttachmentExecute},
    },
    core::{GUID, HSTRING, w},
};

// Stable per-application identity for Windows Attachment Manager.
const CLIENT: GUID = GUID::from_u128(0x7108da47_e047_4efe_ae54_bc6fe2be080e);

fn validate_name(name: &str) -> Result<()> {
    ensure!(
        !name.is_empty()
            && name.trim() == name
            && !name.ends_with('.')
            && name.encode_utf16().count() <= 255
            && !name.contains(['/', '\\', ':', '*', '?', '"', '<', '>', '|'])
            && !name.chars().any(|c| c.is_control()
                || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')),
        "Invalid Windows attachment name"
    );
    let stem = name
        .split('.')
        .next()
        .unwrap_or_default()
        .trim_end()
        .to_ascii_uppercase();
    let port = stem
        .strip_prefix("COM")
        .or_else(|| stem.strip_prefix("LPT"));
    ensure!(
        !matches!(
            stem.as_str(),
            "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$" | "CLOCK$"
        ) && !port.is_some_and(|v| matches!(
            v,
            "0" | "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
        )),
        "Reserved Windows device name"
    );
    Ok(())
}

fn check_path(path: &Path, directory: bool) -> Result<()> {
    let meta = fs::symlink_metadata(path)?;
    ensure!(
        meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 == 0
            && if directory {
                meta.is_dir()
            } else {
                meta.is_file()
            },
        "Expected an ordinary local attachment path"
    );
    Ok(())
}

struct Staging {
    path: PathBuf,
}

impl Drop for Staging {
    fn drop(&mut self) {
        // Never recursively delete a directory, or delete the published file.
        let _ = fs::remove_file(&self.path);
        if let Some(dir) = self.path.parent() {
            let _ = fs::remove_dir(dir);
        }
    }
}

/// An unpublished file. Dropping the transfer closes it and discards partial data.
pub struct PendingDownload {
    file: File,
    staging: Staging,
}

impl PendingDownload {
    /// Only the proposed leaf name comes from the peer. Rustik selects the directory.
    pub fn create(name: &str) -> Result<Self> {
        Self::create_in(&crate::config::data_dir()?, name)
    }

    fn create_in(root: &Path, name: &str) -> Result<Self> {
        validate_name(name)?;
        ensure!(root.is_absolute(), "Expected an absolute data directory");
        check_path(root, true)?;
        let downloads = root.join("downloads");
        fs::create_dir_all(&downloads)?;
        check_path(&downloads, true)?;
        let mut nonce = [0; 16];
        getrandom::fill(&mut nonce)
            .map_err(|_| anyhow::anyhow!("Cannot generate attachment ID"))?;
        let dir = downloads.join(format!(".incoming-{:032x}", u128::from_le_bytes(nonce)));
        let path = dir.join(name);
        ensure!(
            path.as_os_str().encode_wide().count() < 260,
            "Attachment path too long"
        );
        fs::create_dir(&dir)?;
        let file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .share_mode(0)
            .open(&path)
            .inspect_err(|_| {
                let _ = fs::remove_dir(&dir);
            })?;
        let staging = Staging { path };
        Ok(Self { file, staging })
    }

    /// Stream bytes into the exclusive file, off the IRC event loop.
    pub fn writer(&mut self) -> &mut File {
        &mut self.file
    }

    /// Finish only after verifying the transfer. Windows owns the Downloads
    /// location and its access grants, including for redirected folders.
    pub async fn finish(self) -> Result<PathBuf> {
        tokio::task::spawn_blocking(move || self.publish(create_download, save))
            .await
            .context("Windows attachment worker failed")?
    }

    fn publish(
        self,
        create: impl FnOnce(&HSTRING) -> Result<StorageFile>,
        assess: impl FnOnce(&Path) -> Result<()>,
    ) -> Result<PathBuf> {
        self.file.sync_all()?;
        drop(self.file);
        let staged = &self.staging.path;
        check_path(staged, false)?;
        let name = staged.file_name().context("Missing attachment name")?;
        let _apartment = Apartment::initialize(RO_INIT_MULTITHREADED)?;
        let destination = create(&HSTRING::from(name)).context("Creating file in Downloads")?;
        let result: Result<PathBuf> = (|| {
            let path = PathBuf::from(destination.Path()?.to_os_string());
            ensure!(
                path.is_absolute() && path.file_name() == Some(name),
                "Unexpected Windows download path"
            );
            ensure!(
                path.as_os_str().encode_wide().count() < 260,
                "Download path too long"
            );
            match File::open(&path) {
                Ok(file) => {
                    drop(file);
                    copy_contents(staged, &destination)?;
                    assess(&path)?;
                    // A security provider may remove the file during Save.
                    check_path(&path, false)
                        .context("Attachment unavailable after Windows review")?;
                }
                Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
                    // A StorageFile grant need not include Win32 path access.
                    // Review the original leaf name before the broker copies
                    // the whole file. Never retry a rejected Save.
                    assess(staged)?;
                    check_path(staged, false)
                        .context("Attachment unavailable after Windows review")?;
                    let expected = fs::metadata(staged)?.len();
                    let source =
                        StorageFile::GetFileFromPathAsync(&HSTRING::from(staged.as_os_str()))?
                            .join()?;
                    // Replace only the empty reservation returned by FailIfExists.
                    source.CopyAndReplaceAsync(&destination)?.join()?;
                    let saved = destination.OpenAsync(FileAccessMode::Read)?.join()?;
                    ensure!(saved.Size()? == expected, "Incomplete brokered download");
                }
                Err(error) => return Err(error.into()),
            }
            Ok(path)
        })();
        if let Err(error) = result {
            let cleanup = destination
                .DeleteAsync(StorageDeleteOption::PermanentDelete)
                .and_then(|operation| operation.join());
            if let Err(failure) = cleanup
                && failure.code() != windows::Win32::Foundation::ERROR_FILE_NOT_FOUND.to_hresult()
            {
                return Err(error)
                    .with_context(|| format!("Could not remove incomplete download ({failure})"));
            }
            return Err(error);
        }
        result
    }
}

fn copy_contents(staged: &Path, destination: &StorageFile) -> Result<()> {
    let source = StorageFile::GetFileFromPathAsync(&HSTRING::from(staged.as_os_str()))?.join()?;
    let source = source.OpenAsync(FileAccessMode::Read)?.join()?;
    let output = destination
        .OpenWithOptionsAsync(FileAccessMode::ReadWrite, StorageOpenOptions::None)?
        .join()?;
    ensure!(output.Size()? == 0, "Expected an empty download");
    let copied =
        RandomAccessStream::CopyAsync(&source.GetInputStreamAt(0)?, &output.GetOutputStreamAt(0)?)?
            .join()?;
    ensure!(
        copied == source.Size()? && output.FlushAsync()?.join()?,
        "Incomplete copy to Downloads"
    );
    output.Close()?;
    Ok(())
}

fn create_download(name: &HSTRING) -> Result<StorageFile> {
    Ok(DownloadsFolder::CreateFileWithCollisionOptionAsync(
        name,
        CreationCollisionOption::FailIfExists,
    )?
    .join()?)
}

struct Apartment;

impl Apartment {
    fn initialize(mode: RO_INIT_TYPE) -> Result<Self> {
        // SAFETY: Balance each successful initialization on this blocking thread.
        unsafe { RoInitialize(mode) }.context("Initializing Windows Runtime")?;
        Ok(Self)
    }
}

impl Drop for Apartment {
    fn drop(&mut self) {
        // SAFETY: The guard stays on the initializing thread and outlives the COM objects.
        unsafe { RoUninitialize() };
    }
}

fn save(path: &Path) -> Result<()> {
    // Attachment Services has no MTA proxy on some Windows versions. Keep
    // WinRT storage on the blocking MTA and pass only the path to the STA.
    std::thread::scope(|scope| {
        std::thread::Builder::new()
            .spawn_scoped(scope, || save_on_sta(path))?
            .join()
            .map_err(|_| anyhow::anyhow!("Windows attachment review failed"))?
    })
}

fn save_on_sta(path: &Path) -> Result<()> {
    let _apartment = Apartment::initialize(RO_INIT_SINGLETHREADED)?;
    let local = HSTRING::from(path.as_os_str());
    // SAFETY: One in-process instance per attachment, used and released in
    // this apartment. The GUID and UTF-16 strings outlive all calls.
    unsafe {
        let attachment: IAttachmentExecute =
            CoCreateInstance(&AttachmentServices, None, CLSCTX_INPROC_SERVER)
                .context("Creating Windows Attachment Services")?;
        attachment
            .SetClientGuid(&CLIENT)
            .context("Setting attachment client GUID")?;
        attachment
            .SetClientTitle(w!("Rustik"))
            .context("Setting attachment client title")?;
        attachment
            .SetLocalPath(&local)
            .context("Setting attachment path")?;
        // DCC provides no verifiable source URL. Leave source/referrer unset
        // for the Restricted Sites default. Never prompt to open or execute.
        attachment
            .Save()
            .context("Windows Attachment Manager rejected the download")?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    struct TestDir(PathBuf);
    impl TestDir {
        fn new() -> Result<Self> {
            let path = std::env::temp_dir().join(format!(
                "rustik-attachment-{}",
                getrandom::u64().map_err(|_| anyhow::anyhow!("Cannot generate test ID"))?
            ));
            fs::create_dir(&path)?;
            Ok(Self(path))
        }
    }
    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn in_test_folder(root: &Path, name: &HSTRING) -> Result<StorageFile> {
        let path = root.join(name.to_os_string());
        File::create_new(&path)?;
        Ok(StorageFile::GetFileFromPathAsync(&HSTRING::from(path.as_os_str()))?.join()?)
    }

    #[test]
    fn peer_cannot_choose_a_path_device_or_stream() {
        for name in [
            "",
            ".",
            "..",
            "x.",
            " x",
            "x ",
            "a\0b",
            "file\n.txt",
            "..\\evil.exe",
            "C:foo",
            "a/b",
            r"\\server\share",
            "notes:Zone.Identifier",
            "nUL.txt",
            "PRN .exe",
            "CONIN$",
            "cOm1",
            "LPT².txt",
            "a\u{202e}txt.exe",
            &"a".repeat(256),
        ] {
            assert!(validate_name(name).is_err(), "{name:?}");
        }
        assert!(validate_name("résumé 東京.txt").is_ok());
    }

    #[test]
    fn cancelled_rejected_and_removed_files_stay_unpublished() -> Result<()> {
        let root = TestDir::new()?;
        let create = || PendingDownload::create_in(&root.0, "sample.txt");
        let cancelled = create()?;
        drop(cancelled);
        let destination = |name: &HSTRING| in_test_folder(&root.0, name);
        let target = root.0.join("sample.txt");
        let mut incoming = create()?;
        let bytes = vec![b'a'; 128 * 1024 + 7];
        incoming.writer().write_all(&bytes)?;
        let error = incoming
            .publish(destination, |path| {
                // WinRT expands short (8.3) TEMP paths on some Windows hosts.
                assert_eq!(path.canonicalize()?, target.canonicalize()?);
                assert_eq!(fs::read(path)?, bytes);
                anyhow::bail!("blocked")
            })
            .unwrap_err();
        assert_eq!(error.to_string(), "blocked");
        assert!(!target.try_exists()?);
        assert!(
            create()?
                .publish(destination, |p| Ok(fs::remove_file(p)?))
                .is_err()
        );
        assert!(!target.try_exists()?);
        assert_eq!(fs::read_dir(root.0.join("downloads"))?.count(), 0);
        Ok(())
    }

    #[test]
    fn never_overwrite_an_existing_download() -> Result<()> {
        let root = TestDir::new()?;
        let mut incoming = PendingDownload::create_in(&root.0, "notes.txt")?;
        incoming.writer().write_all(b"new")?;
        let destination = root.0.join("notes.txt");
        fs::write(&destination, b"old")?;
        assert!(
            incoming
                .publish(
                    |name| in_test_folder(&root.0, name),
                    |_| panic!("collision")
                )
                .is_err()
        );
        assert_eq!(fs::read(&destination)?, b"old");
        assert_eq!(fs::read_dir(root.0.join("downloads"))?.count(), 0);
        Ok(())
    }

    #[test]
    #[ignore = "submits a disposable text file to Windows Attachment Manager on NTFS"]
    fn native_save() -> Result<()> {
        let root = TestDir::new()?;
        let name = "résumé 東京.txt";
        let mut incoming = PendingDownload::create_in(&root.0, name)?;
        incoming.writer().write_all(b"Rustik attachment test\r\n")?;
        let path = incoming.publish(|name| in_test_folder(&root.0, name), save)?;
        assert_eq!(path, root.0.join(name));
        check_saved(&path)
    }

    #[tokio::test(flavor = "current_thread")]
    #[ignore = "creates and removes a unique test file in the actual Windows Downloads folder"]
    async fn native_downloads() -> Result<()> {
        crate::windows_security::initialize()?;
        let root = TestDir::new()?;
        let mut nonce = [0; 16];
        getrandom::fill(&mut nonce).map_err(|_| anyhow::anyhow!("Cannot generate test ID"))?;
        let external = std::env::var("RUSTIK_TEST_DOWNLOAD_ID").ok();
        let id = external
            .as_deref()
            .map(|s| u128::from_str_radix(s, 16))
            .transpose()?
            .unwrap_or(u128::from_le_bytes(nonce));
        let name = format!("rustik-東京-{id:032x}.txt");
        let mut incoming = PendingDownload::create_in(&root.0, &name)?;
        incoming.writer().write_all(b"Rustik attachment test\r\n")?;
        let path = incoming.finish().await?;
        let verification = (|| -> Result<()> {
            ensure!(
                !path.starts_with(&root.0),
                "Used staging instead of Downloads"
            );
            ensure!(
                fs::read_dir(root.0.join("downloads"))?.count() == 0,
                "Staging not empty"
            );
            let duplicate = PendingDownload::create_in(&root.0, &name)?;
            ensure!(
                duplicate.publish(create_download, save).is_err(),
                "Overwrote download"
            );
            if external.is_some() {
                // Only the outer test harness can inspect the Zone.Identifier
                // stream and delete the file in the brokered Downloads folder.
                Ok(())
            } else {
                check_saved(&path)
            }
        })();
        if external.is_none() {
            fs::remove_file(&path)?;
        }
        verification
    }

    fn check_saved(path: &Path) -> Result<()> {
        ensure!(
            fs::read(path)? == b"Rustik attachment test\r\n",
            "Content mismatch"
        );
        let mut zone = path.as_os_str().to_owned();
        zone.push(":Zone.Identifier");
        let evidence = fs::read_to_string(zone).context("Reading Windows zone evidence")?;
        ensure!(
            evidence
                .trim_end_matches('\0')
                .lines()
                .any(|line| line == "ZoneId=4"),
            "{evidence}"
        );
        Ok(())
    }
}
