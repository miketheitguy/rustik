//! The registry and JSON describe one complete profile. Never combine profiles.
mod assignments;
mod editor;
#[cfg(all(windows, feature = "msix"))]
mod package_registry;
mod setup;
use crate::theme;
use anyhow::{Context, Result, ensure};
pub use editor::Editor;
use editor::Values;
use serde::Deserialize;
use std::{
    env, fs,
    io::Read,
    path::{Path, PathBuf},
};

#[derive(Deserialize, Default)]
#[serde(rename_all = "UPPERCASE")]
enum Sasl {
    #[default]
    None,
    Plain,
    External,
}

fn default_port() -> u16 {
    6697
}
fn default_name() -> String {
    "rustik".into()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "PascalCase")]
struct Profile {
    #[serde(default)]
    certificate_assignments: Vec<assignments::Saved>,
    #[cfg(target_os = "linux")]
    #[serde(default)]
    linux_sandbox: crate::linux::Policy,
    #[serde(default)]
    ident_enabled: bool,
    ident_user: Option<String>,
    #[serde(default)]
    ident_gateway_mode: crate::ident::Mode,
    ident_timeout_seconds: Option<u16>,
    ident_local_port: Option<u16>,
    #[serde(default)]
    ident_users: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    service_aliases: crate::services::Rules,
    theme: Option<String>,
    server: String,
    nick: String,
    alt_nick: Option<String>,
    // Local contact detail only. Never copy this into a connection Config.
    email: Option<String>,
    #[serde(default = "default_port")]
    port: u16,
    #[serde(default = "default_name")]
    user: String,
    #[serde(default = "default_name")]
    real_name: String,
    #[serde(default)]
    join: Vec<String>,
    ca_file: Option<PathBuf>,
    #[serde(default)]
    use_server_password: bool,
    #[serde(default)]
    sasl: Sasl,
    sasl_account: Option<String>,
    sasl_authzid: Option<String>,
    #[cfg(target_os = "linux")]
    client_cert: Option<PathBuf>,
    #[cfg(target_os = "linux")]
    client_key: Option<PathBuf>,
    client_cert_thumbprint: Option<String>,
    client_cert_provider: Option<String>,
    #[cfg(target_os = "linux")]
    client_cert_uri: Option<String>,
    #[cfg(target_os = "linux")]
    client_key_uri: Option<String>,
}

#[derive(Clone)]
pub enum Identity {
    YubiKey(crate::vault::Selection),
    #[cfg(target_os = "linux")]
    Pem {
        cert: PathBuf,
        key: PathBuf,
    },
    #[cfg(windows)]
    Windows(Vec<u8>),
    #[cfg(target_os = "linux")]
    Managed(Box<crate::cert::Selection>),
    #[cfg(target_os = "linux")]
    Ready(std::sync::Arc<tokio_rustls::rustls::sign::CertifiedKey>),
}

#[derive(Clone)]
pub enum Authentication {
    None,
    Plain(String),
    External { identity: Identity, authzid: String },
}

#[derive(Clone)]
pub struct Config {
    pub assignments: assignments::Bindings,
    pub service_aliases: crate::services::Overrides,
    pub network: Option<String>,
    pub ident: crate::ident::Settings,
    #[cfg(target_os = "linux")]
    pub linux: crate::linux::State,
    pub theme: String,
    pub tls: bool,
    pub server: String,
    pub nick: String,
    pub alt_nick: Option<String>,
    pub port: u16,
    pub user: String,
    pub real_name: String,
    pub join: Vec<String>,
    #[cfg(all(test, windows))]
    pub test_root: Option<tokio_rustls::rustls::pki_types::CertificateDer<'static>>,
    #[cfg(target_os = "linux")]
    pub ca_file: Option<crate::certificate_file::CaFile>,
    pub use_server_password: bool,
    pub auth: Authentication,
}

pub(crate) fn thumbprint(value: &str) -> Result<Vec<u8>> {
    // MMC may include directional marks and spaces in a copied thumbprint.
    let hex: String = value
        .chars()
        .filter(|c| !c.is_ascii_whitespace() && !matches!(c, ':' | '-' | '\u{200e}' | '\u{200f}'))
        .collect();
    ensure!(
        matches!(hex.len(), 40 | 64 | 128) && hex.bytes().all(|c| c.is_ascii_hexdigit()),
        "ClientCertThumbprint must be exactly 40, 64 or 128 hexadecimal digits"
    );
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).context("Invalid certificate thumbprint"))
        .collect()
}

fn valid_email(address: &str) -> bool {
    address.len() <= 254
        && !address.contains(char::is_whitespace)
        && !address.contains(char::is_control)
        && address.split_once('@').is_some_and(|(local, domain)| {
            !local.is_empty() && !domain.is_empty() && !domain.contains('@')
        })
}

impl Profile {
    fn validate(self, _base: &Path) -> Result<Config> {
        #[cfg(target_os = "linux")]
        let base = _base;
        if let Some(email) = &self.email {
            ensure!(valid_email(email), "Invalid email address");
        }
        ensure!(
            !self.server.trim().is_empty()
                && !self.server.contains(['\0', '\r', '\n'])
                && self.port != 0,
            "Invalid Server or Port"
        );
        for field in [&self.nick, &self.user, &self.real_name] {
            ensure!(
                !field.is_empty() && !field.contains(['\0', '\r', '\n']),
                "Invalid Nick, User or RealName"
            );
        }
        #[cfg(windows)]
        ensure!(
            self.ca_file.is_none(),
            "Remove CaFile from the Windows profile. Windows verifies server certificates."
        );
        #[cfg(target_os = "linux")]
        let path = |p: PathBuf| -> Result<PathBuf> {
            ensure!(!p.as_os_str().is_empty(), "Empty certificate path");
            ensure!(
                p.is_absolute() || !base.as_os_str().is_empty(),
                "Registry certificate paths must be absolute"
            );
            Ok(base.join(p))
        };
        let identity = if let Some(provider) = self
            .client_cert_provider
            .as_deref()
            .filter(|s| s.starts_with("YUBIKEY:"))
        {
            #[cfg(target_os = "linux")]
            ensure!(
                self.client_cert.is_none()
                    && self.client_key.is_none()
                    && self.client_cert_uri.is_none()
                    && self.client_key_uri.is_none(),
                "Conflicting client certificate settings"
            );
            Some(Identity::YubiKey(crate::vault::Selection::parse(
                provider,
                self.client_cert_thumbprint.as_deref(),
            )?))
        } else {
            #[cfg(windows)]
            ensure!(
                self.client_cert_provider.is_none(),
                "Unknown client certificate provider"
            );
            #[cfg(target_os = "linux")]
            let selection = crate::cert::Selection::parse(
                self.client_cert_provider,
                self.client_cert_uri,
                self.client_key_uri,
                self.client_cert_thumbprint.as_deref(),
            )?;
            #[cfg(target_os = "linux")]
            let managed = selection.map(Box::new).map(Identity::Managed);
            #[cfg(windows)]
            let identity = self
                .client_cert_thumbprint
                .as_deref()
                .map(thumbprint)
                .transpose()?
                .map(Identity::Windows);
            #[cfg(target_os = "linux")]
            ensure!(
                managed.is_none() || (self.client_cert.is_none() && self.client_key.is_none()),
                "Choose a managed certificate or PEM paths"
            );
            #[cfg(target_os = "linux")]
            let identity = match (
                self.client_cert,
                self.client_key,
                self.client_cert_thumbprint,
            ) {
                (None, None, None) => managed,
                (Some(cert), Some(key), None) => Some(Identity::Pem {
                    cert: path(cert)?,
                    key: path(key)?,
                }),
                #[cfg(target_os = "linux")]
                (None, None, Some(_)) => managed,
                _ => anyhow::bail!("Choose ClientCertThumbprint or both ClientCert and ClientKey"),
            };
            identity
        };
        let auth = match (self.sasl, self.sasl_account, self.sasl_authzid, identity) {
            (Sasl::None, None, None, None) => Authentication::None,
            (Sasl::Plain, Some(account), None, None)
                if !account.is_empty() && !account.contains('\0') =>
            {
                Authentication::Plain(account)
            }
            (Sasl::External, None, authzid, Some(identity)) => {
                let authzid = authzid.unwrap_or_default();
                ensure!(!authzid.contains('\0'), "Invalid SaslAuthzid");
                Authentication::External { identity, authzid }
            }
            _ => anyhow::bail!(
                "PLAIN requires SaslAccount only. EXTERNAL requires a certificate and accepts optional SaslAuthzid. NONE takes no credentials."
            ),
        };
        let assignments = assignments::Bindings::new(self.certificate_assignments, &auth)?;
        let auth = if let Some(assigned) = assignments.lookup(&self.server, self.port) {
            ensure!(
                matches!(auth, Authentication::None),
                "Startup SASL and a certificate assignment target the same endpoint · use /unset Sasl or /cert unassign first"
            );
            assigned.clone()
        } else {
            auth
        };
        let theme = self.theme.unwrap_or_else(|| "Harbor".to_owned());
        theme::check_name(&theme)?;
        let ident = crate::ident::Settings::new(
            self.ident_enabled,
            self.ident_user,
            self.ident_gateway_mode,
            self.ident_timeout_seconds,
            self.ident_local_port,
            self.ident_users,
        )?
        .for_target("ircs", &self.server, self.port, None, true);
        Ok(Config {
            assignments,
            service_aliases: crate::services::Overrides::new(self.service_aliases)?,
            network: None,
            ident,
            #[cfg(target_os = "linux")]
            linux: crate::linux::State::new(self.linux_sandbox)?,
            theme,
            tls: true,
            server: self.server,
            nick: self.nick,
            alt_nick: self.alt_nick,
            port: self.port,
            user: self.user,
            real_name: self.real_name,
            join: self.join,
            #[cfg(all(test, windows))]
            test_root: None,
            #[cfg(target_os = "linux")]
            ca_file: self
                .ca_file
                .map(path)
                .transpose()?
                .map(|file| crate::certificate_file::CaFile::new(base, file)),
            use_server_password: self.use_server_password,
            auth,
        })
    }
}

fn json(data: &[u8], base: &Path) -> Result<Config> {
    let text = std::str::from_utf8(data).context("Config must be UTF-8")?;
    let profile: Profile = serde_json::from_str(text.trim_start_matches('\u{feff}'))?;
    profile.validate(base)
}

pub const JSON_LIMIT: u64 = 1024 * 1024;
pub fn read_json(path: &Path) -> Result<String> {
    let mut data = String::new();
    fs::File::open(path)?
        .take(JSON_LIMIT + 1)
        .read_to_string(&mut data)?;
    ensure!(data.len() as u64 <= JSON_LIMIT, "JSON file exceeds one MiB");
    Ok(data)
}

fn load_file(path: &Path) -> Result<(Config, Editor)> {
    let data = read_json(path)
        .with_context(|| format!("Cannot read {}. See config.example.json", path.display()))?;
    let base = path.parent().context("Expected a config file")?;
    let config =
        json(data.as_bytes(), base).with_context(|| format!("Invalid {}", path.display()))?;
    Ok((config, Editor::file(path, &data)?))
}

// Keep this sidecar stable across atomic replacements. Unlinking it could
// let another instance lock a different file while this one is still held.
pub(crate) fn lock_store(path: &Path) -> Result<fs::File> {
    let mut name = path.as_os_str().to_owned();
    name.push(".lock");
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(false);
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options.open(name).context("Opening the Rustik edit lock")?;
    ensure!(file.metadata()?.is_file(), "Invalid edit lock");
    file.try_lock()
        .context("Another instance is editing this store. Retry the command")?;
    Ok(file)
}

#[cfg(windows)]
fn registry_lock() -> Result<fs::File> {
    #[cfg(test)]
    let root = std::env::temp_dir();
    #[cfg(not(test))]
    let root = data_dir()?;
    fs::create_dir_all(&root)?;
    lock_store(&root.join("rustik-registry"))
}

pub fn data_dir() -> Result<PathBuf> {
    #[cfg(all(windows, feature = "msix"))]
    {
        let folder = windows::Storage::ApplicationData::Current()
            .context("Missing MSIX application data")?
            .LocalFolder()?;
        let root = PathBuf::from(folder.Path()?.to_os_string());
        ensure!(root.is_absolute(), "Invalid package-local folder");
        Ok(root)
    }
    #[cfg(not(all(windows, feature = "msix")))]
    Ok(env::home_dir()
        .filter(|p| p.is_absolute())
        .context("Missing home directory")?
        .join(".rustik"))
}

pub fn load() -> Result<(Config, Editor)> {
    ensure!(
        env::args_os().len() == 1,
        "rustik takes no command-line arguments. Use the registry or config.json."
    );
    #[cfg(all(windows, feature = "msix"))]
    {
        package_registry::load(&data_dir()?)
    }
    #[cfg(not(all(windows, feature = "msix")))]
    load_unpacked()
}

#[cfg(not(all(windows, feature = "msix")))]
fn load_unpacked() -> Result<(Config, Editor)> {
    if let Some(file) = env::var_os("RUSTIK_CONFIG") {
        let file = PathBuf::from(file);
        ensure!(
            file.is_absolute(),
            "RUSTIK_CONFIG requires an absolute path"
        );
        return load_file(&file);
    }
    #[cfg(windows)]
    return registry::load(Path::new(""), default_json_path);
    #[cfg(target_os = "linux")]
    setup::linux_profile(&default_json_path()?)
}

#[cfg(not(all(windows, feature = "msix")))]
fn default_json_path() -> Result<PathBuf> {
    #[cfg(windows)]
    let root = PathBuf::from(env::var_os("APPDATA").context("Missing APPDATA")?);
    #[cfg(unix)]
    let root = env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| env::var_os("HOME").map(|s| PathBuf::from(s).join(".config")))
        .context("Missing HOME")?;
    ensure!(
        root.is_absolute(),
        "Configuration directory must be absolute"
    );
    Ok(root.join("rustik").join("config.json"))
}

#[cfg(windows)]
mod registry {
    use super::*;
    use serde_json::{Map, Value};
    #[cfg(not(feature = "msix"))]
    use winreg::transaction::Transaction;
    use winreg::{
        RegKey,
        enums::{
            HKEY_CURRENT_USER, KEY_QUERY_VALUE, KEY_SET_VALUE, REG_DWORD, REG_MULTI_SZ, REG_SZ,
        },
    };

    const NAMES: &[&str] = &[
        "CertificateAssignments",
        "IdentEnabled",
        "IdentUser",
        "IdentUsers",
        "ServiceAliases",
        "IdentGatewayMode",
        "IdentTimeoutSeconds",
        "IdentLocalPort",
        "Theme",
        "Server",
        "Port",
        "Nick",
        "AltNick",
        "Email",
        "User",
        "RealName",
        "Join",
        "CaFile",
        "UseServerPassword",
        "Sasl",
        "SaslAccount",
        "SaslAuthzid",
        "ClientCertThumbprint",
        "ClientCertProvider",
    ];

    pub(super) const PATH: &str = r"Software\rustik";

    pub(super) fn load(
        base: &Path,
        json_path: impl FnOnce() -> Result<PathBuf>,
    ) -> Result<(Config, Editor)> {
        load_at(PATH, base, || setup::load_or_prompt(base, &json_path()?))
    }

    fn open_at(path: &str) -> std::io::Result<RegKey> {
        RegKey::predef(HKEY_CURRENT_USER).open_subkey_with_flags(path, KEY_QUERY_VALUE)
    }

    fn read_at(path: &str) -> Result<Values> {
        read_opened(path, open_at(path))
    }

    fn read_opened(path: &str, opened: std::io::Result<RegKey>) -> Result<Values> {
        let key = match opened {
            Ok(key) => key,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Values::new()),
            Err(e) => return Err(e).with_context(|| format!(r"Opening HKCU\{path}")),
        };
        from_key(&key).with_context(|| format!(r"Reading HKCU\{path}"))
    }

    #[cfg(not(feature = "msix"))]
    pub(super) fn unconfigured(path: &str) -> Result<bool> {
        Ok(read_at(path)?.is_empty())
    }

    fn load_at(
        path: &str,
        base: &Path,
        fallback: impl FnOnce() -> Result<(Config, Editor)>,
    ) -> Result<(Config, Editor)> {
        load_opened(path, base, open_at(path), fallback)
    }

    fn load_opened(
        path: &str,
        base: &Path,
        opened: std::io::Result<RegKey>,
        fallback: impl FnOnce() -> Result<(Config, Editor)>,
    ) -> Result<(Config, Editor)> {
        // Skip a denied initial HKCU probe silently. Setup must still check
        // the key for existing settings before writing and verify the save.
        if let Err(error) = &opened
            && error.raw_os_error()
                == Some(windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED as i32)
        {
            return fallback();
        }
        let values = read_opened(path, opened)?;
        if values.is_empty() {
            return fallback();
        }
        let editor = Editor::registry(path, base, values);
        let config = editor
            .validate()
            .with_context(|| format!(r"Reading HKCU\{path}"))?;
        Ok((config, editor))
    }

    #[test]
    fn denied_hkcu_open_allows_fallback_only_at_startup() -> Result<()> {
        use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_INVALID_HANDLE};
        let base = Path::new(r"C:\Test\LocalState");
        let denied = || {
            Err(std::io::Error::from_raw_os_error(
                ERROR_ACCESS_DENIED as i32,
            ))
        };
        let result = load_opened(PATH, base, denied(), || {
            let data = r#"{"Server":"fallback.test","Nick":"fallback"}"#;
            Ok((
                json(data.as_bytes(), base)?,
                Editor::file(&base.join("config.json"), data)?,
            ))
        });
        assert_eq!(result?.0.server, "fallback.test");
        // Reopening for verification must never treat a denial as an empty key.
        assert!(read_opened(PATH, denied()).is_err());
        let invalid = Err(std::io::Error::from_raw_os_error(
            ERROR_INVALID_HANDLE as i32,
        ));
        assert!(load_opened(PATH, base, invalid, || panic!("Unexpected fallback")).is_err());
        Ok(())
    }

    fn from_key(key: &RegKey) -> Result<Values> {
        let mut values = Map::new();
        for entry in key.enum_values() {
            let (name, raw) = entry?;
            if name.is_empty() {
                continue;
            }
            let field = *NAMES
                .iter()
                .find(|n| n.eq_ignore_ascii_case(&name))
                .with_context(|| format!("Unknown registry setting {name}"))?;
            let value = match (field, raw.vtype) {
                (
                    "Port"
                    | "UseServerPassword"
                    | "IdentEnabled"
                    | "IdentTimeoutSeconds"
                    | "IdentLocalPort",
                    REG_DWORD,
                ) => {
                    let n =
                        u32::from_le_bytes(raw.bytes.as_ref().try_into().context("Invalid DWORD")?);
                    if matches!(field, "Port" | "IdentTimeoutSeconds" | "IdentLocalPort") {
                        Value::from(n)
                    } else {
                        ensure!(n <= 1, "{field} must be 0 or 1");
                        Value::Bool(n == 1)
                    }
                }
                ("Join", REG_MULTI_SZ) => {
                    let s = decode(&raw.bytes)?;
                    if s.is_empty() {
                        Value::Array(vec![])
                    } else {
                        Value::from(s.split('\0').collect::<Vec<_>>())
                    }
                }
                ("IdentUsers" | "ServiceAliases" | "CertificateAssignments", REG_SZ) => {
                    serde_json::from_str(&decode(&raw.bytes)?)?
                }
                (_, REG_SZ)
                    if !matches!(
                        field,
                        "Join"
                            | "Port"
                            | "UseServerPassword"
                            | "IdentEnabled"
                            | "IdentTimeoutSeconds"
                            | "IdentLocalPort"
                    ) =>
                {
                    let s = decode(&raw.bytes)?;
                    ensure!(!s.contains('\0'), "Unexpected NUL in {field}");
                    Value::String(s)
                }
                _ => anyhow::bail!("Incorrect registry type for {field}"),
            };
            values.insert(field.into(), value);
        }
        Ok(values)
    }

    #[cfg(not(feature = "msix"))]
    pub(super) fn initialize(path: &str, values: &Values) -> Result<()> {
        persist(path, &Values::new(), values, true)
    }

    pub(super) fn save(path: &str, before: &Values, after: &Values) -> Result<()> {
        persist(path, before, after, false)
    }

    const ACCESS: u32 = KEY_QUERY_VALUE | KEY_SET_VALUE;

    fn persist(path: &str, before: &Values, after: &Values, create: bool) -> Result<()> {
        let _lock = super::registry_lock()?;
        let parent = RegKey::predef(HKEY_CURRENT_USER);
        let changes: Vec<_> = NAMES
            .iter()
            .copied()
            .filter(|&n| before.get(n) != after.get(n))
            .collect();
        // Use ordinary HKCU calls in the app silo. A transacted create can
        // fail with ERROR_RM_NOT_ACTIVE (6801) before virtualization.
        #[cfg(not(feature = "msix"))]
        if changes.len() > 1 {
            let mut opened = false;
            let attempt = (|| -> Result<()> {
                let tx = Transaction::new().context("CreateTransaction")?;
                let key = if create {
                    parent
                        .create_subkey_transacted_with_flags(path, &tx, ACCESS)
                        .context("RegCreateKeyTransactedW")?
                        .0
                } else {
                    parent
                        .open_subkey_transacted_with_flags(path, &tx, ACCESS)
                        .context("RegOpenKeyTransactedW")?
                };
                opened = true;
                check_before(&key, before)?;
                for &name in &changes {
                    write_value(&key, name, after.get(name))?;
                }
                drop(key);
                tx.commit().context("CommitTransaction")
            })();
            match attempt {
                Ok(()) => return verify(path, after),
                Err(e)
                    if (create && !opened)
                        || e.downcast_ref::<std::io::Error>().is_some_and(|e| {
                            e.raw_os_error()
                                == Some(windows_sys::Win32::Foundation::ERROR_RM_NOT_ACTIVE as i32)
                        }) =>
                {
                    // The transaction and its handles have been dropped. Do not
                    // replay a commit that succeeded or overwrite another writer.
                    if opened && read_at(path)? == *after {
                        return Ok(());
                    }
                }
                Err(e) => return Err(e),
            }
        }
        let key = if create {
            parent
                .create_subkey_with_flags(path, ACCESS)
                .context("RegCreateKeyExW (query and set values)")?
                .0
        } else {
            parent
                .open_subkey_with_flags(path, ACCESS)
                .context("RegOpenKeyExW (query and set values)")?
        };
        write_values(&key, before, after, &changes)?;
        drop(key);
        verify(path, after)
    }

    fn verify(path: &str, after: &Values) -> Result<()> {
        ensure!(
            read_at(path)? == *after,
            r"Could not verify HKCU\{path}. Restart before editing"
        );
        Ok(())
    }

    fn check_before(key: &RegKey, before: &Values) -> Result<()> {
        ensure!(
            from_key(key).context("Checking existing registry values with RegEnumValueW")?
                == *before,
            "Registry profile changed externally. Restart before editing"
        );
        Ok(())
    }

    fn write_values(key: &RegKey, before: &Values, after: &Values, changes: &[&str]) -> Result<()> {
        check_before(key, before)?;
        for (index, &name) in changes.iter().enumerate() {
            if let Err(error) = write_value(key, name, after.get(name)) {
                // Ordinary registry APIs cannot commit a group. Only undo our
                // completed writes if no other process has changed the profile.
                if index != 0 {
                    let mut partial = before.clone();
                    for &completed in &changes[..index] {
                        match after.get(completed) {
                            Some(value) => {
                                partial.insert(completed.into(), value.clone());
                            }
                            None => {
                                partial.remove(completed);
                            }
                        }
                    }
                    check_before(key, &partial)?;
                    for &completed in changes[..index].iter().rev() {
                        write_value(key, completed, before.get(completed))
                            .context("Could not restore registry profile after a failed edit")?;
                    }
                    check_before(key, before)?;
                }
                return Err(error);
            }
        }
        Ok(())
    }

    fn write_value(key: &RegKey, name: &str, value: Option<&Value>) -> Result<()> {
        match value {
            None => key.delete_value(name),
            Some(Value::String(text)) => key.set_value(name, text),
            Some(Value::Bool(flag)) => key.set_value(name, &u32::from(*flag)),
            Some(Value::Number(n)) => {
                key.set_value(name, &u32::try_from(n.as_u64().context("Expected DWORD")?)?)
            }
            Some(Value::Array(list)) if name == "Join" => {
                let channels = list
                    .iter()
                    .map(|v| v.as_str().context("Expected channel"))
                    .collect::<Result<Vec<_>>>()?;
                key.set_value(name, &channels)
            }
            Some(v @ Value::Array(_)) if name == "CertificateAssignments" => {
                key.set_value(name, &v.to_string())
            }
            Some(v @ Value::Object(_)) if matches!(name, "IdentUsers" | "ServiceAliases") => {
                key.set_value(name, &v.to_string())
            }
            _ => anyhow::bail!("Unsupported registry value for {name}"),
        }
        .with_context(|| {
            let operation = if value.is_some() {
                "RegSetValueExW"
            } else {
                "RegDeleteValueW"
            };
            format!("{operation} for {name}")
        })
    }

    pub(super) fn decode(bytes: &[u8]) -> Result<String> {
        ensure!(bytes.len().is_multiple_of(2), "Malformed registry string");
        let units = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|b| u16::from_le_bytes(*b))
            .collect::<Vec<_>>();
        Ok(String::from_utf16(&units)?
            .trim_end_matches('\0')
            .to_owned())
    }

    #[cfg(not(feature = "msix"))]
    #[test]
    #[ignore = "creates and removes a disposable first-launch registry profile"]
    fn native_first_launch() -> Result<()> {
        let mut bytes = [0; 16];
        getrandom::fill(&mut bytes).map_err(|_| anyhow::anyhow!("Missing randomness"))?;
        let path = format!(r"Software\rustik-setup-{:032x}", u128::from_ne_bytes(bytes));
        let parent = RegKey::predef(HKEY_CURRENT_USER);
        let base = std::env::temp_dir();
        let file = base.join(format!(
            "rustik-setup-{:032x}.json",
            u128::from_ne_bytes(bytes)
        ));
        ensure!(
            matches!(parent.open_subkey_with_flags(&path,KEY_QUERY_VALUE),Err(e) if e.kind()==std::io::ErrorKind::NotFound),
            "Test key must be absent"
        );
        let result = (|| -> Result<()> {
            let mut answers =
                "Étoile\r\nBackup\r\n\r\n\r\n\r\n0\r\nirc.example.org\r\n6699\r\n".as_bytes();
            // Simulate a denied startup lookup, then exercise actual HKCU
            // creation, verification and reload under a disposable path.
            let denied = std::io::Error::from_raw_os_error(
                windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED as i32,
            );
            let (cfg, mut editor) = load_opened(&path, &base, Err(denied), || {
                setup::configure(&path, &base, &file, &mut answers, &mut Vec::new())
            })?;
            ensure!(
                cfg.server == "irc.example.org" && cfg.port == 6699 && cfg.nick == "Étoile",
                "Wrong first-launch answers"
            );
            let read = || {
                load_at(&path, &base, || {
                    anyhow::bail!("Unexpected fallback on restart")
                })
            };
            let (again, _) = read()?;
            ensure!(
                again.nick == cfg.nick
                    && again.alt_nick.as_deref() == Some("Backup")
                    && again.port == cfg.port,
                "First launch did not persist"
            );
            let (mut themes, _) = theme::Themes::open(Err(anyhow::anyhow!("test")), "Harbor")?;
            editor.command("SET", "Nick SurfaceTest", &mut themes)?;
            editor.command("UNSET", "Port", &mut themes)?;
            let (edited, _) = read()?;
            ensure!(
                edited.nick == "SurfaceTest" && edited.port == 6697,
                "Registry editor did not persist"
            );
            let mut other = "Other\n\n\n\n\n0\nother.test\n7000\n".as_bytes();
            ensure!(
                setup::configure(&path, &base, &file, &mut other, &mut Vec::new()).is_err(),
                "Concurrent setup overwrote user settings"
            );
            ensure!(
                read()?.0.nick == "SurfaceTest" && !file.try_exists()?,
                "Unexpected profile replacement"
            );
            Ok(())
        })();
        match parent.delete_subkey(&path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
            _ => {}
        }
        result
    }

    #[test]
    #[ignore = "creates a disposable key in the current user's registry"]
    fn native_registry_profile() -> Result<()> {
        use winreg::enums::{KEY_SET_VALUE, REG_CREATED_NEW_KEY, REG_OPTION_VOLATILE};
        let parent = RegKey::predef(HKEY_CURRENT_USER);
        let path = format!(r"Software\rustik-test-{}", std::process::id());
        let (key, disposition) =
            parent.create_subkey_with_options_flags(&path, REG_OPTION_VOLATILE, KEY_SET_VALUE)?;
        ensure!(
            matches!(disposition, REG_CREATED_NEW_KEY),
            "Test registry key already exists"
        );
        let result = (|| -> Result<()> {
            let base = if cfg!(feature = "msix") {
                Path::new(r"C:\Test\LocalState")
            } else {
                Path::new("")
            };
            let json_profile = || {
                let data = r#"{"Server":"fallback.test","Nick":"fallback"}"#;
                Ok((
                    json(data.as_bytes(), base)?,
                    Editor::file(&base.join("fallback.json"), data)?,
                ))
            };
            let read = || load_at(&path, base, json_profile).map(|pair| pair.0);
            let (fallback, _) = load_at(&format!(r"{path}\absent"), base, json_profile)?;
            ensure!(
                fallback.server == "fallback.test",
                "Missing key did not use JSON"
            );
            ensure!(read()?.server == "fallback.test", "Empty key blocked setup");
            {
                let store = parent.open_subkey_with_flags(&path, ACCESS)?;
                // Reject the second field after a successful first write.
                let invalid = Values::from_iter([
                    ("Server".into(), "example.org".into()),
                    ("Port".into(), Value::Null),
                ]);
                ensure!(
                    write_values(&store, &Values::new(), &invalid, &["Server", "Port"]).is_err()
                        && from_key(&store)?.is_empty(),
                    "Partial registry write remained"
                );
                #[cfg(feature = "msix")]
                package_registry::test_store(&store, base)?;
            }
            let query = parent.open_subkey_with_flags(&path, KEY_QUERY_VALUE)?;
            let profile = Values::from_iter([("Nick".into(), "PrivateNick".into())]);
            let denied = write_values(&query, &Values::new(), &profile, &["Nick"])
                .err()
                .context("Query-only handle allowed a registry write")?;
            let detail = format!("{denied:#}");
            ensure!(
                denied
                    .downcast_ref::<std::io::Error>()
                    .and_then(|e| e.raw_os_error())
                    == Some(5)
                    && detail.contains("RegSetValueExW")
                    && detail.contains("Nick")
                    && !detail.contains("PrivateNick"),
                "Missing or unsafe registry diagnostic"
            );
            key.set_value("IdentEnabled", &1u32)?;
            ensure!(read().is_err(), "An incomplete key must fail");
            key.set_value("IdentUser", &"test")?;
            key.set_value("IdentUsers", &r#"{"Libera.Chat":"other"}"#)?;
            key.set_value("IdentGatewayMode", &"Auto")?;
            key.set_value("IdentLocalPort", &113u32)?;
            key.set_value("IdentTimeoutSeconds", &15u32)?;
            key.set_value("Server", &"localhost")?;
            key.set_value("Port", &6698u32)?;
            key.set_value("Nick", &"Snow🌐")?;
            key.set_value("Join", &vec!["#test", "#東京"])?;
            key.set_value("Sasl", &"EXTERNAL")?;
            key.set_value("ClientCertThumbprint", &"ab".repeat(64))?;
            for field in ["ClientCert", "ClientKey"] {
                key.set_value(field, &"untrusted.pem")?;
                ensure!(read().is_err(), "Unexpected Windows client PEM setting");
                key.delete_value(field)?;
            }
            let c = read()?;
            ensure!(
                c.ident.user.as_deref() == Some("test")
                    && c.ident.seconds == 15
                    && c.ident.local_port == 113,
                "Ident registry mismatch"
            );
            ensure!(
                c.port == 6698 && c.nick == "Snow🌐" && c.join == ["#test", "#東京"],
                "Registry profile mismatch"
            );
            ensure!(
                matches!(
                    c.auth,
                    Authentication::External {
                        identity: Identity::Windows(_),
                        ..
                    }
                ),
                "Wrong identity type"
            );
            key.set_value("CaFile", &r"tls\root.pem")?;
            ensure!(read().is_err(), "Relative registry path was accepted");
            key.set_value("CaFile", &r"C:\root.pem")?;
            ensure!(read().is_err(), "Absolute registry CA path was accepted");
            key.delete_value("CaFile")?;
            let (_, mut editor) = load_at(&path, base, json_profile)?;
            let (mut themes, _) = theme::Themes::open(Err(anyhow::anyhow!("test")), "Harbor")?;
            let before = read_at(&path)?;
            let mut after = before.clone();
            after.insert(
                "CertificateAssignments".into(),
                serde_json::json!([{
                    "Network":"Lab","Endpoint":"ircs://other.invalid:7001",
                    "ClientCertThumbprint":"cd".repeat(64)
                }]),
            );
            save(&path, &before, &after)?;
            ensure!(
                matches!(
                    read()?.assignments.lookup("OTHER.invalid", 7001),
                    Some(Authentication::External {
                        identity: Identity::Windows(_),
                        ..
                    })
                ),
                "Registry assignment missing"
            );
            save(&path, &after, &before)?;
            ensure!(
                editor.command("SET", "Port 7000", &mut themes).is_err(),
                "Authenticated endpoint was changed"
            );
            editor.command("UNSET", "Sasl", &mut themes)?;
            for command in [
                "Nick Étoile",
                "Port 7000",
                "Join #one,#二",
                "IdentEnabled off",
                r#"IdentUsers {"Libera.Chat":"foo"}"#,
                r#"ServiceAliases {"Libera.Chat":{"cs":"ChannelService"}}"#,
                "User tester",
                "RealName Test User",
            ] {
                editor.command("SET", command, &mut themes)?;
            }
            let saved = read()?;
            ensure!(
                saved.nick == "Étoile"
                    && saved.port == 7000
                    && saved.join == ["#one", "#二"]
                    && saved.ident.user.is_none()
                    && saved.real_name == "Test User",
                "Registry save mismatch"
            );
            editor.command("UNSET", "Port", &mut themes)?;
            ensure!(read()?.port == 6697, "Default port not restored");
            editor.command("SET", "Sasl plain alice", &mut themes)?;
            ensure!(
                matches!(read()?.auth, Authentication::Plain(_)),
                "PLAIN not saved"
            );
            editor.command(
                "SET",
                &format!("thumbprint {}", "cd".repeat(64)),
                &mut themes,
            )?;
            ensure!(
                matches!(read()?.auth, Authentication::External {identity:Identity::Windows(hash),..} if hash == vec![0xcd;64]),
                "EXTERNAL not saved"
            );
            key.set_value(
                "ClientCertProvider",
                &format!("YUBIKEY:{}", "ab".repeat(32)),
            )?;
            ensure!(
                matches!(
                    read()?.auth,
                    Authentication::External {
                        identity: Identity::YubiKey(_),
                        ..
                    }
                ),
                "YubiKey registry selection lost"
            );
            key.set_value("ClientCertProvider", &"YUBIKEY:../invalid")?;
            ensure!(
                read().is_err(),
                "Invalid hardware selection fell back to CNG"
            );
            key.delete_value("ClientCertProvider")?;
            ensure!(
                editor
                    .command("SET", "Thumbprint bad", &mut themes)
                    .is_err(),
                "Invalid hash accepted"
            );
            editor.command("UNSET", "Thumbprint", &mut themes)?;
            ensure!(
                matches!(read()?.auth, Authentication::None),
                "SASL still enabled"
            );
            key.set_value("Nick", &"External")?;
            ensure!(
                editor.command("SET", "Nick wrong", &mut themes).is_err()
                    && read()?.nick == "External",
                "Overwrote external change"
            );
            key.set_value("Port", &"6698")?;
            ensure!(read().is_err(), "Wrong value type was accepted");
            Ok(())
        })();
        drop(key);
        parent.delete_subkey(path)?;
        result
    }
}

#[cfg(test)]
pub fn test_profile(text: &str) -> Config {
    json(text.as_bytes(), Path::new("base")).unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;
    fn parse(text: &str) -> Result<Config> {
        json(text.as_bytes(), Path::new("base"))
    }

    #[test]
    #[cfg(all(windows, not(feature = "msix")))]
    #[ignore = "requires tests/terminal.py and its temporary loopback server"]
    fn loopback_terminal() -> Result<()> {
        use base64::{Engine, engine::general_purpose::STANDARD};
        crate::windows_security::initialize();
        let der = STANDARD.decode(env::var("RUSTIK_LOOPBACK_TEST_DER")?)?;
        let path = PathBuf::from(env::var_os("RUSTIK_CONFIG").context("Missing test profile")?);
        let (mut profile, editor) = load_file(&path)?;
        ensure!(profile.server == "127.0.0.1", "Expected loopback fixture");
        profile.test_root = Some(der.into());
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(crate::start(profile, editor))
    }

    #[test]
    fn registration_errors_are_distinct_from_invalid_profile_data() -> Result<()> {
        for field in [
            r#""Nick":"two words""#,
            r#""Nick":"n","User":"two words""#,
            r#""Nick":"n","Join":[""]"#,
        ] {
            let profile = parse(&format!(r#"{{"Server":"localhost",{field}}}"#))?;
            assert!(profile.registration().is_err());
        }
        assert!(parse(r#"{"Server":"localhost","Nick":"n","Port":0}"#).is_err());
        Ok(())
    }

    #[test]
    fn assignment_validation_and_network_drift() -> Result<()> {
        use serde_json::json;
        let row = json!({"Network":"Lab","Endpoint":"ircs://example.org",
            "ClientCertThumbprint":"01".repeat(64),"ClientCertProvider":format!("YUBIKEY:{}","a".repeat(64))});
        let load = |rows: Vec<serde_json::Value>| {
            parse(
                &json!({"Server":"other.invalid","Nick":"tester","CertificateAssignments":rows})
                    .to_string(),
            )
        };
        let profile = load(vec![row.clone()])?;
        let check = |url: &str| {
            profile
                .assignments
                .check_name("LAB", &crate::servers::Endpoint::parse(url)?)
        };
        check("ircs://EXAMPLE.org:6697/channel")?;
        for url in [
            "irc://example.org:6697",
            "ircs://elsewhere.org",
            "ircs://example.org:9999",
        ] {
            assert!(check(url).is_err());
        }
        for (name, value) in [
            ("Endpoint", "ircs://name@host"),
            ("Endpoint", "irc://host"),
            ("Endpoint", "ircs://example.org/#test"),
            ("ClientCertProvider", "YUBIKEY:bad"),
            ("ClientCertThumbprint", "bad"),
            ("Network", "invalid name"),
            ("ClientKey", "other.key"),
        ] {
            let mut bad = row.clone();
            bad[name] = value.into();
            assert!(load(vec![bad]).is_err());
        }
        let mut other = row.clone();
        other["Network"] = "Other".into();
        other["Endpoint"] = "ircs://EXAMPLE.org:6697".into();
        assert!(load(vec![row.clone(), other.clone()]).is_err());
        other["Endpoint"] = "ircs://alt.org".into();
        other["ClientCertThumbprint"] = "ab".repeat(64).into();
        assert!(load(vec![row.clone(), other]).is_err());
        assert!(
            parse(
                &json!({"Server":"example.org","Nick":"tester","Sasl":"PLAIN",
            "SaslAccount":"n","CertificateAssignments":[row]})
                .to_string()
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn example_config_is_valid() {
        let c = parse(include_str!("../config.example.json")).unwrap();
        assert_eq!(c.join, ["#lobby"]);
        assert_eq!(c.port, 6697);
        assert_eq!(c.nick, "YourNick");
    }
    #[test]
    fn ident_policy() {
        let valid = parse(r#"{"Server":"localhost","Nick":"n","IdentUser":"home","IdentEnabled":true,"IdentGatewayMode":"Auto","IdentUsers":{"Test":"elsewhere"}}"#).unwrap();
        assert_eq!(valid.ident.local_port, 113);
        assert_eq!(
            valid
                .ident
                .for_target("irc", "host", 6667, None, false)
                .user,
            None
        );
        assert_eq!(
            valid
                .ident
                .for_target("ircs", "host", 6697, Some(("test", "test")), false)
                .user
                .as_deref(),
            Some("elsewhere")
        );
        for bad in [
            r#""IdentEnabled":true"#,
            r#""IdentUser":"bad\r\n""#,
            r#""IdentTimeoutSeconds":0"#,
            r#""IdentGatewayMode":"Auto","IdentLocalPort":9113"#,
            r#""IdentLocalPort":80"#,
            r#""IdentUsers":{"Network":"two words"}"#,
        ] {
            assert!(parse(&format!(r#"{{"Server":"localhost","Nick":"n",{bad}}}"#)).is_err());
        }
    }
    #[test]
    fn theme_setting() {
        let c = parse(r#"{"Server":"example.test","Nick":"a","Theme":"DuSk"}"#).unwrap();
        assert_eq!(c.theme, "DuSk");
        assert!(parse(r#"{"Server":"example.test","Nick":"a","Theme":"../missing"}"#).is_err());
    }

    #[test]
    fn defaults_and_unicode() {
        let c = parse(r##"{"Server":"example.test","Nick":"あ","Join":["#🌐"]}"##).unwrap();
        assert_eq!(c.nick, "あ");
        assert_eq!(c.theme, "Harbor");
        assert_eq!(c.join, ["#🌐"]);
        assert_eq!(c.port, 6697);
        assert!(matches!(c.auth, Authentication::None));
        assert!(json(&[0xff], Path::new("")).is_err());
    }
    #[cfg(windows)]
    #[test]
    fn windows_rejects_all_profile_ca_files() {
        for file in [
            "tls/root.pem",
            "../root.pem",
            "C:/root.pem",
            "//host/share/root.pem",
            "key:other",
        ] {
            assert!(
                parse(&format!(
                    r#"{{"Server":"example.test","Nick":"me","CaFile":"{file}"}}"#
                ))
                .is_err()
            );
        }
        assert!(parse(r#"{"Server":"example.test","Nick":"me"}"#).is_ok());
    }
    #[test]
    fn thumbprints_are_exact() {
        assert_eq!(
            thumbprint(&format!("\u{200e}{}", "ab: CD ".repeat(10))).unwrap(),
            [171, 205].repeat(10)
        );
        assert_eq!(thumbprint(&"Fe".repeat(32)).unwrap(), vec![254; 32]);
        assert_eq!(thumbprint(&["Af"; 64].join(":")).unwrap(), vec![175; 64]);
        for bad in [
            "",
            "FF",
            "ab cd",
            &"g0".repeat(20),
            &"a".repeat(127),
            &"a".repeat(129),
        ] {
            assert!(thumbprint(bad).is_err());
        }
    }
    #[test]
    fn invalid_and_mixed_profiles_fail_closed() {
        for extra in [
            r#""Port":0"#,
            r#""Port":90000"#,
            r#""Unknown":true"#,
            r#""Sasl":"PLAIN""#,
            r#""Sasl":"EXTERNAL""#,
            r#""ClientCert":"cert""#,
            #[cfg(windows)]
            r#""Sasl":"EXTERNAL","ClientCert":"client.pem","ClientKey":"key.pem""#,
            r#""Sasl":"EXTERNAL","ClientCert":"c","ClientKey":"k","ClientCertThumbprint":"ab""#,
            r#""Sasl":"PLAIN","SaslAccount":"n","ClientCert":"c","ClientKey":"k""#,
        ] {
            assert!(parse(&format!(r#"{{"Server":"s","Nick":"n",{extra}}}"#)).is_err());
        }
    }
}
