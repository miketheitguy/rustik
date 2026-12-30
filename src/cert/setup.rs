//! Suggestions are local to the connection that requested enrollment.
//! The numbered catalog is append-only for the lifetime of the editor.
use super::*;
use std::sync::Arc;

#[derive(Default)]
pub struct Setup {
    last: Option<(String, u16, usize)>,
    job: Option<tokio::task::JoinHandle<Result<Completion>>>,
}

enum Completion {
    #[cfg(windows)]
    Methods(Vec<String>),
    #[cfg(target_os = "linux")]
    Pem {
        entry: Entry,
        protected: crate::linux::Password,
        host: String,
        port: u16,
        tls: bool,
        _reservation: Arc<()>,
    },
    Created {
        entry: Entry,
        provider: String,
        report: Option<Box<str>>,
        host: String,
        port: u16,
        tls: bool,
        _reservation: Arc<()>,
    },
}

impl Setup {
    pub fn selected(&mut self) {
        self.last = None;
    }

    pub(super) fn selection(&self, target: &Config, values: &Values) -> Result<usize> {
        let (host, port, index) = self
            .last
            .as_ref()
            .context("No pending certificate here · /cert list")?;
        ensure!(
            host.eq_ignore_ascii_case(&target.server)
                && *port == target.port
                && matches_profile(&target.server, target.port, target.tls, values),
            "The certificate was created for a different TLS endpoint · check /config"
        );
        Ok(*index)
    }

    pub fn busy(&self) -> bool {
        self.job.is_some()
    }
}

fn matches_profile(host: &str, port: u16, tls: bool, values: &Values) -> bool {
    tls && values
        .get("Server")
        .and_then(Value::as_str)
        .is_some_and(|s| s.eq_ignore_ascii_case(host))
        && values.get("Port").and_then(Value::as_u64).unwrap_or(6697) == u64::from(port)
}

impl Catalog {
    pub(super) fn methods(&self, setup: &mut Setup) -> Result<Vec<String>> {
        #[cfg(windows)]
        {
            ensure!(!setup.busy(), "Certificate task already running");
            setup.job = Some(tokio::task::spawn_blocking(|| {
                let mut rows = windows::options();
                rows.push("/cert yubikey · portable USB FIDO2-protected identity".into());
                Ok(Completion::Methods(rows))
            }));
            Ok(vec![
                "Checking Windows Hello, VBS and Software KSP availability…".into(),
            ])
        }
        #[cfg(target_os = "linux")]
        {
            let _ = setup;
            let mut rows =
                vec!["/cert list · existing certificates and configured PKCS#11 tokens".into()];
            rows.push("/cert yubikey · portable USB FIDO2-protected identity".into());
            if self.root.is_some() {
                rows.push(
                    "/cert create <name> · P-256 · stores an unencrypted private PEM key".into(),
                );
                rows.push("/cert create · more algorithms and subject options".into());
            }
            Ok(rows)
        }
    }

    #[cfg(windows)]
    pub(super) fn enroll(
        &mut self,
        setup: &mut Setup,
        target: &Config,
        options: create::Options,
    ) -> Result<Vec<String>> {
        ensure!(
            !setup.busy() && self.enrolling.upgrade().is_none(),
            "Certificate task already running"
        );
        // Reserve a catalog slot across sessions while Windows is asking for consent.
        let reservation = Arc::new(());
        self.enrolling = Arc::downgrade(&reservation);
        let (host, port, tls) = (target.server.clone(), target.port, target.tls);
        setup.last = None;
        setup.job = Some(tokio::task::spawn_blocking(move || {
            let entry = windows::create(&options).map_err(|e| {
                anyhow::anyhow!(
                    "{} {:?} enrollment failed · {e:#}",
                    options.provider,
                    options.algorithm
                )
            })?;
            Ok(Completion::Created {
                entry,
                provider: options.provider,
                report: None,
                host,
                port,
                tls,
                _reservation: reservation,
            })
        }));
        Ok(vec![
            "Creating certificate · finish any Windows security prompt".into(),
        ])
    }

    #[cfg(target_os = "linux")]
    pub(super) fn enroll_pem(
        &mut self,
        setup: &mut Setup,
        target: &Config,
        name: &str,
        options: create::Options,
    ) -> Result<Vec<String>> {
        ensure!(
            safe_name(name),
            "Use 1–48 ASCII letters, digits, underscores or hyphens"
        );
        let root = self
            .root
            .clone()
            .context("Certificate folder unavailable")?;
        let name = name.to_owned();
        let reservation = Arc::new(());
        self.enrolling = Arc::downgrade(&reservation);
        let (host, port, tls) = (target.server.clone(), target.port, target.tls);
        setup.selected();
        setup.job = Some(tokio::task::spawn_blocking(move || {
            let (entry, protected) = Self::create(&root, &name, &options)?;
            Ok(Completion::Pem {
                entry,
                protected,
                host,
                port,
                tls,
                _reservation: reservation,
            })
        }));
        Ok(vec!["Creating local certificate…".into()])
    }

    pub(super) fn yubikey(
        &mut self,
        setup: &mut Setup,
        target: &Config,
        action: crate::vault::Action,
        choice: crate::vault::Choice,
    ) -> Result<Vec<String>> {
        ensure!(self.entries.len() < MAX, "Certificate limit reached");
        ensure!(
            !setup.busy() && self.enrolling.upgrade().is_none(),
            "Certificate task already running"
        );
        let reservation = Arc::new(());
        self.enrolling = Arc::downgrade(&reservation);
        let (host, port, tls) = (target.server.clone(), target.port, target.tls);
        let known = self
            .entries
            .iter()
            .filter_map(|e| match &e.kind {
                Kind::YubiKey(s) => Some(s.clone()),
                _ => None,
            })
            .collect();
        setup.last = None;
        setup.job = Some(tokio::task::spawn_blocking(move || {
            let (record, report) = crate::vault::enroll(action, choice, known)?;
            Ok(Completion::Created {
                entry: Entry::yubikey(record),
                report: report.map(String::into_boxed_str),
                provider: "YubiKey".into(),
                host,
                port,
                tls,
                _reservation: reservation,
            })
        }));
        Ok(vec![
            "YubiKey · approve the requested operations · a new credential may require a second touch · never send the PIN to IRC"
                .into(),
        ])
    }

    pub async fn poll(
        &mut self,
        setup: &mut Setup,
        values: &Values,
    ) -> Option<Result<Vec<String>>> {
        if !setup.job.as_ref()?.is_finished() {
            return None;
        }
        let result = setup.job.take()?.await.context("Certificate worker failed");
        Some(result.and_then(|r| r).map(|done| match done {
            #[cfg(windows)]
            Completion::Methods(rows) => rows,
            #[cfg(target_os="linux")]
            Completion::Pem {entry,protected,host,port,tls,..} => {
                if let Kind::File(_,key)=&entry.kind {self.created.insert(key.clone(),protected);}
                let label=entry.label.clone();
                self.entries.push(entry);
                self.created_rows(setup,&label,(&host,port,tls),values)
            }
            Completion::Created {
                entry,
                provider,
                report,
                host,
                port,
                tls,
                ..
            } => {
                self.entries.push(entry);
                let mut rows = self.created_rows(setup, &provider, (&host, port, tls), values);
                if let Some(report) = report {
                    rows.insert(0, report.into_string());
                }
                if provider=="YubiKey" {
                    rows.insert(0, "Local key check passed · confirm recovery on your next unlock before retiring other login methods".into());
                }
                rows
            }
        }))
    }

    pub(super) fn created_rows(
        &self,
        setup: &mut Setup,
        name: &str,
        endpoint: (&str, u16, bool),
        values: &Values,
    ) -> Vec<String> {
        let (host, port, tls) = endpoint;
        let id = self.entries.len();
        let hash = self.entries[id - 1].hash();
        let mut rows = vec![
            format!("Created {name} · /cert show {id} · /cert fingerprint {id}"),
            "Public SHA-512 fingerprint for NickServ".into(),
            hash,
            "While identified, check /msg NickServ HELP CERT".into(),
            "If supported, use /msg NickServ CERT ADD <fingerprint> with the value above.".into(),
        ];
        setup.last = None;
        if matches_profile(host, port, tls, values) {
            setup.last = Some((host.to_owned(), port, id - 1));
            rows.push(format!("After registration, /cert use to replace saved SASL with EXTERNAL for {host}:{port} · restart to apply"));
        } else {
            rows.push("Outside the saved TLS endpoint · selection unchanged. Check /config before choosing a certificate.".into());
        }
        rows
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(n: u8) -> Entry {
        Entry {
            label: format!("test-{n}"),
            der: vec![n; 13].into(),
            #[cfg(windows)]
            kind: Kind::Windows,
            #[cfg(target_os = "linux")]
            kind: Kind::File("test-cert".into(), "test-key".into()),
        }
    }

    #[test]
    fn yubikey_creation_defaults_and_mixed_case_options() -> Result<()> {
        use crate::vault::{Algorithm, Choice};
        let catalog = Catalog::test_slots()?;
        assert!(matches!(
            catalog.yubikey_create_options(&[])?,
            (Algorithm::P384, Choice::Auto)
        ));
        assert!(matches!(
            catalog.yubikey_create_options(&["AlG=ml-dsa-87", "NeW"])?,
            (Algorithm::MlDsa87, Choice::New)
        ));
        assert!(matches!(
            catalog.yubikey_create_options(&["ALG=p-384", "ReUsE=2"])?,
            (Algorithm::P384, Choice::Reuse(slot)) if slot.provider() == catalog.yubikey_slot("2")?.provider()
        ));
        for args in [&["new", "REUSE=1"], &["ALG=p-384", "alg=P-384"]] {
            assert!(catalog.yubikey_create_options(args).is_err());
        }
        Ok(())
    }

    #[test]
    fn mixed_case_commands_validate_before_starting_enrollment() -> Result<()> {
        let mut catalog = Catalog::test_slots()?;
        let mut setup = Setup::default();
        let target = crate::config::test_profile(r#"{"Server":"localhost","Nick":"Tester"}"#);
        let mut run =
            |args: &str| catalog.command(args, &Values::new(), Path::new(""), &mut setup, &target);
        assert!(matches!(run("CrEaTe")?, Edit::Info(rows) if rows == create::help()));
        for cmd in ["YuBiKeY LiSt", "YUBIKEY STATUS"] {
            assert!(matches!(run(cmd)?, Edit::Info(rows) if rows.len() == 3));
        }
        for cmd in [
            "CrEaTe SoFtWaRe AlG=invalid",
            "CrEaTe YuBiKeY ReUsE=0",
            "YuBiKeY AdD-BaCkUp 1 REUSE=0",
            "create software CREATE",
            "create yubikey CREATE",
        ] {
            assert!(run(cmd).is_err(), "{cmd}");
        }
        assert!(!setup.busy());
        Ok(())
    }

    #[test]
    fn backup_slot_selection_is_unambiguous_and_export_is_disabled() -> Result<()> {
        let mut catalog = Catalog::default();
        let mut setup = Setup::default();
        let hash = entry(2).hash();
        for byte in ["aa", "bb"] {
            let mut e = entry(2);
            e.kind = Kind::YubiKey(crate::vault::Selection::parse(
                &format!("YUBIKEY:{}", byte.repeat(32)),
                Some(&hash),
            )?);
            catalog.entries.push(e);
        }
        let target = crate::config::test_profile(r#"{"Server":"localhost","Nick":"Tester"}"#);
        let base = Path::new("");
        let mut values = Values::new();
        let Edit::Select(fields) =
            catalog.command("select 2", &values, base, &mut setup, &target)?
        else {
            bail!("Expected selection")
        };
        values.extend(fields);
        values.insert("Sasl".into(), "EXTERNAL".into());
        assert_eq!(
            values["ClientCertProvider"],
            format!("YUBIKEY:{}", "bb".repeat(32))
        );
        assert_eq!(values["ClientCertThumbprint"], hash);
        assert!(std::ptr::eq(
            catalog.current(&values, base)?,
            &catalog.entries[1]
        ));
        for cmd in [
            "export",
            "export 1",
            "create yubikey alg=BAD",
            "create yubikey exportable",
        ] {
            assert!(
                catalog
                    .command(cmd, &values, base, &mut setup, &target)
                    .is_err()
            );
        }
        assert!(!setup.busy());
        Ok(())
    }

    #[test]
    fn selection_is_bound_to_the_created_entry_and_profile_endpoint() -> Result<()> {
        let mut catalog = Catalog::default();
        let mut setup = Setup::default();
        let mut values: Values = serde_json::from_str(r#"{"Server":"LOCALHOST","Nick":"Tester"}"#)?;
        let mut target = crate::config::test_profile(r#"{"Server":"localhost","Nick":"Tester"}"#);
        catalog.entries.push(entry(1));
        let hash = catalog.entries[0].hash();
        let rows = catalog.created_rows(&mut setup, "test", ("localhost", 6697, true), &values);
        assert!(rows.contains(&hash) && hash.len() == 128);
        assert!(rows.iter().any(|r| r.contains("/cert use")));
        catalog.entries.push(entry(2));
        assert_eq!(setup.selection(&target, &values)?, 0);
        assert!(Setup::default().selection(&target, &values).is_err());
        target.tls = false;
        assert!(setup.selection(&target, &values).is_err());
        target.tls = true;
        values.insert("Port".into(), 7000.into());
        assert!(setup.selection(&target, &values).is_err());
        values.insert("Server".into(), "elsewhere".into());
        values.remove("Port");
        assert!(setup.selection(&target, &values).is_err());
        let rows = catalog.created_rows(&mut setup, "test", ("localhost", 6697, true), &values);
        assert!(!rows.iter().any(|r| r.contains("/cert use")));
        assert!(setup.last.is_none());
        Ok(())
    }
}
