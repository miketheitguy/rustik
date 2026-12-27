//! Suggestions are local to the connection that requested enrollment.
//! The numbered catalog is append-only for the lifetime of the editor.
use super::*;
#[cfg(windows)]
use std::sync::Arc;

#[derive(Default)]
pub struct Setup {
    last: Option<(String, u16, usize)>,
    #[cfg(windows)]
    job: Option<tokio::task::JoinHandle<Result<Completion>>>,
}

#[cfg(windows)]
enum Completion {
    Methods(Vec<String>),
    Created {
        entry: Entry,
        provider: String,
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

    #[cfg(windows)]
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
                Ok(Completion::Methods(windows::options()))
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
            if self.root.is_some() {
                rows.push(
                    "/cert create <name> CREATE · P-256 · stores an unencrypted private PEM key"
                        .into(),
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

    #[cfg(windows)]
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
            Completion::Methods(rows) => rows,
            Completion::Created {
                entry,
                provider,
                host,
                port,
                tls,
                ..
            } => {
                self.entries.push(entry);
                self.created_rows(setup, &provider, (&host, port, tls), values)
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
