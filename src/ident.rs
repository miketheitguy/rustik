//! Client-side handles. A connection owns a registration until welcome or cancellation.
mod protocol;
#[cfg(windows)]
mod worker;
#[cfg(target_os = "linux")]
use anyhow::Context;
use anyhow::{Result, ensure};
#[cfg(target_os = "linux")]
pub use protocol::GatewayPorts;
pub use protocol::Mode;
use protocol::{Reply, Request};
use std::{cell::Cell, collections::BTreeMap, net::SocketAddr, rc::Rc, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::{mpsc, oneshot},
    task::JoinHandle,
    time::timeout,
};

#[derive(Clone)]
pub struct Settings {
    pub user: Option<String>,
    pub mode: Mode,
    pub seconds: u16,
    pub local_port: u16,
    overrides: BTreeMap<String, String>,
}

impl Settings {
    pub fn new(
        enabled: bool,
        user: Option<String>,
        mode: Mode,
        seconds: Option<u16>,
        local_port: Option<u16>,
        overrides: BTreeMap<String, String>,
    ) -> Result<Self> {
        let local_port = local_port.unwrap_or(113);
        ensure!(
            mode != Mode::Auto || local_port == 113,
            "Auto requires local and external TCP 113"
        );
        ensure!(
            local_port == 113 || local_port >= 1024,
            "IdentLocalPort must be 113 or 1024 to 65535"
        );
        let seconds = seconds.unwrap_or(30);
        ensure!(
            (1..=120).contains(&seconds),
            "IdentTimeoutSeconds must be 1 to 120"
        );
        ensure!(
            !enabled || user.is_some(),
            "IdentEnabled requires IdentUser"
        );
        ensure!(
            user.iter()
                .chain(overrides.values())
                .all(|s| protocol::valid_user(s)),
            "Ident aliases require 1 to 32 ASCII letters, digits, dots, underscores or hyphens"
        );
        let mut names = BTreeMap::new();
        for (name, alias) in overrides {
            ensure!(
                !name.trim().is_empty()
                    && !name.chars().any(char::is_control)
                    && names.insert(name.to_lowercase(), alias).is_none(),
                "Invalid or duplicate IdentUsers key"
            );
        }
        Ok(Self {
            user: user.filter(|_| enabled),
            mode,
            seconds,
            overrides: names,
            local_port,
        })
    }

    pub fn for_target(
        &self,
        scheme: &str,
        host: &str,
        port: u16,
        network: Option<(&str, &str)>,
        same: bool,
    ) -> Self {
        let mut result = self.clone();
        let host = if host.contains(':') {
            format!("[{host}]")
        } else {
            host.to_owned()
        };
        let url = format!("{scheme}://{host}:{port}").to_lowercase();
        result.user = self.user.as_ref().and_then(|default| {
            self.overrides
                .get(&url)
                .or_else(|| {
                    // Older profiles may use the shorthand typed in /connect.
                    let (canonical, entered) = network?;
                    self.overrides
                        .get(&canonical.to_lowercase())
                        .or_else(|| self.overrides.get(&entered.to_lowercase()))
                })
                .or_else(|| same.then_some(default))
                .cloned()
        });
        result
    }
}

type Envelope = (Request, Option<oneshot::Sender<String>>);

#[derive(Clone)]
pub struct Client {
    tx: mpsc::UnboundedSender<Envelope>,
    next: Rc<Cell<u64>>,
}

pub struct Registration {
    id: u64,
    client: Client,
}

impl Drop for Registration {
    fn drop(&mut self) {
        let _ = self.client.tx.send((Request::End { id: self.id }, None));
    }
}

impl Registration {
    pub fn confirm(&self, local: SocketAddr) {
        let _ = self
            .client
            .tx
            .send((Request::Confirm { id: self.id, local }, None));
    }
}

impl Client {
    pub async fn begin(
        &self,
        peer: SocketAddr,
        user: String,
        settings: &Settings,
    ) -> (Registration, String) {
        let id = self.next.get();
        self.next.set(id.wrapping_add(1));
        let registration = Registration {
            id,
            client: self.clone(),
        };
        let (tx, rx) = oneshot::channel();
        let request = Request::Begin {
            id,
            peer,
            user,
            mode: settings.mode,
            seconds: settings.seconds,
        };
        let _ = self.tx.send((request, Some(tx)));
        let notice = match timeout(Duration::from_secs(3), rx).await {
            Ok(Ok(value)) => value,
            _ => "Ident worker unavailable or timed out".into(),
        };
        (registration, notice)
    }
}

pub struct Service {
    pub client: Client,
    driver: JoinHandle<()>,
    #[cfg(target_os = "linux")]
    pub child: std::process::Child,
}

fn drive(stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static) -> (Client, JoinHandle<()>) {
    let (tx, mut requests) = mpsc::unbounded_channel::<Envelope>();
    let driver = tokio::spawn(async move {
        let (mut input, mut output) = tokio::io::split(stream);
        let (replies, mut rx) = mpsc::channel(32);
        let reader = tokio::spawn(async move {
            while let Ok(reply) = protocol::read::<Reply>(&mut input).await {
                if replies.send(reply).await.is_err() {
                    break;
                }
            }
        });
        let mut pending = BTreeMap::new();
        loop {
            tokio::select! {
                msg = requests.recv() => {
                    let Some((req, ack)) = msg else { break; };
                    match (&req, ack) {
                        (Request::Begin { id, .. }, Some(ack)) => { pending.insert(*id, ack); }
                        (Request::End { id }, _) => { pending.remove(id); }
                        _ => {}
                    }
                    if protocol::send(&mut output, &req).await.is_err() { break; }
                }
                msg = rx.recv() => {
                    let Some(reply) = msg else { break; };
                    if let Some(ack) = pending.remove(&reply.id) {
                        let _ = ack.send(reply.notice);
                    }
                }
            }
        }
        use tokio::io::AsyncWriteExt;
        let _ = output.shutdown().await;
        let _ = reader.await;
    });
    (
        Client {
            tx,
            next: Rc::new(Cell::new(1)),
        },
        driver,
    )
}

impl Service {
    // Called from inside the runtime before the Linux application sandbox.
    pub fn start(config: &crate::config::Config) -> Result<Self> {
        let mode = config.ident.mode;
        let port = config.ident.local_port;
        #[cfg(target_os = "linux")]
        {
            use std::{
                os::{fd::OwnedFd, unix::net::UnixStream},
                process::{Command, Stdio},
            };
            let helper = std::env::current_exe()?.with_file_name("rustik-ident");
            let (parent, child_socket) = UnixStream::pair()?;
            parent.set_nonblocking(true)?;
            let parent = tokio::net::UnixStream::from_std(parent)?;
            let child = Command::new(helper)
                .env_clear()
                .env(
                    "RUSTIK_IDENT_GATEWAY_PORTS",
                    serde_json::to_string(config.linux.ident_gateway_ports())?,
                )
                .env("RUSTIK_IDENT_PORT", port.to_string())
                .env(
                    "RUSTIK_IDENT_AUTO",
                    if mode == Mode::Auto { "1" } else { "0" },
                )
                .stdin(Stdio::from(OwnedFd::from(child_socket)))
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .context("Starting rustik-ident")?;
            let (client, driver) = drive(parent);
            Ok(Self {
                client,
                driver,
                child,
            })
        }
        #[cfg(windows)]
        {
            let (parent, worker) = tokio::io::duplex(8192);
            tokio::spawn(worker::run(worker, mode, port));
            let (client, driver) = drive(parent);
            Ok(Self { client, driver })
        }
    }

    pub async fn shutdown(self) {
        drop(self.client);
        let _ = timeout(Duration::from_secs(6), self.driver).await;
        #[cfg(target_os = "linux")]
        {
            let mut child = self.child;
            for _ in 0..50 {
                if !matches!(child.try_wait(), Ok(None)) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
    }
}

#[cfg(test)]
pub(crate) fn delayed_first() -> (Client, mpsc::UnboundedReceiver<(u64, &'static str)>) {
    let (tx, mut rx) = mpsc::unbounded_channel::<Envelope>();
    let (events, log) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        let mut delayed = None;
        while let Some((req, reply)) = rx.recv().await {
            let event = match req {
                Request::Begin { id, .. } => {
                    if id == 1 {
                        delayed = reply;
                    } else if let Some(reply) = reply {
                        let _ = reply.send(String::new());
                    }
                    (id, "begin")
                }
                Request::Confirm { id, .. } => (id, "confirm"),
                Request::End { id } => {
                    if id == 1 {
                        drop(delayed.take());
                    }
                    (id, "end")
                }
            };
            let _ = events.send(event);
        }
    });
    (
        Client {
            tx,
            next: Rc::new(Cell::new(1)),
        },
        log,
    )
}
