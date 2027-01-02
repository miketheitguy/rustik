use crate::{
    chat::Chat,
    commands::Action,
    config::{Authentication, Config},
    ident::{Client, Registration},
    login::Login,
    send,
    servers::{Directory, Endpoint},
    style,
    theme::Themes,
    tls,
    wire::{Framer, Message},
};
use anyhow::{Context, Result, bail, ensure};
use std::{
    future::{Future, pending},
    pin::Pin,
    rc::Rc,
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
    time::{Instant, timeout},
};
trait IrcStream: AsyncRead + AsyncWrite + Unpin {}
impl<T: AsyncRead + AsyncWrite + Unpin> IrcStream for T {}

struct Batch {
    data: zeroize::Zeroizing<String>,
    offset: usize,
    pong: bool,
    deadline: Pin<Box<tokio::time::Sleep>>,
}

type Close = Pin<Box<dyn Future<Output = ()>>>;

// Each close has its own two-second budget and all are polled together.
pub async fn finish_closes(sessions: &mut [Session]) {
    std::future::poll_fn(|cx| {
        let mut pending = false;
        for s in sessions.iter_mut() {
            if let Some(job) = &mut s.closing {
                if job.as_mut().poll(cx).is_ready() {
                    s.closing = None;
                } else {
                    pending = true;
                }
            }
        }
        if pending {
            std::task::Poll::Pending
        } else {
            std::task::Poll::Ready(())
        }
    })
    .await
}

struct Connection {
    ident: Option<Registration>,
    ident_notice: String,
    queue: std::collections::VecDeque<Batch>,
    queued: usize,
    stream: Box<dyn IrcStream>,
    transport: String,
    framer: Framer,
    start: Instant,
    last_received: Instant,
    pinged: bool,
}

impl Connection {
    fn enqueue(&mut self, lines: Vec<String>, pong: bool) -> Result<()> {
        if lines.is_empty() {
            return Ok(());
        }
        let data = crate::encode(lines)?;
        ensure!(
            self.queue.len() < 1024 && self.queued + data.len() <= crate::BATCH_LIMIT,
            "IRC output queue full"
        );
        self.queued += data.len();
        self.queue.push_back(Batch {
            data,
            offset: 0,
            pong,
            deadline: Box::pin(tokio::time::sleep(Duration::from_secs(10))),
        });
        Ok(())
    }

    // write() is cancellation safe. Commit progress before yielding and retain
    // the absolute deadline when another session or the terminal wins select.
    async fn flush_one(&mut self) -> Result<bool> {
        let Some(batch) = self.queue.front_mut() else {
            return Ok(false);
        };
        let write = async {
            while batch.offset < batch.data.len() {
                let n = self
                    .stream
                    .write(&batch.data.as_bytes()[batch.offset..])
                    .await?;
                ensure!(n > 0, "IRC stream stopped accepting writes");
                batch.offset += n;
            }
            self.stream.flush().await?;
            Ok::<_, anyhow::Error>(())
        };
        // read_any drops its temporary read future after each poll. Keep the
        // timer and its waker on the batch even when no other event arrives.
        tokio::select! {
            biased;
            _ = &mut batch.deadline => bail!("IRC write timed out"),
            result = write => result?,
        }
        self.queued -= batch.data.len();
        let pong = batch.pong;
        self.queue.pop_front();
        Ok(pong)
    }
}

type Handshake = Pin<Box<dyn Future<Output = Result<(Box<Connection>, Login)>>>>;

enum State {
    Offline,
    Connecting(Handshake),
    Online(Box<Connection>),
}

pub struct Session {
    pub chat: Chat,
    pub menu: Option<crate::ui::networks::Menu>,
    pub themes: Themes,
    setup: crate::cert::Setup,
    profile: Rc<Config>,
    target: Rc<Config>,
    state: State,
    closing: Option<Close>,
    ident: Option<Client>,
}

pub struct ConnectionInfo<'a> {
    pub host: &'a str,
    pub port: u16,
    pub transport: &'a str,
    pub mechanism: Option<&'static str>,
}

fn offer_certificate(chat: &mut Chat, target: &Config) {
    let eligible = target.tls
        && !matches!(target.auth, Authentication::External { .. })
        && chat.login.offers_external();
    if chat.status.offer_setup(eligible) {
        chat.log(0, "·", "SASL EXTERNAL available · /cert setup to create a key pair and certificate · /cert later to dismiss".into(), None);
    }
}

impl Session {
    pub fn connection_info(&self) -> ConnectionInfo<'_> {
        ConnectionInfo {
            host: self.host(),
            port: self.target.port,
            transport: self.status(),
            mechanism: match self.target.auth {
                Authentication::None => None,
                Authentication::Plain(_) => Some("PLAIN"),
                Authentication::External { .. } => Some("EXTERNAL"),
            },
        }
    }

    #[cfg(test)]
    pub fn new(profile: Config, root: Result<std::path::PathBuf>) -> Result<Self> {
        Self::with_client(profile, root, None)
    }

    pub fn with_client(
        profile: Config,
        root: Result<std::path::PathBuf>,
        ident: Option<Client>,
    ) -> Result<Self> {
        Self::offline_session(Rc::new(profile), root, ident)
    }

    pub fn startup(mut self, directory: Result<Directory>) -> Vec<Self> {
        let directory = match directory {
            Ok(d) => d,
            Err(e) => {
                self.chat
                    .info(style::clean(&format!("Autoconnect unavailable · {e:#}")));
                return vec![self];
            }
        };
        if directory.automatic().count() > 16 {
            self.chat
                .info("More than 16 networks enabled · review /networks");
            return vec![self];
        }
        let mut sessions = vec![self];
        for name in directory.automatic() {
            let result = (|| -> Result<()> {
                let target = sessions[0].resolve(name, None, Some(&directory))?;
                if !sessions[0].offline_now() {
                    let next = Self::offline_session(
                        sessions[0].profile.clone(),
                        crate::config::data_dir(),
                        sessions[0].ident.clone(),
                    )?;
                    sessions.push(next);
                }
                let session = sessions.last_mut().context("Missing session")?;
                session.target = target;
                session.start();
                Ok(())
            })();
            if let Err(e) = result {
                sessions[0]
                    .chat
                    .info(style::clean(&format!("Skipped {name} · {e:#}")));
            }
        }
        sessions
    }

    fn offline_session(
        profile: Rc<Config>,
        root: Result<std::path::PathBuf>,
        ident: Option<Client>,
    ) -> Result<Self> {
        let (themes, notices) = Themes::open(root, &profile.theme)?;
        let mut session = Self {
            themes,
            menu: None,
            setup: Default::default(),
            chat: Chat::new(&profile.nick, Login::default()),
            target: profile.clone(),
            profile,
            state: State::Offline,
            closing: None,
            ident,
        };
        for notice in notices {
            session.chat.info(notice);
        }
        Ok(session)
    }

    pub fn offline_now(&self) -> bool {
        matches!(self.state, State::Offline)
    }

    pub fn fork(&self, line: &str) -> Result<Self> {
        let mut next = Self::offline_session(
            self.profile.clone(),
            crate::config::data_dir(),
            self.ident.clone(),
        )?;
        let Action::Connect(address) = next.chat.dispatch_expanded(line)? else {
            bail!("Expected /connect destination");
        };
        next.target = self.destination(address)?;
        next.start();
        Ok(next)
    }

    fn selected_yubikey(&self) -> Result<&crate::vault::Selection> {
        match &self.profile.auth {
            Authentication::External {
                identity: crate::config::Identity::YubiKey(s),
                ..
            } => Ok(s),
            _ => bail!("Select a YubiKey identity and restart Rustik first"),
        }
    }

    fn lock_yubikeys(&self) -> Result<Vec<String>> {
        let mut found = false;
        for auth in std::iter::once(&self.profile.auth).chain(
            self.profile
                .assignments
                .0
                .iter()
                .map(|binding| &binding.auth),
        ) {
            if let Authentication::External {
                identity: crate::config::Identity::YubiKey(slot),
                ..
            } = auth
            {
                slot.lock();
                found = true;
            }
        }
        ensure!(found, "No active YubiKey identities");
        Ok(vec![
            "All YubiKey grace periods cleared · existing connections are unchanged".into(),
        ])
    }

    pub fn fork_yubikey(&self, url: &str) -> Result<Self> {
        let selection = self.selected_yubikey()?;
        ensure!(
            url.starts_with("ircs://"),
            "Use explicit ircs:// URLs to share a certificate"
        );
        let mut target = self.destination(Some((url.into(), None)))?;
        ensure!(target.tls, "YubiKey requires TLS");
        if let Authentication::External { identity, .. } = &target.auth {
            ensure!(
                matches!(identity,crate::config::Identity::YubiKey(slot) if slot.same_identity(selection)),
                "A different certificate is assigned to this endpoint · use /connect"
            );
        }
        if matches!(target.auth, Authentication::None) {
            // Only the selected identity crosses this explicitly requested boundary.
            Rc::make_mut(&mut target).auth = Authentication::External {
                identity: crate::config::Identity::YubiKey(selection.clone()),
                authzid: String::new(),
            };
        }
        let mut next = Self::offline_session(
            self.profile.clone(),
            crate::config::data_dir(),
            self.ident.clone(),
        )?;
        next.target = target;
        next.start();
        Ok(next)
    }

    pub fn host(&self) -> &str {
        &self.target.server
    }

    pub fn status(&self) -> &str {
        match &self.state {
            State::Offline => "offline",
            State::Connecting(_) => "connecting",
            State::Online(c) => &c.transport,
        }
    }

    fn destination(&self, address: Option<(String, Option<u16>)>) -> Result<Rc<Config>> {
        let Some((name, port)) = address else {
            return Ok(self.profile.clone());
        };
        let directory = if !name.contains("://") && port.is_none() {
            Some(Directory::open()?)
        } else {
            None
        };
        self.resolve(&name, port, directory.as_ref())
    }

    fn resolve(
        &self,
        name: &str,
        port: Option<u16>,
        directory: Option<&Directory>,
    ) -> Result<Rc<Config>> {
        let mut directory_name = None;
        let endpoint = if name.contains("://") {
            ensure!(port.is_none(), "Specify the port inside the URL");
            Endpoint::parse(name)?
        } else if let Some(directory) = directory
            && let Some(endpoint) = directory.lookup(name)?
        {
            directory_name = directory.key(name);
            endpoint
        } else {
            let host = name.trim_start_matches('[').trim_end_matches(']');
            tokio_rustls::rustls::pki_types::ServerName::try_from(host)
                .context("Invalid hostname or unknown network")?;
            let default = if host.eq_ignore_ascii_case(&self.profile.server) {
                self.profile.port
            } else {
                6697
            };
            Endpoint {
                host: host.into(),
                port: port.unwrap_or(default),
                tls: true,
                channel: None,
            }
        };
        #[cfg(target_os = "linux")]
        self.profile.linux.check_port(endpoint.port)?;
        if directory.is_some() {
            self.profile
                .assignments
                .check_name(directory_name.unwrap_or(name), &endpoint)?;
        }
        let mut target = self.for_endpoint(endpoint);
        let same = target.tls
            && target.port == self.profile.port
            && target.server.eq_ignore_ascii_case(&self.profile.server);
        let ident = self.profile.ident.for_target(
            if target.tls { "ircs" } else { "irc" },
            &target.server,
            target.port,
            directory_name.map(|key| (key, name)),
            same,
        );
        Rc::make_mut(&mut target).ident = ident;
        Rc::make_mut(&mut target).network = directory_name.map(str::to_owned);
        Ok(target)
    }

    fn for_endpoint(&self, endpoint: Endpoint) -> Rc<Config> {
        let Endpoint {
            host,
            port,
            tls,
            channel,
        } = endpoint;
        // Only an explicit certificate binding can enable auth on another TLS endpoint.
        let mut target = if tls
            && host.eq_ignore_ascii_case(&self.profile.server)
            && port == self.profile.port
        {
            self.profile.clone()
        } else {
            Rc::new(Config {
                assignments: Default::default(),
                service_aliases: self.profile.service_aliases.clone(),
                network: None,
                #[cfg(target_os = "linux")]
                linux: Default::default(),
                ident: self.profile.ident.for_target(
                    if tls { "ircs" } else { "irc" },
                    &host,
                    port,
                    None,
                    false,
                ),
                auth: if tls {
                    self.profile
                        .assignments
                        .lookup(&host, port)
                        .cloned()
                        .unwrap_or(Authentication::None)
                } else {
                    Authentication::None
                },
                server: host,
                theme: self.profile.theme.clone(),
                port,
                tls,
                nick: self.profile.nick.clone(),
                alt_nick: self.profile.alt_nick.clone(),
                user: "rustik".into(),
                real_name: "rustik".into(),
                join: vec![],
                #[cfg(all(test, windows))]
                test_root: None,
                #[cfg(target_os = "linux")]
                server_roots: self.profile.server_roots.clone(),
                use_server_password: false,
            })
        };
        if let Some(channel) = channel
            && !target.join.contains(&channel)
        {
            Rc::make_mut(&mut target).join.push(channel);
        }
        target
    }

    fn start(&mut self) {
        self.chat.services = self.target.service_aliases.resolve(&self.target);
        self.chat.status.sasl_failed = false;
        self.chat.status.disconnect_reason = None;
        self.chat.status.pongs_sent = 0;
        let config = self.target.clone();
        let client = self.ident.clone();
        self.chat.nick.clone_from(&config.nick);
        self.state = State::Connecting(Box::pin(async move {
            let (login, mut lines) = config.registration()?;
            let locked = crate::vault::prepare(&config).await?;
            let (tcp, ident, ident_notice) =
                timeout(Duration::from_secs(20), dial(&config, client.as_ref()))
                    .await
                    .context("Connection timed out")??;
            let (mut stream, transport): (Box<dyn IrcStream>, String) = if config.tls {
                let (stream, transport) = tls::connect(&config, tcp, locked).await?;
                (Box::new(stream), transport)
            } else {
                (Box::new(tcp), "PLAINTEXT".into())
            };
            send(&mut stream, std::mem::take(&mut *lines)).await?;
            let start = Instant::now();
            Ok((
                Box::new(Connection {
                    ident,
                    queue: Default::default(),
                    queued: 0,
                    ident_notice,
                    stream,
                    transport,
                    framer: Framer::default(),
                    start,
                    last_received: start,
                    pinged: false,
                }),
                login,
            ))
        }));
    }

    fn offline(&mut self) {
        self.chat.reset_connection();
        self.state = State::Offline;
    }

    pub fn failed(&mut self, error: anyhow::Error) {
        self.offline();
        let reason = style::clean(&format!("{error:#}"));
        let message = format!("Disconnected · {reason} · /reconnect to retry");
        self.chat.status.disconnect_reason = Some(reason);
        if self.chat.active != 0 {
            self.chat
                .log(self.chat.active, "error", message.clone(), None);
        }
        self.chat.log(0, "error", message, None);
    }

    fn close(&mut self, quit: String) {
        if let State::Online(mut c) = std::mem::replace(&mut self.state, State::Offline) {
            c.ident.take();
            let deadline = Instant::now() + Duration::from_secs(2);
            self.closing = Some(Box::pin(async move {
                let _ = tokio::time::timeout_at(deadline, async {
                    while !c.queue.is_empty() {
                        c.flush_one().await?;
                    }
                    send(&mut c.stream, vec![quit]).await?;
                    c.stream.shutdown().await?;
                    Ok::<_, anyhow::Error>(())
                })
                .await;
            }));
        }
        self.offline();
    }

    fn settings_result(&mut self, result: Result<Vec<String>>) {
        match result {
            Ok(rows) => {
                for row in rows {
                    self.chat.info(style::clean(&row));
                }
            }
            Err(e) => self.chat.info(style::clean(&format!("Settings · {e:#}"))),
        }
    }

    pub async fn poll_certificate(&mut self, editor: &mut crate::config::Editor) -> bool {
        if let Some(result) = editor.poll_certificate(&mut self.setup).await {
            self.settings_result(result);
            return true;
        }
        false
    }

    pub fn certificate_busy(&self) -> bool {
        self.setup.busy()
    }

    // Returns true only when the user asked to exit the terminal.
    #[cfg(test)]
    async fn command(&mut self, line: &str, editor: &mut crate::config::Editor) -> bool {
        self.execute(line, editor, !self.certificate_busy())
    }
    pub fn execute(
        &mut self,
        line: &str,
        editor: &mut crate::config::Editor,
        can_quit: bool,
    ) -> bool {
        match self.chat.dispatch_expanded(line) {
            Err(error) => self.chat.info(error.to_string()),
            Ok(Action::Settings(op, args)) => {
                let result = if op == "CERT" && args.trim().eq_ignore_ascii_case("yubikey lock") {
                    self.lock_yubikeys()
                } else if op == "CERT" {
                    let result =
                        editor.certificate(&args, &mut self.setup, &self.target, &mut self.themes);
                    if result.is_ok()
                        && args.split_whitespace().next().is_some_and(|word| {
                            matches!(
                                word.to_ascii_lowercase().as_str(),
                                "setup" | "later" | "use" | "select" | "create"
                            )
                        })
                    {
                        self.chat.status.external_hint = false;
                    }
                    result
                } else {
                    editor.command(&op, &args, &mut self.themes)
                };
                self.settings_result(result);
            }
            Ok(Action::Theme(args)) => match self.themes.command(&args) {
                Ok(rows) => {
                    for row in rows {
                        self.chat.info(row);
                    }
                }
                Err(e) => self.chat.info(style::clean(&format!("{e:#}"))),
            },
            Ok(Action::Networks) => match Directory::open() {
                Ok(dir) => self.menu = Some(crate::ui::networks::Menu::new(dir)),
                Err(e) => self.chat.info(style::clean(&format!("{e:#}"))),
            },
            Ok(Action::Servers(args)) => match Directory::open().and_then(|d| d.command(&args)) {
                Ok(rows) => {
                    for row in rows {
                        self.chat.info(row);
                    }
                }
                Err(error) => self.chat.info(format!("{error:#}")),
            },
            Ok(Action::Quit(_)) if !can_quit => {
                self.chat
                    .info("Wait for certificate setup to finish in all sessions before quitting");
            }
            Ok(Action::Quit(quit)) => {
                self.close(quit);
                return true;
            }
            Ok(Action::Disconnect(quit)) => {
                self.close(quit);
                self.chat.status.disconnect_reason = Some("Disconnected by request".into());
                self.chat
                    .info("Disconnected · /connect or /reconnect to return");
            }
            Ok(Action::Reconnect) => {
                self.close("QUIT :Reconnecting".into());
                self.start();
            }
            Ok(Action::Connect(address)) => {
                if !matches!(self.state, State::Offline) {
                    self.chat
                        .info("Use /disconnect first, or /reconnect to restart this connection");
                    return false;
                }
                let target = match self.destination(address) {
                    Ok(target) => target,
                    Err(error) => {
                        self.chat.info(format!("{error:#}"));
                        return false;
                    }
                };
                if !target.server.eq_ignore_ascii_case(self.host())
                    || target.port != self.target.port
                    || target.tls != self.target.tls
                {
                    self.chat = Chat::new(&target.nick, Login::default());
                }
                self.target = target;
                self.start();
            }
            Ok(Action::Send(lines)) if !lines.is_empty() => {
                if !self.target.tls
                    && lines.iter().any(|line| {
                        Message::parse(line).is_some_and(|m| {
                            matches!(m.command.as_str(), "PASS" | "OPER" | "AUTHENTICATE")
                        })
                    })
                {
                    self.chat.info("Authentication commands require TLS");
                    return false;
                }
                if let State::Online(c) = &mut self.state {
                    if let Err(error) = c.enqueue(lines, false) {
                        self.chat.info(error.to_string());
                    } else if let Some(batch) = c.queue.back() {
                        self.chat.admitted(line, &batch.data);
                    }
                } else {
                    self.chat.info("No active connection · use /connect");
                }
            }
            Ok(Action::Send(_)) => {}
        }
        false
    }

    pub async fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        if let Some(close) = &mut self.closing {
            close.await;
            self.closing = None;
            return Ok(0);
        }
        match &mut self.state {
            State::Offline => pending().await,
            State::Connecting(handshake) => {
                let (c, login) = handshake.await?;
                self.chat.login = login;
                if !c.ident_notice.is_empty() {
                    self.chat.info(c.ident_notice.clone());
                }
                self.chat.info(format!("Connected over {}", c.transport));
                self.state = State::Online(c);
                Ok(0)
            }
            State::Online(c) => {
                // Apply backpressure only to the session whose writer is busy.
                if !c.queue.is_empty() {
                    if c.flush_one().await? {
                        self.chat.status.pongs_sent = self.chat.status.pongs_sent.saturating_add(1);
                    }
                    return Ok(0);
                }
                let n = c.stream.read(buf).await.context("Reading IRC connection")?;
                ensure!(
                    n > 0,
                    "Server closed the connection without providing a reason"
                );
                c.last_received = Instant::now();
                c.pinged = false;
                Ok(n)
            }
        }
    }

    pub async fn receive(&mut self, data: &[u8]) -> Result<()> {
        let State::Online(c) = &mut self.state else {
            return Ok(());
        };
        for &byte in data {
            let Some(frame) = c.framer.push(byte) else {
                continue;
            };
            let Ok(line) = frame else {
                self.chat.info("Dropped an IRC message with invalid UTF-8");
                continue;
            };
            let Some(m) = Message::parse(&line) else {
                continue;
            };
            if m.command == "ERROR" {
                let reason = style::clean(&m.params.join(" "));
                ensure!(
                    !reason.trim().is_empty(),
                    "Server sent ERROR without a reason"
                );
                bail!("Server error: {reason}");
            }
            let ready = self.chat.login.ready;
            let mut replies = self.chat.receive(&m)?;
            if matches!(m.command.as_str(), "001" | "CAP") {
                offer_certificate(&mut self.chat, &self.target);
            }
            if !ready && self.chat.login.ready {
                c.ident.take();
                // 001 can precede 005. One channel per request works even
                // when a limit will only be advertised after registration.
                replies.extend(join_requests(
                    &self.target.join,
                    &self.chat.rejoin_targets(),
                    &self.chat.features,
                ));
            }
            c.enqueue(replies, m.command == "PING")?;
        }
        Ok(())
    }

    pub async fn tick(&mut self) -> Result<()> {
        let State::Online(c) = &mut self.state else {
            return Ok(());
        };
        let idle = c.last_received.elapsed();
        ensure!(
            self.chat.login.ready || c.start.elapsed() < Duration::from_secs(120),
            "Registration timed out"
        );
        ensure!(
            idle < Duration::from_secs(240),
            "IRC timeout after {} seconds without server traffic",
            idle.as_secs()
        );
        if self.chat.login.ready && !c.pinged && idle > Duration::from_secs(120) {
            let ping = format!("PING :rustik-{}", c.start.elapsed().as_secs());
            c.enqueue(vec![ping], false)?;
            c.pinged = true;
        }
        Ok(())
    }
}

async fn dial(
    config: &Config,
    client: Option<&Client>,
) -> Result<(TcpStream, Option<Registration>, String)> {
    let address = (config.server.as_str(), config.port);
    let (Some(user), Some(client)) = (&config.ident.user, client) else {
        return Ok((
            TcpStream::connect(address)
                .await
                .context("Could not connect to IRC server")?,
            None,
            String::new(),
        ));
    };
    let mut last = None;
    for peer in tokio::net::lookup_host(address).await? {
        let (handle, notice) = client.begin(peer, user.clone(), &config.ident).await;
        match TcpStream::connect(peer).await {
            Ok(stream) => {
                ensure!(
                    stream.peer_addr()? == peer,
                    "Peer address changed during connect"
                );
                handle.confirm(stream.local_addr()?);
                return Ok((stream, Some(handle), notice));
            }
            Err(e) => last = Some(e),
        }
    }
    Err(last
        .unwrap_or_else(|| std::io::Error::other("No IRC addresses"))
        .into())
}

// RFC 2811 assigns a five-character identifier when !!short is
// created. A reconnect must address that channel, not create a new one.
fn join_requests(
    configured: &[String],
    rejoin: &[String],
    features: &crate::features::Features,
) -> Vec<String> {
    let mut requests = Vec::new();
    for name in configured.iter().flat_map(|s| s.split(',')) {
        if rejoin.iter().any(|actual| {
            if features.same(name, actual) {
                return true;
            }
            let Some(short) = name.strip_prefix("!!").or_else(|| name.strip_prefix('!')) else {
                return false;
            };
            actual
                .strip_prefix('!')
                .and_then(|s| s.split_at_checked(5))
                .is_some_and(|(id, rest)| {
                    id.bytes()
                        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
                        && features.same(short, rest)
                })
        }) {
            continue;
        }
        requests.push(format!("JOIN {name}"));
    }
    requests.extend(rejoin.iter().map(|s| format!("JOIN {s}")));
    requests
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn startup_only_uses_enabled_networks() -> Result<()> {
        let new = || {
            Session::new(
                crate::config::test_profile(
                    r#"{"Server":"saved.invalid","UseServerPassword":true,"Nick":"Tester"}"#,
                ),
                Err(anyhow::anyhow!("test")),
            )
        };
        let directory = || {
            Directory::parse(std::path::Path::new("unused"),r#"{"Manual":["ircs://saved.invalid"],"Other":["irc://plain.invalid","ircs://other.invalid"]}"#.into())
        };
        let manual = new()?.startup(directory());
        assert_eq!(manual.len(), 1);
        assert!(manual[0].offline_now());
        assert!(new()?.startup(Err(anyhow::anyhow!("bad directory")))[0].offline_now());
        let mut dir = directory()?;
        dir.toggle("Other")?;
        let sessions = new()?.startup(Ok(dir));
        assert_eq!(sessions.len(), 1);
        assert_eq!(sessions[0].status(), "connecting");
        assert_eq!(sessions[0].host(), "other.invalid");
        assert!(sessions[0].target.tls && !sessions[0].target.use_server_password);
        assert_eq!(sessions[0].target.network.as_deref(), Some("Other"));
        Ok(())
    }

    fn online(capacity: usize) -> Result<(Session, tokio::io::DuplexStream)> {
        let mut s = Session::new(
            crate::config::test_profile(r#"{"Server":"localhost","Nick":"Tester"}"#),
            Err(anyhow::anyhow!("test")),
        )?;
        let (client, server) = tokio::io::duplex(capacity);
        let now = Instant::now();
        s.state = State::Online(Box::new(Connection {
            ident: None,
            ident_notice: String::new(),
            queue: Default::default(),
            queued: 0,
            stream: Box::new(client),
            transport: "TLS".into(),
            framer: Framer::default(),
            start: now,
            last_received: now,
            pinged: false,
        }));
        Ok((s, server))
    }

    #[tokio::test(start_paused = true)]
    async fn slow_writer_isolated_and_shutdown_has_one_deadline() -> Result<()> {
        let (mut slow, mut peer) = online(1)?;
        let (mut fast, mut reader) = online(64)?;
        slow.receive(b"PING :slow\r\n").await?;
        fast.receive(b"PING :fast\r\n").await?;
        let mut sessions = [slow, fast];
        let mut buf = [0; 12];
        let (id, result) = crate::read_any(&mut sessions, 0, &mut buf).await;
        assert_eq!((id, result?), (1, 0));
        reader.read_exact(&mut buf).await?;
        assert_eq!(&buf, b"PONG :fast\r\n");
        assert_eq!(sessions[0].chat.status.pongs_sent, 0);
        let mut data = [0; 12];
        let (written, received) =
            tokio::join!(sessions[0].read(&mut buf), peer.read_exact(&mut data));
        written?;
        received?;
        assert_eq!(&data, b"PONG :slow\r\n");
        assert_eq!(sessions[0].chat.status.pongs_sent, 1);
        for session in &mut sessions {
            session.close(format!("QUIT :{}", "x".repeat(100)));
        }
        let start = Instant::now();
        finish_closes(&mut sessions).await;
        assert_eq!(start.elapsed(), Duration::from_secs(2));
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_write_wakes_the_shared_poller_without_ui_ticks() -> Result<()> {
        let (mut s, _peer) = online(1)?;
        s.receive(b"PING :slow\r\n").await?;
        let mut buf = [0; 64];
        let start = Instant::now();
        let (_, result) = tokio::time::timeout(
            Duration::from_secs(11),
            crate::read_any(std::slice::from_mut(&mut s), 0, &mut buf),
        )
        .await?;
        assert_eq!(result.unwrap_err().to_string(), "IRC write timed out");
        assert_eq!(start.elapsed(), Duration::from_secs(10));
        assert_eq!(s.chat.status.pongs_sent, 0);
        Ok(())
    }

    #[tokio::test]
    async fn interrupted_rejoin_keeps_intent_until_part() -> Result<()> {
        let (mut s, _peer) = online(1024)?;
        s.receive(b":irc 001 Tester :hi\r\n:irc 005 Tester CHANTYPES=#~ :supported\r\n:Tester JOIN !ABCDEroom\r\n:Tester JOIN #manual\r\n:Tester JOIN ~custom\r\n")
            .await?;
        for _ in 0..2 {
            s.offline();
            let (other, _peer) = online(1024)?;
            s.state = other.state;
            Rc::make_mut(&mut s.target).join = vec!["!!room".into()];
            s.receive(b":irc 001 Tester :hi\r\n").await?;
            let State::Online(c) = &s.state else { panic!() };
            assert_eq!(
                c.queue[0].data.as_str(),
                "JOIN !ABCDEroom\r\nJOIN #manual\r\nJOIN ~custom\r\n"
            );
            // Rejoin confirmation can arrive before a fresh 005.
            s.receive(b":Tester JOIN ~custom\r\n").await?;
        }
        s.receive(b":Tester JOIN #manual\r\n:Tester PART #manual\r\n")
            .await?;
        assert_eq!(s.chat.rejoin_targets(), ["!ABCDEroom", "~custom"]);
        Ok(())
    }

    #[tokio::test]
    async fn enrollment_guard_applies_to_raw_quit_too() -> Result<()> {
        let (mut s, _peer) = online(128)?;
        let mut editor = crate::config::Editor::file(std::path::Path::new("test.json"), "{}")?;
        for line in ["/quit", "/raw QUIT :bye"] {
            assert!(!s.execute(line, &mut editor, false));
            assert!(!s.offline_now());
        }
        assert!(s.execute("/quit", &mut editor, true));
        Ok(())
    }

    #[tokio::test]
    async fn failed_batches_never_echo_or_open_partial_conversations() -> Result<()> {
        let (mut s, _peer) = online(128)?;
        let mut editor = crate::config::Editor::file(std::path::Path::new("test.json"), "{}")?;
        s.chat.login.ready = true;
        for i in 0..254 {
            s.chat.open(&format!("u{i}"))?;
        }
        s.command("/msg Alice,Bob unsent", &mut editor).await;
        assert!(s.chat.index("Alice").is_none());
        let State::Online(c) = &mut s.state else {
            panic!()
        };
        assert!(c.queue.is_empty());
        c.queued = crate::BATCH_LIMIT;
        s.command("/msg Alice rejected", &mut editor).await;
        assert!(s.chat.index("Alice").is_none());
        let State::Online(c) = &mut s.state else {
            panic!()
        };
        c.queued = 0;
        s.command("/msg Alice admitted", &mut editor).await;
        assert_eq!(s.chat.buffers[255].log.back().unwrap().body, "admitted");
        Ok(())
    }

    #[tokio::test]
    async fn buffer_capacity_preserves_keepalive_and_known_chats() -> Result<()> {
        let (mut s, mut peer) = online(128)?;
        for i in 0..255 {
            s.chat.open(&format!("u{i}"))?;
        }
        s.receive(
            b":new!a@b PRIVMSG Tester :unknown\r\n:u0!a@b PRIVMSG Tester :known\r\nPING :ok\r\n",
        )
        .await?;
        assert_eq!(s.chat.buffers.len(), 256);
        assert_eq!(s.chat.buffers[1].log.back().unwrap().body, "known");
        s.read(&mut [0; 1]).await?;
        let mut buf = [0; 10];
        peer.read_exact(&mut buf).await?;
        assert_eq!(&buf, b"PONG :ok\r\n");
        Ok(())
    }

    #[tokio::test]
    async fn pongs_and_disconnect_details_survive_a_busy_channel() -> Result<()> {
        let (mut s, mut server) = online(1024)?;
        s.receive(
            b"PING :before registration\r\n:irc 001 Tester :welcome\r\n:Tester JOIN #lab\r\n",
        )
        .await?;
        s.chat.status.open = true;
        s.receive(b":irc PI").await?;
        s.receive(b"NG :after registration\r\nPING :\r\n").await?;
        assert_eq!(s.chat.status.pongs_sent, 0);
        for _ in 0..3 {
            s.read(&mut [0; 1]).await?;
        }
        let expected = b"PONG :before registration\r\nPONG :after registration\r\nPONG :\r\n";
        let mut received = [0; 128];
        timeout(
            Duration::from_secs(1),
            server.read_exact(&mut received[..expected.len()]),
        )
        .await??;
        assert_eq!(&received[..expected.len()], expected);
        let failure = s
            .receive(b"ERROR :Closing Link: Ping timeout\r\n")
            .await
            .unwrap_err();
        s.failed(failure);
        assert!(s.chat.status.open && s.offline_now());
        assert_eq!(s.chat.status.pongs_sent, 3);
        assert!(
            s.chat
                .status
                .disconnect_reason
                .as_deref()
                .unwrap()
                .contains("Ping timeout")
        );
        for buffer in &s.chat.buffers {
            assert!(buffer.log.back().unwrap().body.contains("Ping timeout"));
        }
        s.start();
        assert_eq!(s.chat.status.pongs_sent, 0);
        assert!(s.chat.status.disconnect_reason.is_none());
        Ok(())
    }

    #[test]
    fn reconnect_uses_assigned_safe_channel_name() {
        let f = crate::features::Features::default();
        let config = ["!!room,#a".into(), "!old".into()];
        assert_eq!(
            join_requests(&config, &[], &f),
            ["JOIN !!room", "JOIN #a", "JOIN !old"]
        );
        assert_eq!(
            join_requests(
                &config,
                &["!AB0CDRoom".into(), "#A".into(), "!ABCDEold".into()],
                &f
            ),
            ["JOIN !AB0CDRoom", "JOIN #A", "JOIN !ABCDEold"]
        );
    }

    #[test]
    fn assignments_are_bound_to_tls_host_port_and_slot() -> Result<()> {
        use crate::config::Identity;
        let row = |host: &str, id: &str| {
            serde_json::json!({
                "Endpoint":host,"ClientCertProvider":format!("YUBIKEY:{}",id.repeat(64)),"ClientCertThumbprint":id.repeat(128)
            })
        };
        let cfg=crate::config::test_profile(&serde_json::json!({
            "Server":"one.invalid","Nick":"Tester","UseServerPassword":true,"Join":["#test"],
            "CertificateAssignments":[row("ircs://one.invalid","1"),row("ircs://two.invalid:7001","2"),
                 row("ircs://[2001:db8::1]","1")]
        }).to_string());
        let s = Session::new(cfg, Err(anyhow::anyhow!("test")))?;
        let assigned = s.for_endpoint(Endpoint::parse("ircs://TWO.invalid:7001")?);
        assert!(
            matches!(&assigned.auth,Authentication::External{identity:Identity::YubiKey(slot),authzid} if slot.provider()==format!("YUBIKEY:{}","2".repeat(64))&&authzid.is_empty())
        );
        assert!(!assigned.use_server_password && assigned.join.is_empty());
        assert!(
            matches!(&s.for_endpoint(Endpoint::parse("ircs://[2001:db8:0::1]")?).auth,
            Authentication::External{identity:Identity::YubiKey(slot),..} if slot.same_identity(s.selected_yubikey()?))
        );
        for url in [
            "irc://two.invalid:7001",
            "ircs://two.invalid",
            "ircs://two.invalid.evil:7001",
            "ircs://else.invalid",
        ] {
            assert!(matches!(
                s.for_endpoint(Endpoint::parse(url)?).auth,
                Authentication::None
            ));
        }
        assert!(s.fork_yubikey("ircs://two.invalid:7001").is_err());
        s.lock_yubikeys()?;
        Ok(())
    }

    #[test]
    fn additional_yubikey_destinations_are_explicit_and_tls_only() -> Result<()> {
        let profile=crate::config::test_profile(&serde_json::json!({
            "Server":"irc.example.org","Nick":"Tester","Join":["#private"],"Sasl":"EXTERNAL","SaslAuthzid":"private",
            "ClientCertProvider":format!("YUBIKEY:{}","a".repeat(64)), "ClientCertThumbprint":"b".repeat(128),
            "UseServerPassword":true
        }).to_string());
        let session = Session::new(profile, Err(anyhow::anyhow!("test")))?;
        assert!(session.fork_yubikey("irc://elsewhere.org").is_err());
        assert!(session.fork_yubikey("Libera").is_err());
        let url = "ircs://elsewhere.org";
        assert!(matches!(
            session.for_endpoint(Endpoint::parse(url)?).auth,
            Authentication::None
        ));
        let other = session.fork_yubikey(url)?;
        assert!(other.target.join.is_empty() && !other.target.use_server_password);
        assert!(
            matches!(&other.target.auth,Authentication::External{identity:crate::config::Identity::YubiKey(_),authzid} if authzid.is_empty())
        );
        Ok(())
    }

    #[test]
    fn directory_aliases_and_bare_hosts_resolve_consistently() -> Result<()> {
        let directory = Directory::parse(
            std::path::Path::new("unused"),
            r#"{"Libera.Chat":["ircs://irc.libera.chat"]}"#.into(),
        )?;
        for (overrides, short, full) in [
            (r#"{"Libera.Chat":"canonical"}"#, "canonical", "canonical"),
            (r#"{"Libera":"legacy"}"#, "legacy", "default"),
            (
                r#"{"Libera":"legacy","Libera.Chat":"canonical"}"#,
                "canonical",
                "canonical",
            ),
            (
                r#"{"Libera.Chat":"canonical","ircs://irc.libera.chat:6697":"url"}"#,
                "url",
                "url",
            ),
        ] {
            let profile = crate::config::test_profile(&format!(
                r#"{{
                "Server":"irc.libera.chat","Nick":"n","IdentEnabled":true,
                "IdentUser":"default","IdentUsers":{overrides}
            }}"#
            ));
            let session = Session::new(profile, Err(anyhow::anyhow!("test")))?;
            for (name, expected) in [("LiBeRa", short), ("LIBERA.CHAT", full)] {
                let target = session.resolve(name, None, Some(&directory))?;
                assert_eq!(target.ident.user.as_deref(), Some(expected));
                assert_eq!(target.network.as_deref(), Some("Libera.Chat"));
            }
            assert!(
                session
                    .resolve("other.invalid", None, Some(&directory))?
                    .ident
                    .user
                    .is_none()
            );
        }
        let profile =
            crate::config::test_profile(r#"{"Server":"chat.invalid","Port":7001,"Nick":"n"}"#);
        let session = Session::new(profile, Err(anyhow::anyhow!("test")))?;
        for (name, expected) in [("CHAT.invalid", 7001), ("other.invalid", 6697)] {
            assert_eq!(
                session.resolve(name, None, Some(&directory))?.port,
                expected
            );
        }
        assert_eq!(
            session.resolve("ircs://chat.invalid", None, None)?.port,
            6697
        );
        assert_eq!(
            session.resolve("chat.invalid", Some(7002), None)?.port,
            7002
        );
        Ok(())
    }

    #[test]
    fn credentials_and_autojoin_are_scoped_to_the_tls_endpoint() {
        let profile = crate::config::test_profile(
            &serde_json::json!({"Server":"irc.example.org","Port":7001,"Nick":"Tester","Join":["#private"],"Sasl":"PLAIN","SaslAccount":"account","UseServerPassword":true}).to_string(),
        );
        #[cfg(target_os = "linux")]
        let profile = crate::config::Config {
            server_roots: Some(crate::linux::trust::load().unwrap()),
            ..profile
        };
        let session = Session::new(profile, Err(anyhow::anyhow!("test"))).unwrap();
        let selected =
            session.for_endpoint(Endpoint::parse("ircs://IRC.EXAMPLE.ORG:7001/café").unwrap());
        assert!(selected.use_server_password && selected.tls);
        assert_eq!(selected.join, ["#private", "#café"]);
        assert_eq!(session.profile.join, ["#private"]);
        for url in [
            "ircs://elsewhere.org:7001",
            "ircs://irc.example.org",
            "irc://irc.example.org:7001",
        ] {
            let selected = session.for_endpoint(Endpoint::parse(url).unwrap());
            assert!(selected.join.is_empty());
            #[cfg(target_os = "linux")]
            assert!(std::sync::Arc::ptr_eq(
                selected.server_roots.as_ref().unwrap(),
                session.profile.server_roots.as_ref().unwrap(),
            ));
            assert!(!selected.use_server_password && matches!(selected.auth, Authentication::None));
            let (_, lines) = selected.registration().unwrap();
            assert_eq!(
                lines.as_slice(),
                ["CAP LS 302", "NICK Tester", "USER rustik 0 * :rustik"]
            );
        }
    }

    #[tokio::test]
    async fn setup_is_local_once_per_tls_login_and_dismissible() -> Result<()> {
        let profile = crate::config::test_profile(r#"{"Server":"localhost","Nick":"Tester"}"#);
        let mut s = Session::new(profile, Err(anyhow::anyhow!("test")))?;
        let mut editor = crate::config::Editor::file(std::path::Path::new("test.json"), "{}")?;
        let welcome = Message::parse(":s 001 Tester :welcome").unwrap();
        let new = Message::parse("CAP Tester NEW :sasl=PLAIN,EXTERNAL").unwrap();
        s.chat.receive(&welcome)?;
        offer_certificate(&mut s.chat, &s.target);
        assert!(!s.chat.status.external_hint);
        s.chat.receive(&new)?;
        let plain = s.for_endpoint(Endpoint::parse("irc://localhost")?);
        offer_certificate(&mut s.chat, &plain);
        assert!(!s.chat.status.external_hint);
        let external = crate::config::test_profile(
            r#"{"Server":"localhost","Nick":"Tester","Sasl":"EXTERNAL","ClientCertThumbprint":"abababababababababababababababababababababababababababababababab"}"#,
        );
        offer_certificate(&mut s.chat, &external);
        assert!(!s.chat.status.external_hint);
        offer_certificate(&mut s.chat, &s.target);
        assert!(s.chat.status.external_hint);
        assert!(!s.command("/cert later", &mut editor).await);
        assert!(!s.chat.status.external_hint);
        s.chat.receive(&new)?;
        offer_certificate(&mut s.chat, &s.target);
        assert!(!s.chat.status.external_hint);
        assert_eq!(
            s.chat.buffers[0]
                .log
                .iter()
                .filter(|row| row.body.contains("key pair"))
                .count(),
            1
        );
        s.chat.reset_connection();
        s.chat.receive(&new)?;
        s.chat.receive(&welcome)?;
        offer_certificate(&mut s.chat, &s.target);
        assert!(s.chat.status.external_hint);
        s.chat
            .receive(&Message::parse("CAP Tester DEL :sasl").unwrap())?;
        offer_certificate(&mut s.chat, &s.target);
        assert!(!s.chat.status.external_hint);
        Ok(())
    }

    #[tokio::test]
    async fn disconnect_keeps_drafts_and_forgets_negotiated_state() {
        let mut s = Session::new(
            crate::config::test_profile(r#"{"Server":"localhost","Nick":"Tester"}"#),
            Err(anyhow::anyhow!("test")),
        )
        .unwrap();
        s.chat.login.ready = true;
        s.chat.login.enabled.insert("echo-message".into());
        s.chat.features.update(&["NETWORK=Test"]);
        s.chat
            .receive(&Message::parse(":Tester JOIN #manual").unwrap())
            .unwrap();
        s.chat.current_mut().draft = "draft 🌐".into();
        let mut editor =
            crate::config::Editor::file(std::path::Path::new("test.json"), "{}").unwrap();
        assert!(!s.command("/disconnect", &mut editor).await);
        assert_eq!(s.status(), "offline");
        assert!(!s.chat.login.ready && s.chat.login.enabled.is_empty());
        assert!(s.chat.features.tokens.is_empty() && s.chat.current().users.is_empty());
        assert_eq!(s.chat.current().draft, "draft 🌐");
        assert_eq!(s.chat.rejoin_targets(), ["#manual"]);
        assert!(!s.command("/reconnect", &mut editor).await);
        assert_eq!(s.status(), "connecting");
        assert!(s.command("/quit", &mut editor).await);
        assert_eq!(s.status(), "offline");
    }
}
