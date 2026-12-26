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
    wire::{Framer, Message, validate},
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

struct Connection {
    ident: Option<Registration>,
    ident_notice: String,
    stream: Box<dyn IrcStream>,
    transport: String,
    framer: Framer,
    start: Instant,
    last_received: Instant,
    pinged: bool,
}

type Handshake = Pin<Box<dyn Future<Output = Result<(Box<Connection>, Login)>>>>;

enum State {
    Offline,
    Connecting(Handshake),
    Online(Box<Connection>),
}

pub struct Session {
    pub chat: Chat,
    pub themes: Themes,
    profile: Rc<Config>,
    target: Rc<Config>,
    state: State,
    rejoin: Vec<String>,
    ident: Option<Client>,
}

pub struct ConnectionInfo<'a> {
    pub host: &'a str,
    pub port: u16,
    pub transport: &'a str,
    pub mechanism: Option<&'static str>,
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
        let mut session = Self::offline_session(Rc::new(profile), root, ident)?;
        session.start();
        Ok(session)
    }

    fn offline_session(
        profile: Rc<Config>,
        root: Result<std::path::PathBuf>,
        ident: Option<Client>,
    ) -> Result<Self> {
        let (themes, notices) = Themes::open(root, &profile.theme)?;
        let mut session = Self {
            themes,
            chat: Chat::new(&profile.nick, Login::default()),
            target: profile.clone(),
            profile,
            state: State::Offline,
            rejoin: vec![],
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
        let Action::Connect(address) = next.chat.dispatch(line)? else {
            bail!("Expected /connect destination");
        };
        next.target = self.destination(address)?;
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
        let mut network = None;
        let endpoint = if name.contains("://") {
            ensure!(port.is_none(), "Specify the port inside the URL");
            Endpoint::parse(&name)?
        } else if port.is_none()
            && let Some(endpoint) = Directory::open()?.lookup(&name)?
        {
            network = Some(name.as_str());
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
        let mut target = self.for_endpoint(endpoint);
        let same = target.tls
            && target.port == self.profile.port
            && target.server.eq_ignore_ascii_case(&self.profile.server);
        let ident = self.profile.ident.for_target(
            if target.tls { "ircs" } else { "irc" },
            &target.server,
            target.port,
            network,
            same,
        );
        Rc::make_mut(&mut target).ident = ident;
        Ok(target)
    }

    fn for_endpoint(&self, endpoint: Endpoint) -> Rc<Config> {
        let Endpoint {
            host,
            port,
            tls,
            channel,
        } = endpoint;
        // Credentials and private trust roots belong only to the configured TLS endpoint.
        let mut target = if tls
            && host.eq_ignore_ascii_case(&self.profile.server)
            && port == self.profile.port
        {
            self.profile.clone()
        } else {
            Rc::new(Config {
                #[cfg(target_os = "linux")]
                linux: Default::default(),
                ident: self.profile.ident.for_target(
                    if tls { "ircs" } else { "irc" },
                    &host,
                    port,
                    None,
                    false,
                ),
                server: host,
                theme: self.profile.theme.clone(),
                port,
                tls,
                nick: self.profile.nick.clone(),
                user: "rustik".into(),
                real_name: "rustik".into(),
                join: vec![],
                auth: Authentication::None,
                ca_file: None,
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
        self.chat.status.sasl_failed = false;
        let config = self.target.clone();
        let client = self.ident.clone();
        self.chat.nick.clone_from(&config.nick);
        self.state = State::Connecting(Box::pin(async move {
            let (login, mut lines) = config.registration()?;
            let (tcp, ident, ident_notice) =
                timeout(Duration::from_secs(20), dial(&config, client.as_ref()))
                    .await
                    .context("Connection timed out")??;
            let (mut stream, transport): (Box<dyn IrcStream>, String) = if config.tls {
                let (stream, transport) = tls::connect(&config, tcp).await?;
                (Box::new(stream), transport)
            } else {
                (Box::new(tcp), "PLAINTEXT".into())
            };
            send(&mut stream, std::mem::take(&mut *lines)).await?;
            let start = Instant::now();
            Ok((
                Box::new(Connection {
                    ident,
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
        if self.chat.login.ready {
            self.rejoin = self
                .chat
                .buffers
                .iter()
                .filter(|b| {
                    b.joined
                        && (self.chat.features.channel(&b.name) || b.name.starts_with(['!', '+']))
                        && !b.name.contains([' ', ',', '\x07'])
                        && validate(&format!("JOIN {}", b.name)).is_ok()
                })
                .map(|b| b.name.clone())
                .collect();
        }
        self.chat.reset_connection();
        self.state = State::Offline;
    }

    pub fn failed(&mut self, error: anyhow::Error) {
        self.offline();
        self.chat
            .info(format!("Disconnected · {error:#} · /reconnect to retry"));
    }

    async fn close(&mut self, quit: String) {
        if let State::Online(c) = &mut self.state {
            let _ = timeout(Duration::from_secs(2), async {
                send(&mut c.stream, vec![quit]).await?;
                c.stream.shutdown().await?;
                Ok::<_, anyhow::Error>(())
            })
            .await;
        }
        self.offline();
    }

    // Returns true only when the user asked to exit the terminal.
    pub async fn command(&mut self, line: &str, editor: &mut crate::config::Editor) -> bool {
        match self.chat.dispatch(line) {
            Err(error) => self.chat.info(error.to_string()),
            Ok(Action::Settings(op, args)) => match editor.command(&op, &args, &mut self.themes) {
                Ok(rows) => {
                    for row in rows {
                        self.chat.info(style::clean(&row));
                    }
                }
                Err(e) => self.chat.info(style::clean(&format!("Settings · {e:#}"))),
            },
            Ok(Action::Theme(args)) => match self.themes.command(&args) {
                Ok(rows) => {
                    for row in rows {
                        self.chat.info(row);
                    }
                }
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
            Ok(Action::Quit(quit)) => {
                self.close(quit).await;
                return true;
            }
            Ok(Action::Disconnect(quit)) => {
                self.close(quit).await;
                self.chat
                    .info("Disconnected · /connect or /reconnect to return");
            }
            Ok(Action::Reconnect) => {
                self.close("QUIT :Reconnecting".into()).await;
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
                    self.rejoin.clear();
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
                    for line in &lines {
                        if let Some(request) = Message::parse(line) {
                            self.chat.track_query(&request, std::time::Instant::now());
                        }
                    }
                    if let Err(error) = send(&mut c.stream, lines).await {
                        self.failed(error);
                    }
                } else {
                    self.chat.info("No active connection · use /connect");
                }
            }
            Ok(Action::Send(_)) => {}
        }
        false
    }

    // The pinned handshake survives select! cancellation. Writes after a read
    // run outside select! so a keystroke cannot interrupt a partially sent line.
    pub async fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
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
                let n = c.stream.read(buf).await?;
                ensure!(n > 0, "IRC server closed the connection");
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
                bail!("IRC server error: {}", style::clean(m.arg(0)));
            }
            let ready = self.chat.login.ready;
            let mut replies = self.chat.receive(&m)?;
            if !ready && self.chat.login.ready {
                c.ident.take();
                // 001 can precede 005. One channel per request works even
                // when a limit will only be advertised after registration.
                replies.extend(join_requests(
                    &self.target.join,
                    &self.rejoin,
                    &self.chat.features,
                ));
            }
            send(&mut c.stream, replies).await?;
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
        ensure!(idle < Duration::from_secs(240), "IRC server timed out");
        if self.chat.login.ready && !c.pinged && idle > Duration::from_secs(120) {
            let ping = format!("PING :rustik-{}", c.start.elapsed().as_secs());
            send(&mut c.stream, vec![ping]).await?;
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
    fn credentials_and_autojoin_are_scoped_to_the_tls_endpoint() {
        let profile = crate::config::test_profile(
            r##"{"Server":"irc.example.org","Port":7001,"Nick":"Tester","Join":["#private"],"Sasl":"PLAIN","SaslAccount":"account","UseServerPassword":true,"CaFile":"ca.pem"}"##,
        );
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
            assert!(selected.join.is_empty() && selected.ca_file.is_none());
            assert!(!selected.use_server_password && matches!(selected.auth, Authentication::None));
            let (_, lines) = selected.registration().unwrap();
            assert_eq!(
                lines.as_slice(),
                ["CAP LS 302", "NICK Tester", "USER rustik 0 * :rustik"]
            );
        }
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
        assert_eq!(s.rejoin, ["#manual"]);
        assert!(!s.command("/reconnect", &mut editor).await);
        assert_eq!(s.status(), "connecting");
        assert!(s.command("/quit", &mut editor).await);
        assert_eq!(s.status(), "offline");
    }
}
