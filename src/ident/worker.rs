//! The same engine runs inside the Windows app and in the Linux worker.
#[path = "gateway.rs"]
mod gateway;
use super::protocol::{self, Mode, Reply, Request};
use anyhow::{Result, ensure};
use socket2::{Domain, Socket, Type};
use std::{
    collections::BTreeMap,
    io::{self, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream, UdpSocket},
    sync::{Arc, Weak},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::{Mutex, mpsc, oneshot},
    task::JoinSet,
    time::timeout,
};

type Entries = BTreeMap<u64, Attempt>;
struct Attempt {
    peer: SocketAddr,
    user: String,
    deadline: Instant,
    local: Option<SocketAddr>,
    visible: Option<u16>,
    ack: bool,
}

fn address(mut a: SocketAddr) -> SocketAddr {
    a.set_port(0);
    if let SocketAddr::V6(v) = &mut a {
        v.set_flowinfo(0);
    }
    a
}

fn source(mut peer: SocketAddr) -> io::Result<SocketAddr> {
    let socket = UdpSocket::bind(if peer.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    })?;
    // A UDP connect selects the route without transmitting a datagram.
    peer.set_port(53);
    socket.connect(peer)?;
    let mut local = address(socket.local_addr()?);
    if let (SocketAddr::V6(p), SocketAddr::V6(l)) = (peer, &mut local)
        && l.ip().is_unicast_link_local()
    {
        l.set_scope_id(p.scope_id());
    }
    Ok(local)
}

fn listen(mut local: SocketAddr, port: u16) -> io::Result<TcpListener> {
    local.set_port(port);
    let socket = Socket::new(Domain::for_address(local), Type::STREAM, None)?;
    if local.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    #[cfg(windows)]
    socket.set_exclusive_address(true)?;
    #[cfg(unix)]
    socket.set_reuse_address(true)?;
    socket.set_nonblocking(true)?;
    socket.bind(&local.into())?;
    socket.listen(16)?;
    Ok(socket.into())
}

struct Query {
    stream: TcpStream,
    peer: SocketAddr,
    // A callback never gains access to registrations added after accept().
    candidates: Vec<u64>,
    deadline: Instant,
    data: Vec<u8>,
}

fn ports(data: &[u8]) -> Option<(u16, u16)> {
    let line = std::str::from_utf8(data.strip_suffix(b"\r\n")?).ok()?;
    let (a, b) = line.split_once(',')?;
    let number = |s: &str| {
        let s = s.trim_matches([' ', '\t']);
        if s.len() > 5 || !s.bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
        s.parse::<u16>().ok()
    };
    Some((number(a)?, number(b)?))
}

fn lookup(entries: &Entries, peer: SocketAddr, a: u16, b: u16) -> Option<(u64, &str)> {
    let mut matching = entries.iter().filter(|(_, e)| {
        address(e.peer) == address(peer)
            && e.peer.port() == b
            && e.local.is_some()
            && e.visible == Some(a)
            && e.deadline > Instant::now()
    });
    let (&id, entry) = matching.next()?;
    matching.next().is_none().then_some((id, &entry.user))
}

impl Query {
    fn accept(
        stream: TcpStream,
        peer: SocketAddr,
        entries: &Entries,
        now: Instant,
    ) -> Option<Self> {
        let candidates: Vec<_> = entries
            .iter()
            .filter(|(_, e)| e.ack && e.deadline > now && address(e.peer) == address(peer))
            .map(|(&id, _)| id)
            .collect();
        if candidates.is_empty() {
            // Drop unrelated sockets without parsing a byte or sending an error.
            return None;
        }
        stream.set_nonblocking(true).ok()?;
        Some(Self {
            stream,
            peer,
            candidates,
            deadline: now + Duration::from_secs(2),
            data: vec![],
        })
    }

    fn poll(&mut self, entries: &mut Entries) -> bool {
        let now = Instant::now();
        self.candidates.retain(|id| {
            entries
                .get(id)
                .is_some_and(|e| e.deadline > now && address(e.peer) == address(self.peer))
        });
        if now >= self.deadline || self.candidates.is_empty() {
            return false;
        }
        // The server may call back before the dialer has checked peer_addr().
        // Do no I/O until the IRC socket confirms the direct peer and local address.
        let mut candidates = self.candidates.iter().filter_map(|id| entries.get(id));
        if !candidates.clone().any(|e| e.local.is_some()) {
            return true;
        }
        if !self.data.contains(&b'\n') {
            let mut buf = [0; 128];
            match self.stream.read(&mut buf) {
                Ok(0) => return false,
                Ok(n) => self.data.extend_from_slice(&buf[..n]),
                Err(e) => return e.kind() == io::ErrorKind::WouldBlock,
            }
            if self.data.len() > 128 {
                return false;
            }
            if !self.data.contains(&b'\n') {
                return true;
            }
        }
        let Some((a, b)) = ports(&self.data) else {
            return false;
        };
        // Hold callbacks that arrive between TCP establishment and confirmation.
        if candidates.any(|e| e.peer.port() == b && e.visible.is_none()) {
            return true;
        }
        let eligible =
            lookup(entries, self.peer, a, b).filter(|(id, _)| self.candidates.contains(id));
        let (answer, success) = match eligible {
            Some((id, name)) => (
                format!("{a} , {b} : USERID : OTHER,UTF-8 : {name}\r\n"),
                Some(id),
            ),
            None => {
                let reason = if a == 0 || b == 0 {
                    "INVALID-PORT"
                } else {
                    "NO-USER"
                };
                (format!("{a} , {b} : ERROR : {reason}\r\n"), None)
            }
        };
        match self.stream.write(answer.as_bytes()) {
            Ok(n) if n == answer.len() => {
                if let Some(id) = success {
                    entries.remove(&id);
                }
                false
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => true,
            _ => false,
        }
    }
}

struct Binding {
    listener: TcpListener,
    entries: Entries,
    queries: Vec<Query>,
    generation: u64,
    mapping: Option<gateway::Status>,
    _release: oneshot::Sender<()>,
    next_accept: Instant,
}

impl Binding {
    fn poll(&mut self) {
        let now = Instant::now();
        self.entries.retain(|_, e| e.deadline > now);
        if self.queries.len() < 16
            && now >= self.next_accept
            && let Ok((stream, peer)) = self.listener.accept()
        {
            self.next_accept = now + Duration::from_millis(25);
            if let Some(query) = Query::accept(stream, peer, &self.entries, now) {
                self.queries.push(query);
            }
        }
        self.queries.retain_mut(|q| q.poll(&mut self.entries));
    }
}

enum Event {
    Mapped(SocketAddr, u64, gateway::Status),
    Lost(SocketAddr, u64),
    Observed(u64, u16),
}

struct Manager {
    bindings: BTreeMap<SocketAddr, Binding>,
    tasks: JoinSet<()>,
    events: mpsc::UnboundedSender<Event>,
    transitions: BTreeMap<SocketAddr, Weak<Mutex<()>>>,
    port: u16,
    mode: Mode,
}

// Serializing the entire lifetime prevents a late delete from tearing down
// a replacement mapping when a user reconnects during gateway discovery.
async fn maintain_lease(
    lock: Arc<Mutex<()>>,
    mut closed: oneshot::Receiver<()>,
    bound: SocketAddr,
    local: SocketAddr,
    id: u64,
    events: mpsc::UnboundedSender<Event>,
) {
    let _guard = lock.lock().await;
    if closed
        .try_recv()
        .is_err_and(|e| e == oneshot::error::TryRecvError::Closed)
    {
        return;
    }
    let lease = timeout(Duration::from_millis(2200), gateway::open(bound))
        .await
        .unwrap_or_else(|_| Err(anyhow::anyhow!("gateway timed out")));
    let status = match &lease {
        Ok(lease) => lease.status(),
        Err(e) => gateway::Status::direct(format!("Ident gateway unavailable · {e}")),
    };
    let _ = events.send(Event::Mapped(local, id, status));
    let Ok(mut lease) = lease else {
        return;
    };
    loop {
        tokio::select! {
            _ = &mut closed => break,
            _ = tokio::time::sleep(lease.refresh_after()) => {
                if !matches!(timeout(Duration::from_secs(2), lease.refresh()).await, Ok(Ok(()))) {
                    let _ = events.send(Event::Lost(local,id));
                    break;
                }
            }
        }
    }
    for _ in 0..2 {
        if matches!(
            timeout(Duration::from_millis(900), lease.remove()).await,
            Ok(Ok(()))
        ) {
            break;
        }
    }
}

impl Manager {
    fn bind(&mut self, local: SocketAddr, id: u64) -> Result<()> {
        if self.bindings.contains_key(&local) {
            return Ok(());
        }
        let auto = self.mode == Mode::Auto && !local.ip().is_loopback();
        let listener = listen(local, self.port)?;
        let (release, closed) = oneshot::channel();
        if auto {
            let bound = listener.local_addr()?;
            let tx = self.events.clone();
            self.transitions.retain(|_, lock| lock.strong_count() > 0);
            let lock = self
                .transitions
                .get(&local)
                .and_then(Weak::upgrade)
                .unwrap_or_default();
            self.transitions.insert(local, Arc::downgrade(&lock));
            self.tasks
                .spawn(maintain_lease(lock, closed, bound, local, id, tx));
        }
        self.bindings.insert(
            local,
            Binding {
                listener,
                entries: BTreeMap::new(),
                queries: vec![],
                generation: id,
                mapping: (!auto).then(|| {
                    gateway::Status::direct(format!("Ident listening on TCP {}", self.port))
                }),
                _release: release,
                next_accept: Instant::now(),
            },
        );
        Ok(())
    }

    fn request(&mut self, req: Request) -> Result<()> {
        match req {
            Request::Begin {
                id,
                peer,
                user,
                seconds,
                mode,
            } => {
                ensure!(
                    protocol::valid_user(&user)
                        && mode == self.mode
                        && (1..=120).contains(&seconds)
                        && peer.port() != 0
                        && !peer.ip().is_unspecified()
                        && !peer.ip().is_multicast(),
                    "Invalid ident request"
                );
                ensure!(
                    self.bindings
                        .values()
                        .map(|b| b.entries.len())
                        .sum::<usize>()
                        < 32,
                    "Too many pending registrations"
                );
                let local = source(peer)?;
                self.bind(local, id)?;
                if let Some(binding) = self.bindings.get_mut(&local) {
                    binding.entries.insert(
                        id,
                        Attempt {
                            peer,
                            user,
                            deadline: Instant::now() + Duration::from_secs(seconds.into()),
                            local: None,
                            visible: None,
                            ack: false,
                        },
                    );
                }
            }
            Request::Confirm { id, local } => {
                for (key, binding) in &mut self.bindings {
                    let Some(entry) = binding.entries.get_mut(&id) else {
                        continue;
                    };
                    if *key != address(local) || local.port() == 0 {
                        binding.entries.remove(&id);
                        continue;
                    }
                    entry.local = Some(local);
                    if let Some(server) = binding.mapping.as_ref().and_then(|s| s.pcp) {
                        let peer = entry.peer;
                        let tx = self.events.clone();
                        self.tasks.spawn(async move {
                            let port = timeout(
                                Duration::from_millis(450),
                                gateway::peer(server, local, peer),
                            )
                            .await
                            .ok()
                            .and_then(Result::ok)
                            .unwrap_or(local.port());
                            let _ = tx.send(Event::Observed(id, port));
                        });
                    } else {
                        entry.visible = Some(local.port());
                    }
                }
            }
            Request::End { id } => {
                for b in self.bindings.values_mut() {
                    b.entries.remove(&id);
                }
            }
        }
        Ok(())
    }

    fn event(&mut self, event: Event) {
        match event {
            Event::Mapped(local, id, status) => {
                if let Some(binding) = self.bindings.get_mut(&local)
                    && binding.generation == id
                {
                    binding.mapping = Some(status);
                }
            }
            Event::Lost(local, id) => {
                if let Some(binding) = self.bindings.get_mut(&local)
                    && binding.generation == id
                {
                    binding.mapping = Some(gateway::Status::direct(
                        "Ident gateway renewal failed · using direct listener".into(),
                    ));
                    for entry in binding.entries.values_mut() {
                        entry.visible = entry.local.map(|s| s.port());
                    }
                }
            }
            Event::Observed(id, port) => {
                for b in self.bindings.values_mut() {
                    if b.mapping.as_ref().is_some_and(|s| s.pcp.is_some())
                        && let Some(e) = b.entries.get_mut(&id)
                    {
                        e.visible = Some(port);
                    }
                }
            }
        }
    }
}

fn listener_interval() -> tokio::time::Interval {
    let mut interval = tokio::time::interval(Duration::from_millis(10));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    interval
}

pub async fn run(
    stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    mode: Mode,
    port: u16,
) -> Result<()> {
    let (mut input, mut output) = tokio::io::split(stream);
    let (tx, mut incoming) = mpsc::channel(32);
    let reader = tokio::spawn(async move {
        while let Ok(request) = protocol::read::<Request>(&mut input).await {
            if tx.send(request).await.is_err() {
                break;
            }
        }
    });
    let (events, mut rx) = mpsc::unbounded_channel();
    let mut manager = Manager {
        bindings: BTreeMap::new(),
        tasks: JoinSet::new(),
        events,
        transitions: BTreeMap::new(),
        port,
        mode,
    };
    let mut tick = listener_interval();
    'service: loop {
        let mut replies = Vec::new();
        tokio::select! {
            request = incoming.recv() => {
                let Some(req) = request else { break; };
                let id = match &req { Request::Begin { id, .. } => Some(*id), _ => None };
                if let Err(e) = manager.request(req) && let Some(id) = id {
                    replies.push(Reply { id, notice: format!("Ident unavailable · {e}") });
                }
            },
            Some(event) = rx.recv() => manager.event(event),
            _ = tick.tick(), if !manager.bindings.is_empty() => {},
            _ = manager.tasks.join_next(), if !manager.tasks.is_empty() => {},
        }
        for binding in manager.bindings.values_mut() {
            for (&id, entry) in &mut binding.entries {
                if !entry.ack
                    && let Some(status) = &binding.mapping
                {
                    replies.push(Reply {
                        id,
                        notice: status.notice.clone(),
                    });
                    entry.ack = true;
                }
            }
            binding.poll();
        }
        manager.bindings.retain(|_, b| !b.entries.is_empty());
        for reply in replies {
            if !matches!(
                timeout(Duration::from_secs(1), protocol::send(&mut output, &reply)).await,
                Ok(Ok(()))
            ) {
                break 'service;
            }
        }
    }
    reader.abort();
    manager.bindings.clear();
    let _ = timeout(Duration::from_secs(5), async {
        while manager.tasks.join_next().await.is_some() {}
    })
    .await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn idle_listener_skips_old_ticks() {
        let mut ticks = listener_interval();
        tokio::time::advance(Duration::from_secs(3600)).await;
        ticks.tick().await;
        let now = tokio::time::Instant::now();
        ticks.tick().await;
        assert!(now < tokio::time::Instant::now());
    }

    #[tokio::test]
    async fn renewal_loss_falls_back_without_affecting_replacements() -> Result<()> {
        let (events, _rx) = mpsc::unbounded_channel();
        let mut m = Manager {
            bindings: Default::default(),
            tasks: JoinSet::new(),
            events,
            transitions: Default::default(),
            port: 0,
            mode: Mode::Direct,
        };
        let local = "127.0.0.1:0".parse()?;
        m.bind(local, 7)?;
        m.event(Event::Mapped(
            local,
            7,
            gateway::Status {
                notice: "mapped".into(),
                pcp: Some("127.0.0.1:5351".parse()?),
            },
        ));
        m.event(Event::Lost(local, 6));
        assert!(m.bindings[&local].mapping.as_ref().unwrap().pcp.is_some());
        m.event(Event::Lost(local, 7));
        m.bind(local, 8)?;
        let status = m.bindings[&local].mapping.as_ref().unwrap();
        assert!(status.pcp.is_none() && status.notice.contains("direct"));
        Ok(())
    }

    #[test]
    fn callbacks_require_a_confirmed_direct_peer_and_cannot_follow_reconnects() -> Result<()> {
        for host in ["127.0.0.1:0", "[::1]:0"] {
            let listener = TcpListener::bind(host)?;
            let mut client = TcpStream::connect(listener.local_addr()?)?;
            let (server, peer) = listener.accept()?;
            let now = Instant::now();
            let mut entries = Entries::new();
            let mut attempt = Attempt {
                peer: if peer.is_ipv4() {
                    "127.0.0.2:6697".parse()?
                } else {
                    "[2001:db8::1]:6697".parse()?
                },
                user: "private".into(),
                deadline: now + Duration::from_secs(10),
                local: None,
                visible: None,
                ack: true,
            };
            entries.insert(1, attempt);
            assert!(Query::accept(server.try_clone()?, peer, &entries, now).is_none());
            attempt = entries.remove(&1).unwrap();
            attempt.peer = SocketAddr::new(peer.ip(), 6697);
            entries.insert(2, attempt);
            let mut query = Query::accept(server, peer, &entries, now).unwrap();
            client.write_all(b"40101,6697\r\n")?;
            assert!(query.poll(&mut entries));
            assert!(query.data.is_empty());
            // Reuse the whole tuple with a new generation before reading the old query.
            attempt = entries.remove(&2).unwrap();
            attempt.local = Some(SocketAddr::new(peer.ip(), 40101));
            attempt.visible = Some(40101);
            entries.insert(3, attempt);
            assert!(!query.poll(&mut entries));
            assert!(query.data.is_empty());
            assert!(entries.contains_key(&3));
        }
        Ok(())
    }

    #[test]
    fn link_local_peers_must_match_the_interface() {
        let peer = "[fe80::1%2]:6697".parse().unwrap();
        assert_eq!(address(peer), address("[fe80::1%2]:40000".parse().unwrap()));
        assert_ne!(address(peer), address("[fe80::1%3]:40000".parse().unwrap()));
        let request = Request::Begin {
            id: 1,
            peer,
            user: "x".into(),
            mode: Mode::Direct,
            seconds: 10,
        };
        let json = serde_json::to_vec(&request).unwrap();
        let copy: Request = serde_json::from_slice(&json).unwrap();
        assert!(matches!(copy, Request::Begin { peer: p, .. } if p == peer));
    }

    #[test]
    fn strict_ports_and_unique_live_matches() {
        assert_eq!(ports(b" 49155 \t, 6697\r\n"), Some((49155, 6697)));
        for invalid in [
            b"123,1\n".as_slice(),
            b"1,1\r\n2,2\r\n",
            b"+1,2\r\n",
            b"65536,1\r\n",
            b"1,\xff\r\n",
        ] {
            assert!(ports(invalid).is_none());
        }
        let mut entries = Entries::new();
        let peer = "192.0.2.1:6697".parse().unwrap();
        let query = "192.0.2.1:33000".parse().unwrap();
        let attempt = || Attempt {
            peer,
            user: "alpha".into(),
            local: Some("192.0.2.2:40101".parse().unwrap()),
            deadline: Instant::now() + Duration::from_secs(5),
            visible: Some(50001),
            ack: true,
        };
        entries.insert(1, attempt());
        assert_eq!(lookup(&entries, query, 50001, 6697), Some((1, "alpha")));
        assert!(lookup(&entries, query, 40101, 6697).is_none());
        assert!(lookup(&entries, "192.0.2.3:40404".parse().unwrap(), 50001, 6697).is_none());
        entries.insert(2, attempt());
        assert!(lookup(&entries, query, 50001, 6697).is_none());
        entries.remove(&1);
        entries.get_mut(&2).unwrap().deadline = Instant::now();
        assert!(lookup(&entries, query, 50001, 6697).is_none());
    }

    #[tokio::test]
    async fn cancellation_and_timeout_close_the_last_listener() -> Result<()> {
        let local = "127.0.0.1:0".parse()?;
        let port = listen(local, 0)?.local_addr()?.port();
        let (mut client, stream) = tokio::io::duplex(4096);
        let worker = tokio::spawn(run(stream, Mode::Direct, port));
        let addr = SocketAddr::new(local.ip(), port);
        for id in [1, 2] {
            protocol::send(
                &mut client,
                &Request::Begin {
                    id,
                    peer: "127.0.0.1:6697".parse()?,
                    user: "test".into(),
                    mode: Mode::Direct,
                    seconds: 1,
                },
            )
            .await?;
            let reply: Reply = protocol::read(&mut client).await?;
            assert!(reply.notice.contains("listening"));
            assert!(listen(local, port).is_err());
            if id == 1 {
                protocol::send(&mut client, &Request::End { id }).await?;
            }
            timeout(Duration::from_secs(3), async {
                loop {
                    if let Ok(listener) = listen(local, port) {
                        drop(listener);
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            })
            .await?;
            assert!(tokio::net::TcpStream::connect(addr).await.is_err());
        }
        drop(client);
        worker.await??;
        Ok(())
    }
}
