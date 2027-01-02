//! One session owns all futures. Dropping the race closes its sockets and
//! unregisters every ident attempt, including those still waiting for a lease.
mod resolve;
mod route;
#[cfg(test)]
mod tests;
use super::{Client, Config, IrcStream, Registration};
use crate::{tls, vault};
use anyhow::{Context, Result, ensure};
use std::{
    future::{Future, poll_fn},
    net::SocketAddr,
    pin::Pin,
    task::Poll,
    time::Duration,
};
use tokio::{
    net::TcpStream,
    time::{Instant, sleep_until, timeout_at},
};

const DELAY: Duration = Duration::from_millis(250);
const GRACE: Duration = Duration::from_millis(25);
const BUDGET: Duration = Duration::from_secs(20);
type Job<'a, T> = Pin<Box<dyn Future<Output = Result<T>> + 'a>>;
type Connected = (TcpStream, Option<Registration>, String);
type Transport = (Box<dyn IrcStream>, String, Option<Registration>, String);

async fn attempt(
    network: route::Network,
    peer: SocketAddr,
    config: &Config,
    client: Option<&Client>,
) -> Result<Connected> {
    let (handle, notice) = if let (Some(user), Some(client)) = (&config.ident.user, client) {
        let (guard, notice) = client.begin(peer, user.clone(), &config.ident).await;
        (Some(guard), notice)
    } else {
        (None, String::new())
    };
    route::check(network)?;
    let stream = TcpStream::connect(peer)
        .await
        .context("Could not connect to IRC server")?;
    ensure!(
        stream.peer_addr()? == peer,
        "Peer address changed during connect"
    );
    route::check(network)?;
    if let Some(guard) = &handle {
        guard.confirm(stream.local_addr()?)
    }
    Ok((stream, handle, notice))
}

struct Race<'a> {
    config: &'a Config,
    client: Option<&'a Client>,
    lookups: [Option<Job<'a, Vec<SocketAddr>>>; 2],
    queue: [std::collections::VecDeque<SocketAddr>; 2],
    preferred: usize,
    seen: std::collections::HashSet<SocketAddr>,
    network: route::Network,
    active: Vec<(Instant, Job<'a, Connected>, usize)>,
    next: Instant,
    deadline: Instant,
    launches: usize,
    last_success: usize,
    last_error: Option<anyhow::Error>,
}

impl<'a> Race<'a> {
    fn new(config: &'a Config, client: Option<&'a Client>) -> Self {
        let now = Instant::now();
        let network = route::network();
        let mut race = Self {
            config,
            client,
            lookups: [None, None],
            queue: Default::default(),
            preferred: usize::from(matches!(network, [Some(_), None])),
            seen: Default::default(),
            network,
            active: Vec::new(),
            next: now,
            deadline: now + BUDGET,
            launches: 0,
            last_success: 0,
            last_error: None,
        };
        if let Ok(ip) = config.server.parse() {
            race.queue[0].push_back(SocketAddr::new(ip, config.port));
        } else {
            for (i, slot) in race.lookups.iter_mut().enumerate() {
                *slot = Some(Box::pin(resolve::family(
                    &config.server,
                    config.port,
                    i == 0,
                )));
            }
        }
        race
    }

    fn answer(&mut self, i: usize, result: Result<Vec<SocketAddr>>) {
        self.lookups[i] = None;
        match result {
            Ok(peers) => self.queue[i].extend(peers.into_iter().filter(|p| self.seen.insert(*p))),
            Err(e) if self.launches == 0 => self.last_error = Some(e),
            Err(_) => {}
        }
        if self.launches == 0 {
            if let (Some(v6), Some(v4)) = (self.queue[0].front(), self.queue[1].front()) {
                self.preferred = usize::from(route::rank(*v4) > route::rank(*v6));
            }
            self.next = Instant::now();
            if self.lookups[self.preferred].is_some() && !self.queue[1 - self.preferred].is_empty()
            {
                self.next += GRACE
            }
        }
    }

    fn launch(&mut self, limit: usize) -> Result<()> {
        route::check(self.network)?;
        if self.active.len() == limit {
            drop(self.active.remove(0))
        }
        for i in [self.preferred, 1 - self.preferred] {
            if let Some(peer) = self.queue[i].pop_front() {
                self.preferred = 1 - i;
                self.launches += 1;
                let now = Instant::now();
                self.active.push((
                    now,
                    Box::pin(attempt(self.network, peer, self.config, self.client)),
                    self.launches,
                ));
                self.next = now + DELAY;
                break;
            }
        }
        Ok(())
    }

    fn failed(&mut self, sequence: usize) {
        if sequence != self.launches {
            return;
        }
        self.next = Instant::now();
        if let Some((start, _, _)) = self.active.last() {
            self.next = self.next.max(*start + Duration::from_millis(100));
        }
    }

    async fn next(&mut self, limit: usize) -> Result<Connected> {
        timeout_at(self.deadline, self.drive(limit))
            .await
            .context("Connection timed out")?
    }

    async fn drive(&mut self, limit: usize) -> Result<Connected> {
        loop {
            let queued = self.queue.iter().any(|q| !q.is_empty());
            if !queued && self.active.is_empty() && self.lookups.iter().all(Option::is_none) {
                return Err(self
                    .last_error
                    .take()
                    .unwrap_or_else(|| anyhow::anyhow!("No IRC addresses")));
            }
            let mut launch = self.next;
            if self.active.len() == limit {
                // Rotate stalled attempts so two black holes cannot starve later addresses.
                let hold = if self.client.is_some() && self.config.ident.user.is_some() {
                    4
                } else {
                    1
                };
                launch = launch.max(self.active[0].0 + Duration::from_secs(hold));
            }
            tokio::select! {
                biased;
                (i, result) = poll_fn(|cx| {
                    for (i, (_, job, _)) in self.active.iter_mut().enumerate() {
                        if let Poll::Ready(r) = job.as_mut().poll(cx) {
                            return Poll::Ready((i, r));
                        }
                    }
                    Poll::Pending
                }) => {
                    let (_, _, sequence) = self.active.remove(i);
                    match result {
                        Ok(socket) => {
                            self.last_success = sequence;
                            self.next = Instant::now() + 2 * DELAY;
                            return Ok(socket);
                        }
                        Err(e) if e.is::<route::Changed>() => return Err(e),
                        Err(e) => {
                            self.last_error = Some(e);
                            self.failed(sequence);
                        }
                    }
                }
                (i, result) = poll_fn(|cx| {
                    for (i, slot) in self.lookups.iter_mut().enumerate() {
                        if let Some(job) = slot && let Poll::Ready(r) = job.as_mut().poll(cx) {
                            return Poll::Ready((i, r));
                        }
                    }
                    Poll::Pending
                }) => self.answer(i, result),
                _ = sleep_until(launch), if queued => self.launch(limit)?,
            }
        }
    }
}

// Only raw network failure can move a handshake to a different address.
// A local signing failure has a separate, same-peer path below.
fn transport_error(error: &anyhow::Error) -> bool {
    use std::io::ErrorKind::*;
    error.downcast_ref::<std::io::Error>().is_some_and(|e| {
        matches!(
            e.kind(),
            ConnectionReset
                | ConnectionAborted
                | BrokenPipe
                | UnexpectedEof
                | TimedOut
                | NotConnected
                | NetworkUnreachable
                | HostUnreachable
        )
    })
}

pub(super) async fn connect(
    config: &Config,
    client: Option<&Client>,
    locked: Option<vault::Locked>,
) -> Result<Transport> {
    let mut race = Race::new(config, client);
    let (tcp, ident, notice) = race.next(2).await?;
    if !config.tls {
        return Ok((Box::new(tcp), "PLAINTEXT".into(), ident, notice));
    }
    let tls = tls::Handshake::new(config, locked)?;
    secure(race, (tcp, ident, notice), tls).await
}

#[cfg(test)]
pub(crate) async fn loopback(
    config: &Config,
    peer: SocketAddr,
    tls: tls::Handshake<'_>,
) -> Result<(
    impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    String,
)> {
    let mut race = Race::new(config, None);
    race.answer(0, Ok(vec![]));
    race.answer(1, Ok(vec![peer]));
    let initial = race.next(2).await?;
    let (stream, _, _, notice) = secure(race, initial, tls).await?;
    Ok((stream, notice))
}

async fn secure(
    mut race: Race<'_>,
    mut candidate: Connected,
    mut tls: tls::Handshake<'_>,
) -> Result<Transport> {
    let committed = tls.committed.clone();
    let network = race.network;
    let deadline = Instant::now() + BUDGET;
    loop {
        route::check(network)?;
        let (tcp, ident, notice) = candidate;
        let peer = tcp.peer_addr()?;
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .context("TLS handshake timed out")?;
        let stop = tls::Stop::default();
        let mut handshake = Box::pin(tls.connect(tcp, remaining, stop.clone()));
        let mut standby = None;
        let mut exhausted = false;
        let mut stopping = false;
        let stall = Instant::now() + Duration::from_secs(3);
        let result = loop {
            tokio::select! {
                biased;
                result = &mut handshake => break result,
                _ = committed.wait() => {
                    // Release even an unconfirmed ident guard before awaiting consent.
                    drop(standby.take());
                    race.active.clear();
                    race.lookups = [None, None];
                    break handshake.as_mut().await;
                }
                next = race.next(1), if standby.is_none() && !exhausted => {
                    match next {
                        Ok(socket) => standby = Some(socket),
                        Err(e) if e.is::<route::Changed>() => return Err(e),
                        Err(_) => exhausted = true,
                    }
                }
                _ = sleep_until(stall), if standby.is_some() && !stopping => {
                    stopping = true;
                    stop.notify_one();
                }
            }
        };
        drop(handshake);
        if result.is_err()
            && let Some(signing) = committed.failed_signing_time()
        {
            // CertificateVerify cannot be undone on this stream. Close all
            // attempts, then retry this verified endpoint once without a key.
            let (config, client) = (race.config, race.client);
            drop((race, standby, ident));
            let mut tls = tls.without_client_certificate()?;
            let deadline = deadline + signing;
            let (tcp, ident, notice) = timeout_at(deadline, attempt(network, peer, config, client))
                .await
                .context("Client certificate fallback timed out")??;
            let remaining = deadline
                .checked_duration_since(Instant::now())
                .context("TLS handshake timed out")?;
            let (stream, transport) = tls
                .connect(tcp, remaining, tls::Stop::default())
                .await
                .context("TLS failed after retrying without a client certificate")?;
            route::check(network)?;
            return Ok((
                Box::new(stream),
                transport,
                ident,
                tls.connection_notice(notice),
            ));
        }
        match result {
            Ok((stream, transport)) => {
                route::check(network)?;
                return Ok((
                    Box::new(stream),
                    transport,
                    ident,
                    tls.connection_notice(notice),
                ));
            }
            Err(e) if !committed.started() && transport_error(&e) => {
                drop(ident);
                candidate = if let Some(next) = standby {
                    next
                } else if exhausted {
                    return Err(e);
                } else {
                    race.failed(race.last_success);
                    timeout_at(deadline, race.next(2))
                        .await
                        .context("TLS handshake timed out")?
                        .map_err(|err| if err.is::<route::Changed>() { err } else { e })?
                };
            }
            Err(e) => return Err(e),
        }
    }
}
