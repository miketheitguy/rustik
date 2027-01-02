#[cfg(windows)]
pub mod attachment;
mod cert;
#[cfg(target_os = "linux")]
mod certificate_file;
mod chat;
mod commands;
mod config;
#[cfg(test)]
mod conformance;
mod features;
mod ident;
#[cfg(target_os = "linux")]
mod linux;
mod login;
mod masks;
#[cfg(test)]
mod mutations;
mod replies;
mod servers;
mod services;
mod session;
mod style;
mod theme;
mod tls;
mod ui;
mod vault;
#[cfg(test)]
mod vectors;
#[cfg(windows)]
mod windows_input;
#[cfg(windows)]
mod windows_security;
mod wire;

use anyhow::{Context, Result, ensure};
use session::Session;
use std::{
    io::{self, IsTerminal},
    time::Duration,
};
use tokio::{
    io::{AsyncWrite, AsyncWriteExt},
    time::{interval, timeout},
};
use ui::Terminal;
use wire::validate;
#[cfg(unix)]
use {crossterm::event::EventStream, futures_util::StreamExt};

fn main() -> Result<()> {
    #[cfg(windows)]
    windows_security::initialize();
    #[cfg(target_os = "linux")]
    linux::drop_capabilities()?;
    let (options, editor) = config::load()?;
    ensure!(
        io::stdin().is_terminal() && io::stdout().is_terminal(),
        "Run rustik in an interactive UTF-8 terminal"
    );
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(start(options, editor))
}

async fn start(mut options: config::Config, mut editor: config::Editor) -> Result<()> {
    let mut notices = Vec::<String>::new();
    editor.prepare_certificates(&mut options, &mut notices)?;
    let service = if options.ident.user.is_some() {
        match ident::Service::start(&options) {
            Ok(service) => Some(service),
            Err(e) => {
                notices.push(format!("Ident unavailable · {e:#}"));
                None
            }
        }
    } else {
        None
    };
    let root = config::data_dir();
    #[cfg(target_os = "linux")]
    let (options, root) = {
        let dir = root?;
        let (options, warnings) =
            linux::prepare(options, &dir, service.as_ref().map(|s| s.child.id()))?;
        notices.extend(warnings);
        (options, Ok(dir))
    };
    let mut session =
        Session::with_client(options, root, service.as_ref().map(|s| s.client.clone()))?;
    for notice in notices {
        session.chat.info(notice);
    }
    let result = run(session, editor).await;
    if let Some(service) = service {
        service.shutdown().await;
    }
    result
}

const BATCH_LIMIT: usize = 1024 * 1024;
fn encode(lines: Vec<String>) -> Result<zeroize::Zeroizing<String>> {
    let lines = zeroize::Zeroizing::new(lines);
    let mut size = 0usize;
    for line in lines.iter() {
        validate(line)?;
        size = size
            .checked_add(line.len() + 2)
            .context("IRC batch too large")?;
    }
    ensure!(size <= BATCH_LIMIT, "IRC batch exceeds one MiB");
    let mut data = zeroize::Zeroizing::new(String::with_capacity(size));
    for line in lines.iter() {
        data.push_str(line);
        data.push_str("\r\n");
    }
    Ok(data)
}

async fn send(stream: &mut (impl AsyncWrite + Unpin), lines: Vec<String>) -> Result<()> {
    let data = encode(lines)?;
    timeout(Duration::from_secs(10), async {
        stream.write_all(data.as_bytes()).await?;
        stream.flush().await
    })
    .await
    .context("IRC write timed out")??;
    Ok(())
}

async fn read_any(
    sessions: &mut [Session],
    first: usize,
    buf: &mut [u8],
) -> (usize, Result<usize>) {
    // Reads and the pinned connection futures survive select cancellation.
    std::future::poll_fn(|cx| {
        for offset in 0..sessions.len() {
            let index = (first + offset) % sessions.len();
            let read = std::pin::pin!(sessions[index].read(buf));
            if let std::task::Poll::Ready(value) = read.poll(cx) {
                return std::task::Poll::Ready((index, value));
            }
        }
        std::task::Poll::Pending
    })
    .await
}

async fn dispatch(
    sessions: &mut Vec<Session>,
    active: &mut usize,
    line: &str,
    editor: &mut config::Editor,
) -> Result<bool> {
    ensure!(
        !line.contains(['\r', '\n', '\0']),
        "Only one IRC line is allowed"
    );
    let expanded = zeroize::Zeroizing::new(sessions[*active].chat.expand(line)?);
    let direct = line == *expanded;
    let line = expanded.as_str();
    let mut words = line.split_whitespace();
    let cmd = words.next().unwrap_or_default().to_ascii_lowercase();
    match cmd.as_str() {
        "/connections" => {
            let list: Vec<_> = sessions
                .iter()
                .enumerate()
                .map(|(i, s)| {
                    format!(
                        "{}{} · {} · {}",
                        if i == *active { "* " } else { "" },
                        i + 1,
                        s.host(),
                        s.status()
                    )
                })
                .collect();
            for row in list {
                sessions[*active].chat.info(row);
            }
        }
        "/switch" => {
            let n = words
                .next()
                .context("Use /switch number")?
                .parse::<usize>()?;
            ensure!(
                words.next().is_none() && (1..=sessions.len()).contains(&n),
                "Unknown connection"
            );
            *active = n - 1;
        }
        "/dropserver" => {
            ensure!(
                sessions.len() > 1 && sessions[*active].offline_now(),
                "Disconnect this session first and keep one session open"
            );
            ensure!(
                !sessions[*active].certificate_busy(),
                "Wait for certificate setup to finish"
            );
            sessions.remove(*active);
            *active = (*active).min(sessions.len() - 1);
        }
        "/connectcert" if !direct => {
            anyhow::bail!("Type /connectcert directly to share an identity")
        }
        "/connectcert" => {
            ensure!(
                !line.chars().any(char::is_control),
                "Invalid connection command"
            );
            let urls = words.collect::<Vec<_>>();
            ensure!(
                !urls.is_empty() && sessions.len() + urls.len() <= 16,
                "Use /connectcert ircs://host [ircs://host …] · up to 16 connections"
            );
            // Validate the entire list before polling any connection or requesting consent.
            let new = urls
                .into_iter()
                .map(|url| sessions[*active].fork_yubikey(url))
                .collect::<Result<Vec<_>>>()?;
            sessions.extend(new);
            *active = sessions.len() - 1;
        }
        "/connect" if !sessions[*active].offline_now() && words.next().is_some() => {
            ensure!(
                sessions.len() < 16,
                "Connection limit reached. Use /dropserver on an offline session"
            );
            let new = sessions[*active].fork(line)?;
            sessions.push(new);
            *active = sessions.len() - 1;
        }
        _ => {
            let can_quit = !sessions.iter().any(Session::certificate_busy);
            if sessions[*active].execute(line, editor, can_quit) {
                for (i, session) in sessions.iter_mut().enumerate() {
                    if i != *active {
                        session.execute("/quit", editor, true);
                    }
                }
                session::finish_closes(sessions).await;
                return Ok(true);
            }
        }
    }
    Ok(false)
}

async fn run(session: Session, mut editor: config::Editor) -> Result<()> {
    let mut sessions = session.startup(servers::Directory::open());
    let mut active = 0;
    let mut first = 0;
    let mut term = Terminal::enter()?;
    #[cfg(unix)]
    let mut events = EventStream::new();
    #[cfg(windows)]
    let mut events = windows_input::Input::new()?;
    let mut buf = [0; 8192];
    let mut tick = interval(Duration::from_millis(33));
    let mut dirty = true;
    loop {
        tokio::select! {
            _ = tick.tick() => {
                #[cfg(target_os="linux")]
                {dirty |= vault::linux::dirty();}
                if let Some(export)=&mut term.export {dirty |= export.poll().await;}
                for session in &mut sessions {
                    { dirty |= session.poll_certificate(&mut editor).await; }
                    dirty |= session.chat.expire_queries(std::time::Instant::now());
                    if let Err(error) = session.tick().await {
                        session.failed(error);
                        dirty = true;
                    }
                }
                if dirty {
                    term.draw(&mut sessions[active])?;
                    dirty = false;
                }
            }
            event = events.next() => {
                let event = event.context("Terminal closed")??;
                dirty = true;
                #[cfg(target_os="linux")]
                let event={let mut event=event;if vault::linux::event(&mut event){continue}event};
                let Some(line) = term.event(&mut sessions[active], event) else { continue };
                let line = zeroize::Zeroizing::new(line);
                match dispatch(&mut sessions, &mut active, &line, &mut editor).await {
                    Ok(true) => return Ok(()),
                    Err(e) => sessions[active].chat.info(e.to_string()),
                    _ => {}
                }
                term.switch(&sessions[active].chat);
                term.export=editor.pending_export.take().map(Into::into);
            }
            (index, count) = read_any(&mut sessions, first, &mut buf) => {
                first = index + 1;
                let session = &mut sessions[index];
                let previous = session.chat.active;
                let result = match count {
                    Ok(n) => session.receive(&buf[..n]).await,
                    Err(error) => Err(error),
                };
                if let Err(error) = result { session.failed(error); }
                if active == index && session.chat.active != previous { term.switch(&session.chat); }
                dirty = true;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn global_aliases_are_routed_before_wire_dispatch() -> Result<()> {
        let mut sessions = Vec::new();
        for _ in 0..2 {
            let mut s = Session::new(
                config::test_profile(r#"{"Server":"localhost","Nick":"bob"}"#),
                Err(anyhow::anyhow!("test")),
            )?;
            s.chat.dispatch("/alias swap /switch $1")?;
            s.chat.dispatch("/alias share /connectcert $1")?;
            for name in ["switch", "connections", "dropserver", "ctcp", "ctcpreply"] {
                assert!(
                    s.chat
                        .dispatch(&format!("/alias {name} /msg x hi"))
                        .is_err()
                );
            }
            sessions.push(s);
        }
        let mut active = 0;
        let mut editor = config::Editor::file(std::path::Path::new("test.json"), "{}")?;
        dispatch(&mut sessions, &mut active, "/swap 2", &mut editor).await?;
        assert_eq!(active, 1);
        assert!(
            dispatch(
                &mut sessions,
                &mut active,
                "/share ircs://example.test",
                &mut editor
            )
            .await
            .unwrap_err()
            .to_string()
            .contains("directly")
        );
        Ok(())
    }

    #[tokio::test]
    async fn registration_is_crlf_framed_and_injection_is_atomic() {
        let options = config::test_profile(r#"{"Server":"localhost","Nick":"bob"}"#);
        assert_eq!(options.port, 6697);
        let (_, mut lines) = options.registration().unwrap();
        let mut buffer = vec![];
        send(&mut buffer, std::mem::take(&mut *lines))
            .await
            .unwrap();
        assert_eq!(
            buffer,
            b"CAP LS 302\r\nNICK bob\r\nUSER rustik 0 * :rustik\r\n"
        );
        buffer.clear();
        assert!(
            send(&mut buffer, vec!["NICK n".into(), "QUIT\nOPER".into()])
                .await
                .is_err()
        );
        assert!(buffer.is_empty());
    }
}
