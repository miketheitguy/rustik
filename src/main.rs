mod chat;
mod commands;
mod config;
#[cfg(test)]
mod conformance;
mod features;
#[cfg(all(windows, feature = "msix"))]
mod isolation;
#[cfg(target_os = "linux")]
mod linux;
mod login;
mod masks;
mod replies;
mod servers;
mod session;
mod style;
mod theme;
mod tls;
mod ui;
#[cfg(test)]
mod vectors;
#[cfg(windows)]
mod windows_input;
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
    let options = config::load()?;
    ensure!(
        io::stdin().is_terminal() && io::stdout().is_terminal(),
        "Run rustik in an interactive UTF-8 terminal"
    );
    let root = config::data_dir();
    #[cfg(target_os = "linux")]
    let (options, notices, root) = {
        let dir = root?;
        let (options, notices) = linux::prepare(options, &dir)?;
        (options, notices, Ok(dir))
    };
    #[cfg(not(target_os = "linux"))]
    let notices = Vec::<String>::new();
    let mut session = Session::new(options, root)?;
    for notice in notices {
        session.chat.info(notice);
    }
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(run(session))
}

async fn send(stream: &mut (impl AsyncWrite + Unpin), lines: Vec<String>) -> Result<()> {
    if lines.is_empty() {
        return Ok(());
    }
    let lines = zeroize::Zeroizing::new(lines);
    let mut size = 0usize;
    for line in lines.iter() {
        validate(line)?;
        size = size
            .checked_add(line.len() + 2)
            .context("IRC batch too large")?;
    }
    ensure!(size <= 1024 * 1024, "IRC batch exceeds one MiB");
    let mut data = zeroize::Zeroizing::new(String::with_capacity(size));
    for line in lines.iter() {
        data.push_str(line);
        data.push_str("\r\n");
    }
    timeout(Duration::from_secs(10), async {
        stream.write_all(data.as_bytes()).await?;
        stream.flush().await
    })
    .await
    .context("IRC write timed out")??;
    Ok(())
}

async fn run(mut session: Session) -> Result<()> {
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
                dirty |= session.chat.expire_queries(std::time::Instant::now());
                if let Err(error)=session.tick().await {
                    session.failed(error);
                    dirty=true;
                }
                if dirty {
                    term.draw(&session.chat, &session.themes.current, session.host(), session.status())?;
                    dirty = false;
                }
            }
            event = events.next() => {
                let event = event.context("Terminal closed")??;
                dirty = true;
                let Some(line) = term.event(&mut session.chat, event) else { continue };
                if session.command(&line).await {return Ok(());}
                term.switch(&session.chat);
            }
            count = session.read(&mut buf) => {
                let previous=session.chat.active;
                let result=match count{
                    Ok(n)=>session.receive(&buf[..n]).await,
                    Err(error)=>Err(error),
                };
                if let Err(error)=result{session.failed(error);}
                if session.chat.active!=previous { term.switch(&session.chat); }
                dirty=true;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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
