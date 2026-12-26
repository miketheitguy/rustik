mod chat;
mod commands;
mod features;
mod login;
mod style;
mod tls;
mod ui;
#[cfg(test)]
mod vectors;
#[cfg(windows)]
mod windows_input;
mod wire;

use anyhow::{Context, Result, bail, ensure};
use chat::Chat;
use clap::Parser;
use login::Options;
use std::{
    io::{self, IsTerminal},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    time::{Instant, interval, timeout},
};
use ui::Terminal;
use wire::{Framer, Message, validate};
#[cfg(unix)]
use {crossterm::event::EventStream, futures_util::StreamExt};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let options = Options::parse();
    let (login, lines) = options.registration()?;
    ensure!(
        io::stdin().is_terminal() && io::stdout().is_terminal(),
        "Run rustik in an interactive UTF-8 terminal"
    );
    let mut chat = Chat::new(&options.nick, login);
    let (stream, transport) = tls::connect(&options).await?;
    chat.info(format!("Connected over {transport}"));
    run(stream, &options, &mut chat, lines, &transport).await
}

async fn send(stream: &mut (impl AsyncWrite + Unpin), lines: Vec<String>) -> Result<()> {
    if lines.is_empty() {
        return Ok(());
    }
    let mut data = String::new();
    for line in lines {
        validate(&line)?;
        data.push_str(&line);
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

async fn run(
    mut stream: impl AsyncRead + AsyncWrite + Unpin,
    options: &Options,
    chat: &mut Chat,
    lines: Vec<String>,
    transport: &str,
) -> Result<()> {
    send(&mut stream, lines).await?;
    let mut term = Terminal::enter()?;
    #[cfg(unix)]
    let mut events = EventStream::new();
    #[cfg(windows)]
    let mut events = windows_input::Input::new()?;
    let mut framer = Framer::default();
    let mut buf = [0; 8192];
    let mut tick = interval(Duration::from_millis(33));
    let start = Instant::now();
    let mut dirty = true;
    let mut last_received = start;
    let mut pinged = false;
    loop {
        tokio::select! {
            _ = tick.tick() => {
                let idle = last_received.elapsed();
                ensure!(chat.login.ready || start.elapsed() < Duration::from_secs(120), "Registration timed out");
                ensure!(idle < Duration::from_secs(240), "IRC server timed out");
                if chat.login.ready && !pinged && idle > Duration::from_secs(120) {
                    let ping = format!("PING :rustik-{}", start.elapsed().as_secs());
                    send(&mut stream, vec![ping]).await?;
                    pinged = true;
                }
                if dirty {
                    term.draw(chat, &options.server, transport)?;
                    dirty = false;
                }
            }
            event = events.next() => {
                let event = event.context("Terminal closed")??;
                dirty = true;
                let Some(line) = term.event(chat, event) else { continue };
                let lines = match chat.input(&line) {
                    Ok(lines) => lines,
                    Err(error) => {
                        chat.info(error.to_string());
                        continue;
                    }
                };
                let quit = lines.iter().any(|l| Message::parse(l).is_some_and(|m| m.command == "QUIT"));
                send(&mut stream, lines).await?;
                if quit {
                    let _ = timeout(Duration::from_secs(2), stream.shutdown()).await;
                    return Ok(());
                }
                term.switch(chat);
            }
            count = stream.read(&mut buf) => {
                let count = count?;
                ensure!(count > 0, "IRC server closed the connection");
                last_received = Instant::now();
                pinged = false;
                for &byte in &buf[..count] {
                    let Some(frame) = framer.push(byte) else { continue };
                    let Ok(line) = frame else {
                        chat.info("Dropped an IRC message with invalid UTF-8");
                        dirty = true;
                        continue;
                    };
                    let Some(m) = Message::parse(&line) else { continue };
                    if m.command == "ERROR" {
                        bail!("IRC server error: {}", style::clean(m.arg(0)));
                    }
                    let previous = chat.active;
                    let ready = chat.login.ready;
                    let mut replies = chat.receive(&m)?;
                    if !ready && chat.login.ready {
                        replies.extend(options.join.iter().map(|s| format!("JOIN {s}")));
                    }
                    send(&mut stream, replies).await?;
                    if chat.active != previous {
                        term.switch(chat);
                    }
                    dirty = true;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn registration_is_crlf_framed_and_injection_is_atomic() {
        let options = Options::parse_from(["rustik", "localhost", "bob"]);
        assert_eq!(options.port, 6697);
        let (_, lines) = options.registration().unwrap();
        let mut buffer = vec![];
        send(&mut buffer, lines).await.unwrap();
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
        assert!(
            Options::try_parse_from(["rustik", "host", "nick", "--plain", "--sasl", "user"])
                .is_err()
        );
    }
}
