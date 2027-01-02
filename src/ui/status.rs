use super::{bar, clip, rgb, wrap};
use crate::{chat::Chat, session::ConnectionInfo, style::clean, theme::Theme};
use crossterm::event::KeyCode;
use ratatui::{
    Frame,
    layout::{
        Constraint::{Length, Min},
        Layout,
    },
    style::{Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Paragraph},
};
use unicode_width::UnicodeWidthStr;

#[derive(Default)]
pub(super) struct Window {
    offset: usize,
    page: usize,
    limit: usize,
}

impl Window {
    pub(super) fn scroll(&mut self, rows: isize) {
        self.offset = self.offset.saturating_add_signed(rows).min(self.limit);
    }

    pub(super) fn navigate(&mut self, key: KeyCode) {
        self.offset = match key {
            KeyCode::Up => self.offset.saturating_sub(1),
            KeyCode::Down => self.offset + 1,
            KeyCode::PageUp => self.offset.saturating_sub(self.page),
            KeyCode::PageDown => self.offset + self.page,
            KeyCode::Home => 0,
            KeyCode::End => self.limit,
            _ => self.offset,
        }
        .min(self.limit);
    }

    pub(super) fn draw(
        &mut self,
        f: &mut Frame,
        c: &Chat,
        theme: &Theme,
        info: ConnectionInfo<'_>,
    ) {
        let area = f.area();
        if area.height < 3 || area.width == 0 {
            return;
        }
        let [header, body, footer] = Layout::vertical([Length(1), Min(1), Length(1)]).areas(area);
        f.render_widget(
            Block::default().style(Style::default().bg(rgb(theme.base)).fg(rgb(theme.ink))),
            area,
        );
        let width = usize::from(area.width);
        let state = match info.transport {
            "offline" => "Offline",
            "connecting" => "Connecting",
            _ if !c.login.ready => "Registering",
            _ if c.away => "Online · Away",
            _ => "Online",
        };
        let color = if state == "Offline" || info.transport == "PLAINTEXT" {
            theme.alert
        } else {
            theme.accent
        };
        let title = if width >= 45 {
            "  rustik   /   Server status"
        } else {
            " Status"
        };
        let gap = width.saturating_sub(title.width() + state.width() + 2);
        let top = Line::from(vec![
            Span::styled(
                title,
                Style::default()
                    .fg(rgb(theme.ink))
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(" ".repeat(gap)),
            Span::styled(
                state,
                Style::default().fg(rgb(color)).add_modifier(Modifier::BOLD),
            ),
        ]);
        f.render_widget(
            Paragraph::new(top).style(Style::default().bg(rgb(theme.panel))),
            header,
        );

        let mut lines = details(c, theme, &info, width);
        let status = &c.status;
        let heading = if status.receiving {
            "MOTD   ·   Receiving"
        } else {
            "MOTD   ·   Message of the day"
        };
        lines.push(Line::default());
        lines.push(Line::styled(
            format!("  {heading}"),
            Style::default()
                .fg(rgb(theme.accent))
                .add_modifier(Modifier::BOLD),
        ));
        if status.motd.is_empty() {
            let label = match info.transport {
                "offline" => "Disconnected",
                _ if status.unavailable => "No MOTD available",
                _ => "Waiting for the server",
            };
            lines.push(Line::styled(
                format!("  {label}"),
                Style::default().fg(rgb(theme.muted)),
            ));
        }
        for text in &status.motd {
            for mut row in wrap(text, width.saturating_sub(3).max(1), theme) {
                row.spans.insert(0, Span::raw("  "));
                lines.push(row);
            }
        }
        if status.truncated {
            lines.push(Line::styled(
                "  MOTD truncated",
                Style::default().fg(rgb(theme.alert)),
            ));
        }
        let at_end = self.limit != 0 && self.offset == self.limit;
        self.page = usize::from(body.height);
        self.limit = lines.len().saturating_sub(self.page);
        self.offset = if at_end {
            self.limit
        } else {
            self.offset.min(self.limit)
        };
        let range = if self.limit > 0 {
            format!(
                "{}–{} / {}  ",
                self.offset + 1,
                self.offset + self.page,
                lines.len()
            )
        } else {
            String::new()
        };
        let hints = if width >= 72 {
            "  Esc  Back   F3 Copy   ↑↓ Scroll   PgUp/PgDn   Home/End"
        } else if width >= 40 {
            " Esc  Back   PgUp/PgDn"
        } else {
            " Esc  Back"
        };
        let gap = width.saturating_sub(hints.width() + range.width());
        let visible: Vec<_> = lines
            .into_iter()
            .skip(self.offset)
            .take(self.page)
            .collect();
        f.render_widget(Paragraph::new(visible), body);
        f.render_widget(
            bar(
                theme,
                theme.muted,
                &format!("{hints}{}{range}", " ".repeat(gap)),
            ),
            footer,
        );
    }
}

fn field(theme: &Theme, (label, value): (&str, &str), width: usize) -> Vec<Line<'static>> {
    let color = match label {
        "SASL" if value.ends_with("· Failed") => theme.alert,
        "Transport" if value == "PLAINTEXT" => theme.alert,
        "Reason" => theme.alert,
        "Network" | "Nickname" => theme.accent,
        _ => theme.ink,
    };
    let value = if value.is_empty() {
        "—".into()
    } else {
        clean(value)
    };
    let label = Span::styled(
        format!("  {label:<11}"),
        Style::default().fg(rgb(theme.muted)),
    );
    let indent = if width > 18 { 13 } else { 0 };
    let mut lines = Vec::new();
    if indent == 0 {
        lines.push(Line::from(label.clone()));
    }
    for chunk in wrap(&value, width - indent, theme) {
        let prefix = if lines.is_empty() {
            label.clone()
        } else {
            Span::raw(" ".repeat(indent))
        };
        lines.push(Line::from(vec![
            prefix,
            Span::styled(chunk.to_string(), Style::default().fg(rgb(color))),
        ]));
    }
    lines
}

fn details(c: &Chat, theme: &Theme, info: &ConnectionInfo<'_>, width: usize) -> Vec<Line<'static>> {
    let s = &c.status;
    let active = !matches!(info.transport, "connecting" | "offline");
    let endpoint = if info.host.contains(':') {
        format!("[{}]:{}", info.host, info.port)
    } else {
        format!("{}:{}", info.host, info.port)
    };
    let sasl = match info.mechanism {
        None => "Disabled".into(),
        Some(mechanism) => {
            let state = if s.sasl_failed {
                "Failed"
            } else if !active {
                "Not started"
            } else {
                c.login.sasl_state().unwrap_or("Pending")
            };
            format!("{mechanism} · {state}")
        }
    };
    let count = |v: Option<u64>| v.map_or_else(|| "—".into(), |n| n.to_string());
    let account = c
        .login
        .account
        .as_deref()
        .unwrap_or(if c.login.account_reported {
            "Signed out"
        } else if active {
            "Not reported"
        } else {
            "—"
        });
    let transport = if active { info.transport } else { "—" };
    let mut rows = vec![Line::default()];
    if let Some(reason) = &s.disconnect_reason {
        rows.extend(field(theme, ("Reason", reason), width));
    }
    let mut pair = |a: (&str, &str), b: (&str, &str)| {
        if width < 76 {
            rows.extend(field(theme, a, width));
            rows.extend(field(theme, b, width));
            return;
        }
        let half = width / 2;
        let mut left = field(theme, a, half);
        let right = field(theme, b, width - half);
        left.resize_with(left.len().max(right.len()), Line::default);
        for (line, other) in left.iter_mut().zip(right) {
            line.push_span(Span::raw(" ".repeat(half.saturating_sub(line.width()))));
            line.spans.extend(other.spans);
        }
        rows.extend(left);
    };
    pair(
        ("Network", c.features.get("NETWORK", info.host)),
        ("Nickname", &c.nick),
    );
    pair(("Endpoint", &endpoint), ("SASL", &sasl));
    pair(("Transport", transport), ("Account", account));
    pair(("Server", &s.server), ("Version", &s.version));
    if s.local_users.is_some() || s.global_users.is_some() || s.channels.is_some() {
        let users = format!(
            "{} local · {} global",
            count(s.local_users),
            count(s.global_users)
        );
        pair(("Users", &users), ("Channels", &count(s.channels)));
    }
    rows.extend(field(
        theme,
        ("PONGs sent", &s.pongs_sent.to_string()),
        width,
    ));
    if s.external_hint {
        rows.extend(field(
            theme,
            (
                "EXTERNAL",
                "/cert setup to create a key pair and certificate",
            ),
            width,
        ));
    }
    for text in &s.saslserv {
        rows.extend(field(theme, ("SaslServ", text), width));
    }
    if !s.created.is_empty() {
        rows.push(Line::styled(
            format!("  {}", clip(&s.created, width.saturating_sub(3))),
            Style::default().fg(rgb(theme.muted)),
        ));
    }
    if !c.login.enabled.is_empty() {
        let caps = c
            .login
            .enabled
            .iter()
            .take(16)
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join("  ");
        let budget = width.saturating_sub(4);
        let mut summary = clip(&format!("CAP  {caps}"), budget);
        if summary.width() < caps.width() + 5 || c.login.enabled.len() > 16 {
            summary.push('…');
        }
        rows.push(Line::styled(
            format!("  {summary}"),
            Style::default().fg(rgb(theme.nick)),
        ));
    }
    rows
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{config::test_profile, login::Login, wire::Message};
    use ratatui::{Terminal, backend::TestBackend};

    fn screen(window: &mut Window, c: &Chat, transport: &str, width: u16) -> String {
        let theme = Theme::parse(crate::theme::STARTERS[0]).unwrap();
        let mut terminal = Terminal::new(TestBackend::new(width, 18)).unwrap();
        let info = ConnectionInfo {
            host: "irc.example.org",
            port: 6697,
            transport,
            mechanism: Some("EXTERNAL"),
        };
        terminal.draw(|f| window.draw(f, c, &theme, info)).unwrap();
        terminal
            .backend()
            .buffer()
            .content()
            .chunks(width as usize)
            .map(|row| row.iter().map(|cell| cell.symbol()).collect::<String>())
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn login() -> Chat {
        let profile = test_profile(
            r#"{"Server":"irc.example.org","Nick":"nick","Sasl":"EXTERNAL","SaslAuthzid":"private-id","ClientCertThumbprint":"abababababababababababababababababababababababababababababababab"}"#,
        );
        Chat::new("nick", profile.registration().unwrap().0)
    }

    #[test]
    fn saslserv_is_visible_in_status_without_changing_authentication() {
        let mut c = login();
        c.receive(&Message::parse(":SaslServ!svc@host NOTICE nick :Welcome Éva").unwrap())
            .unwrap();
        let view = screen(&mut Window::default(), &c, "TLS 1.3", 84);
        assert!(
            view.contains("SaslServ") && view.contains("Welcome Éva"),
            "{view}"
        );
        assert_eq!(c.buffers.len(), 1);
        assert!(c.login.account.is_none());
        c.reset_connection();
        assert!(c.status.saslserv.is_empty());
    }

    #[test]
    fn disconnect_remains_visible_after_clearing_history() {
        let mut c = login();
        c.status.disconnect_reason = Some("Server error: Ping timeout".into());
        c.status.pongs_sent = 7;
        c.input("/clear -all").unwrap();
        let view = screen(&mut Window::default(), &c, "offline", 84);
        assert!(
            view.contains("Ping timeout") && view.contains("PONGs sent") && view.contains('7'),
            "{view}"
        );
    }

    #[test]
    fn authentication_and_account_are_independent() {
        let mut window = Window::default();
        let mut c = login();
        let tls = "TLS 1.3 X25519MLKEM768";
        for (line, expected) in [
            (":irc CAP * LS :sasl=EXTERNAL", "Negotiating"),
            (":irc CAP * ACK :sasl", "Authenticating"),
            ("AUTHENTICATE +", "Authenticating"),
            (":irc 900 nick nick!a@b river :logged in", "Authenticating"),
            (":irc 903 nick :ok", "Succeeded"),
            (":irc 001 nick :hello", "Online"),
            (":irc 005 nick NETWORK=Lab :supported", "Lab"),
            (":irc 372 nick :Welcome 🌐", "Welcome"),
            (":irc 376 nick :end", "river"),
            (":irc 901 nick nick!a@b :logout", "Signed out"),
        ] {
            c.receive(&Message::parse(line).unwrap()).unwrap();
            let view = screen(&mut window, &c, tls, 92);
            assert!(view.contains(expected), "{view}");
            assert!(!view.contains("private-id") && !view.contains("key.pem"));
        }
        let view = screen(&mut window, &c, tls, 92);
        assert!(view.contains("EXTERNAL · Succeeded") && !view.contains("river"));
        c.reset_connection();
        let view = screen(&mut window, &c, "offline", 92);
        assert!(
            view.contains("Offline") && !view.contains("Welcome") && !view.contains("Succeeded")
        );
        let mut c = login();
        assert_eq!(
            c.receive(&Message::parse(":irc 904 nick :error").unwrap())
                .unwrap(),
            ["CAP END"]
        );
        let notice = c.current().log.back().unwrap();
        assert!(notice.body.contains("SASL EXTERNAL failed") && notice.body.contains("error"));
        c.receive(&Message::parse(":irc 001 nick :hello").unwrap())
            .unwrap();
        let view = screen(&mut window, &c, tls, 92);
        assert!(
            view.contains("EXTERNAL · Failed") && view.contains("Online"),
            "{view}"
        );
        c.reset_connection();
        assert!(screen(&mut window, &c, "offline", 92).contains("EXTERNAL · Failed"));
    }

    #[test]
    fn scroll_and_resize_preserve_safe_motd_text() {
        let mut c = Chat::new("nick", Login::default());
        for i in 0..40 {
            let text = format!(":s 372 nick :\x1b]0;bad\x07\x02Message-{i} 🌐");
            c.receive(&Message::parse(&text).unwrap()).unwrap();
        }
        let mut window = Window::default();
        for width in [1, 18, 39, 76, 100] {
            let view = screen(&mut window, &c, "PLAINTEXT", width);
            assert!(!view.contains(['\x1b', '\x07']));
        }
        window.navigate(KeyCode::PageDown);
        assert!(window.offset > 0);
        window.navigate(KeyCode::End);
        assert!(screen(&mut window, &c, "PLAINTEXT", 40).contains("Message-39"));
        window.navigate(KeyCode::Home);
        assert!(screen(&mut window, &c, "PLAINTEXT", 100).contains("Message-0 "));
        window.scroll(3);
        assert_eq!(window.offset, 3);
        window.scroll(1000);
        assert_eq!(window.offset, window.limit);
        window.scroll(-1000);
        assert_eq!(window.offset, 0);
        c.receive(&Message::parse(":s 422 nick :missing").unwrap())
            .unwrap();
        let view = screen(&mut window, &c, "PLAINTEXT", 80);
        assert!(view.contains("No MOTD available") && !view.contains("Message-0"));
    }
}
