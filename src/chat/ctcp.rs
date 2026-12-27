//! Whole-body CTCP frames, https://modern.ircdocs.horse/ctcp.html
use super::Chat;
use crate::wire::{Message, validate};
use anyhow::{Result, ensure};
use std::{
    collections::VecDeque,
    time::{Duration, Instant},
};
use time::OffsetDateTime;

const VERSION: &str = concat!("rustik ", env!("CARGO_PKG_VERSION"));
const SUPPORTED: &str = "ACTION CLIENTINFO FINGER PING TIME USERINFO VERSION";

#[derive(Default)]
pub(super) struct State {
    replies: VecDeque<Instant>,
    pings: VecDeque<(String, String, Instant)>,
}

pub(super) struct Frame<'a> {
    pub command: &'a str,
    pub params: &'a str,
}

pub(super) fn parse(body: &str) -> Option<Frame<'_>> {
    let body = body.strip_prefix('\x01')?;
    let body = body.strip_suffix('\x01').unwrap_or(body);
    if body.is_empty() || body.starts_with(' ') || body.contains(['\x01', '\0', '\r', '\n']) {
        return None;
    }
    let (command, params) = match body.split_once(' ') {
        Some((verb, "")) if !verb.eq_ignore_ascii_case("ACTION") => return None,
        Some(pair) => pair,
        None => (body, ""),
    };
    Some(Frame { command, params })
}

fn encode(target: &str, command: &str, params: &str, reply: bool) -> Result<String> {
    let verb = if reply { "NOTICE" } else { "PRIVMSG" };
    let sep = if params.is_empty() { "" } else { " " };
    let line = format!("{verb} {target} :\x01{command}{sep}{params}\x01");
    validate(&line)?;
    Ok(line)
}

fn utc_time() -> String {
    let now = OffsetDateTime::now_utc();
    format!(
        "{}T{:02}:{:02}:{:02}Z",
        now.date(),
        now.hour(),
        now.minute(),
        now.second()
    )
}

impl Chat {
    fn private_ctcp_target(&self, nick: &str) -> bool {
        !nick.is_empty()
            && !nick.contains([',', ':', '.', '#', '&', '$', '*', '?', '!', '@', '%'])
            && !nick.chars().any(|c| c.is_control() || c.is_whitespace())
            && !self.features.channel(self.features.target(nick))
            && self.features.check_target(nick).is_ok()
    }
    pub(crate) fn send_ctcp(
        &mut self,
        target: &str,
        verb: &str,
        params: &str,
        reply: bool,
    ) -> Result<Vec<String>> {
        ensure!(
            !verb.is_empty() && !verb.chars().any(char::is_control),
            "Use /ctcp nick command [text] · /ctcp for examples"
        );
        self.features.check_target(target)?;
        ensure!(
            self.features
                .target_limit(if reply { "NOTICE" } else { "PRIVMSG" })
                > 0,
            "Message type disabled by server"
        );
        ensure!(
            !reply || self.private_ctcp_target(target),
            "Send CTCP replies privately"
        );
        ensure!(
            !reply || !verb.eq_ignore_ascii_case("ACTION"),
            "ACTION is sent with /me or /ctcp"
        );
        let command = verb.to_ascii_uppercase();
        let ping = !reply && command == "PING";
        let token;
        let params = if ping && params.is_empty() {
            token = OffsetDateTime::now_utc().unix_timestamp_nanos().to_string();
            token.as_str()
        } else {
            params
        };
        let line = encode(target, &command, params, reply)?;
        if ping && !self.features.channel(self.features.target(target)) {
            if self.ctcp.pings.len() >= 32 {
                self.ctcp.pings.pop_front();
            }
            self.ctcp
                .pings
                .push_back((target.into(), params.into(), Instant::now()));
        }
        if !self.login.enabled.contains("echo-message") {
            let kind = if reply { "reply" } else { "query" };
            self.info(format!("CTCP {command} {kind} sent to {target}"));
        }
        Ok(vec![line])
    }

    pub(super) fn receive_ctcp(
        &mut self,
        m: &Message<'_>,
        frame: Frame<'_>,
        time: Option<&str>,
    ) -> Option<String> {
        let nick = m.nick();
        let target = self.features.target(m.arg(0));
        let ours = self.features.same(nick, &self.nick);
        let private = self.features.same(target, &self.nick);
        let command = frame.command.to_ascii_uppercase();
        let reply = m.command == "NOTICE";
        let kind = if reply { "reply" } else { "query" };
        let mut text = if ours {
            format!("{command} {kind} sent to {target}")
        } else if command == "DCC" {
            format!("DCC from {nick} ignored · direct connections disabled")
        } else {
            format!("{command} {kind} from {nick}  {}", frame.params)
        };
        let now = Instant::now();
        if reply && private && !ours && command == "PING" {
            self.ctcp
                .pings
                .retain(|(_, _, sent)| now.duration_since(*sent) < Duration::from_secs(120));
            if let Some(i) =
                self.ctcp.pings.iter().position(|(who, token, _)| {
                    self.features.same(nick, who) && token == frame.params
                })
                && let Some((_, _, sent)) = self.ctcp.pings.remove(i)
            {
                text = format!(
                    "PING reply from {nick} · {} ms",
                    now.duration_since(sent).as_millis()
                );
            }
        }
        // Never allocate query windows in response to unsolicited metadata.
        let buffer = if private {
            self.index(nick)
        } else {
            self.index(target)
        };
        let i = buffer.unwrap_or(if reply || ours { self.active } else { 0 });
        self.log(i, "CTCP", crate::style::clean(&text), time);

        // Only answer live queries. Never reflect a forged prefix to a mask,
        // channel, service address, or multiple recipients.
        if reply
            || ours
            || !self.login.ready
            || m.params.len() != 2
            || (!private
                && !(self.features.channel(target)
                    && self.index(target).is_some_and(|i| self.buffers[i].joined)))
            || !self.private_ctcp_target(nick)
            || self.features.target_limit("NOTICE") == 0
        {
            return None;
        }
        let timestamp;
        let params = match (command.as_str(), frame.params) {
            ("PING", payload) if !payload.is_empty() => payload,
            ("CLIENTINFO", "") => SUPPORTED,
            // Keep both responses independent of the user's profile and activity.
            ("FINGER" | "USERINFO", "") => "Private",
            ("VERSION", "") => VERSION,
            ("TIME", "") => {
                timestamp = utc_time();
                &timestamp
            }
            _ => return None,
        };
        let line = encode(nick, &command, params, true).ok()?;
        // One connection-wide budget also bounds replies to rotating nicknames.
        self.ctcp
            .replies
            .retain(|sent| now.duration_since(*sent) < Duration::from_secs(10));
        if self.ctcp.replies.len() >= 6 {
            return None;
        }
        self.ctcp.replies.push_back(now);
        Some(line)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::login::Login;

    #[test]
    fn mutated_ctcp_frames_cannot_smuggle_delimiters() {
        crate::mutations::exercise(b"\x01PING example token\x01", |data| {
            if let Ok(body) = std::str::from_utf8(data)
                && let Some(frame) = parse(body)
            {
                for field in [frame.command, frame.params] {
                    assert!(!field.contains(['\0', '\x01', '\r', '\n']));
                }
            }
        });
    }

    fn receive(chat: &mut Chat, line: &str) -> Vec<String> {
        chat.receive(&Message::parse(line).unwrap()).unwrap()
    }

    fn online() -> Chat {
        let mut c = Chat::new("me", Login::default());
        receive(&mut c, ":s 001 me :welcome");
        c
    }

    #[test]
    fn private_replies_preserve_ping_and_report_only_client_metadata() {
        let mut c = online();
        assert_eq!(
            receive(&mut c, ":Ada!x@y PRIVMSG me :\x01pIng  λ  東京  "),
            ["NOTICE Ada :\x01PING  λ  東京  \x01"]
        );
        assert_eq!(
            receive(&mut c, ":Ada PRIVMSG me :\x01VERSION\x01"),
            [format!("NOTICE Ada :\x01VERSION {VERSION}\x01")]
        );
        assert_eq!(
            receive(&mut c, ":Ada PRIVMSG me :\x01CLIENTINFO"),
            [format!("NOTICE Ada :\x01CLIENTINFO {SUPPORTED}\x01")]
        );
        let response = receive(&mut c, ":Ada PRIVMSG me :\x01TIME\x01");
        assert!(response[0].starts_with("NOTICE Ada :\x01TIME ") && response[0].ends_with("Z\x01"));
        assert_eq!(c.buffers.len(), 1);
        receive(&mut c, ":me JOIN #room");
        assert_eq!(
            receive(&mut c, ":Bob!a@h PRIVMSG #room :\x01PING a b\x01"),
            ["NOTICE Bob :\x01PING a b\x01"]
        );
    }

    #[test]
    fn personal_metadata_replies_are_constant_and_private() {
        let mut c = online();
        receive(&mut c, ":s 900 me me!user@host SecretAccount :logged in");
        receive(&mut c, ":me JOIN #room");
        for command in ["FINGER", "USERINFO"] {
            let query = command.to_ascii_lowercase();
            for target in ["me", "#room"] {
                let line = format!(":Ada!x@y PRIVMSG {target} :\x01{query}\x01");
                assert_eq!(
                    receive(&mut c, &line),
                    [format!("NOTICE Ada :\x01{command} Private\x01")]
                );
            }
            for line in [
                format!(":Ada NOTICE me :\x01{command} Private\x01"),
                format!(":Ada PRIVMSG me :\x01{command} unexpected\x01"),
                format!(":me PRIVMSG #room :\x01{command}\x01"),
            ] {
                assert!(receive(&mut c, &line).is_empty());
            }
        }
        assert_eq!(c.ctcp.replies.len(), 4);
        assert_eq!(c.buffers.len(), 2);
    }

    #[test]
    fn actions_with_and_without_parameters_or_delimiters() {
        let mut c = online();
        for (body, expected) in [
            ("\x01action waves", "Ada waves"),
            ("\x01ACTION\x01", "Ada"),
            ("\x01ACTION \x01", "Ada"),
        ] {
            assert!(receive(&mut c, &format!(":Ada PRIVMSG me :{body}")).is_empty());
            let entry = c.buffers[1].log.back().unwrap();
            assert_eq!(entry.sender, "*");
            assert_eq!(entry.body, expected);
        }
        assert_eq!(
            c.input("/ctcp Ada ACTION").unwrap(),
            ["PRIVMSG Ada :\x01ACTION \x01"]
        );
    }

    #[test]
    fn no_reflection_from_invalid_or_unintended_queries() {
        let mut c = online();
        c.ignores.push("noise".into());
        for line in [
            ":Ada NOTICE me :\x01PING hi\x01",
            ":me!x@y PRIVMSG Ada :\x01VERSION\x01",
            ":noise!x@y PRIVMSG me :\x01VERSION\x01",
            ":Ada PRIVMSG other :\x01VERSION\x01",
            ":Ada PRIVMSG #unjoined :\x01TIME\x01",
            ":Ada PRIVMSG me :\x01VERSION extra\x01",
            ":Ada PRIVMSG me :\x01PING\x01",
            ":Ada PRIVMSG me :\x01DCC SEND a 1 2\x01",
            ":Ada PRIVMSG me :\x01VERSION\x01\x01PING foo\x01",
            ":Ada PRIVMSG me :hello \x01VERSION\x01",
            ":Ada PRIVMSG me :\x01VERSION\x01 hi",
            ":bad,other!x@y PRIVMSG me :\x01VERSION\x01",
            ":#lab!x@y PRIVMSG me :\x01VERSION\x01",
            ":server.test PRIVMSG me :\x01PING hi\x01",
            "PRIVMSG me :\x01VERSION\x01",
        ] {
            assert!(receive(&mut c, line).is_empty(), "{line}");
        }
        assert!(c.ctcp.replies.is_empty());
    }

    #[test]
    fn outgoing_requests_replies_and_matching_latency() {
        let mut c = online();
        assert_eq!(
            c.input("/ctcp Ada version").unwrap(),
            ["PRIVMSG Ada :\x01VERSION\x01"]
        );
        assert_eq!(
            c.input("/ctcpreply Bob PING one  two").unwrap(),
            ["NOTICE Bob :\x01PING one  two\x01"]
        );
        let ping = c.input("/ctcp Ada ping").unwrap().remove(0);
        let token = ping
            .strip_prefix("PRIVMSG Ada :\x01PING ")
            .unwrap()
            .strip_suffix('\x01')
            .unwrap();
        assert!(!token.is_empty());
        receive(&mut c, &format!(":Bob NOTICE me :\x01PING {token}\x01"));
        assert_eq!(c.ctcp.pings.len(), 1);
        receive(&mut c, &format!(":ada NOTICE me :\x01PING {token}\x01"));
        assert!(c.ctcp.pings.is_empty());
        assert!(c.current().log.back().unwrap().body.ends_with(" ms"));
        for line in [
            "/ctcp Ada,Bob VERSION",
            "/ctcp Ada TIME\x01PING",
            "/ctcpreply #lab TIME now",
            "/ctcpreply $mask VERSION foo",
        ] {
            assert!(c.input(line).is_err());
        }
        assert!(
            c.input(&format!("/ctcp Ada PING {}", "🌐".repeat(130)))
                .is_err()
        );
    }

    #[test]
    fn budget_limits_rotating_senders_without_breaking_keepalives() {
        let mut c = online();
        for i in 0..12 {
            let out = receive(&mut c, &format!(":nick{i} PRIVMSG me :\x01VERSION\x01"));
            assert_eq!(out.len(), usize::from(i < 6));
        }
        assert_eq!(receive(&mut c, "PING :server"), ["PONG :server"]);
        c.reset_connection();
        assert!(c.ctcp.replies.is_empty());
        assert!(receive(&mut c, ":Bob PRIVMSG me :\x01VERSION\x01").is_empty());
    }
}
