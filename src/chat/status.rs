//! Server data belongs to one connection and is independent of scrollback.
use crate::wire::Message;
use std::collections::VecDeque;

const MAX_MOTD_LINES: usize = 256;
const MAX_MOTD_BYTES: usize = 64 * 1024;
const MAX_SASLSERV_LINES: usize = 16;

#[derive(Default)]
pub struct ServerStatus {
    pub open: bool,
    pub sasl_failed: bool,
    pub external_hint: bool,
    setup_offered: bool,
    pub saslserv: VecDeque<String>,
    pub disconnect_reason: Option<String>,
    pub pongs_sent: u64,
    pub server: String,
    origin: String,
    pub version: String,
    pub created: String,
    pub local_users: Option<u64>,
    pub global_users: Option<u64>,
    pub channels: Option<u64>,
    pub motd: Vec<String>,
    pub truncated: bool,
    pub unavailable: bool,
    pub receiving: bool,
    bytes: usize,
}

impl ServerStatus {
    pub fn offer_setup(&mut self, eligible: bool) -> bool {
        if !eligible {
            self.external_hint = false;
        } else if !self.setup_offered {
            self.setup_offered = true;
            self.external_hint = true;
            return true;
        }
        false
    }

    pub fn record_saslserv(&mut self, text: &str) {
        if self.saslserv.len() == MAX_SASLSERV_LINES {
            self.saslserv.pop_front();
        }
        self.saslserv.push_back(text.into());
    }

    pub fn disconnected(&mut self) {
        *self = Self {
            open: self.open,
            sasl_failed: self.sasl_failed,
            pongs_sent: self.pongs_sent,
            ..Self::default()
        };
    }

    fn begin_motd(&mut self) {
        self.motd.clear();
        self.bytes = 0;
        self.truncated = false;
        self.unavailable = false;
        self.receiving = true;
    }

    pub fn observe(&mut self, m: &Message<'_>) {
        match m.command.as_str() {
            "001" => {
                self.origin = m.source.into();
                self.server = m.source.into();
            }
            "004" if m.params.len() >= 3 => {
                self.server = m.arg(1).into();
                self.version = m.arg(2).into();
            }
            // /version, /lusers and /motd may target a different server.
            _ if !self.server.is_empty()
                && !m.source.is_empty()
                && !self.server.eq_ignore_ascii_case(m.source)
                && !self.origin.eq_ignore_ascii_case(m.source) => {}
            "003" => self.created = m.arg(1).into(),
            "351" if !m.arg(1).is_empty() => self.version = m.arg(1).into(),
            "254" => self.channels = m.arg(1).parse().ok(),
            "265" => self.local_users = m.arg(1).parse().ok(),
            "266" => self.global_users = m.arg(1).parse().ok(),
            "375" => self.begin_motd(),
            "372" if m.params.len() >= 2 => {
                if !self.receiving {
                    self.begin_motd();
                }
                let line = m.arg(1);
                if self.truncated
                    || self.motd.len() >= MAX_MOTD_LINES
                    || self.bytes + line.len() > MAX_MOTD_BYTES
                {
                    self.truncated = true;
                } else {
                    self.motd.push(line.into());
                    self.bytes += line.len();
                }
            }
            "376" => {
                self.receiving = false;
                self.unavailable = self.motd.is_empty();
            }
            "422" => {
                self.begin_motd();
                self.receiving = false;
                self.unavailable = true;
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{chat::Chat, commands::Action, login::Login};

    fn feed(c: &mut Chat, line: &str) {
        c.receive(&Message::parse(line).unwrap()).unwrap();
    }

    #[test]
    fn status_is_local_and_independent_of_active_buffer_and_scrollback() {
        let mut c = Chat::new("me", Login::default());
        c.input("/query Ada").unwrap();
        c.current_mut().draft = "unsent".into();
        assert_eq!(c.dispatch("/status").unwrap(), Action::Send(vec![]));
        assert!(c.status.open && c.dispatch("/status other").is_err());
        assert_eq!(c.current().draft, "unsent");
        for line in [
            ":irc.test 001 me :Hi",
            ":irc.test 004 me irc.test v1 i o",
            ":irc.test 254 me 47 :channels",
            ":irc.test 265 me 50 55 :local",
            ":irc.test 266 me 73 85 :global",
            ":irc.test 375 me :start",
            ":irc.test 372 me :🌐 Welcome",
            ":irc.test 376 me :end",
            ":elsewhere 422 me :missing",
        ] {
            feed(&mut c, line);
        }
        c.input("/clear -all").unwrap();
        assert_eq!(c.status.motd, ["🌐 Welcome"]);
        assert_eq!(c.status.version, "v1");
        assert_eq!(c.status.channels, Some(47));
        assert_eq!(c.status.local_users, Some(50));
        assert_eq!(c.status.global_users, Some(73));
        feed(&mut c, ":irc.test 375 me :start");
        for _ in 0..300 {
            feed(&mut c, ":irc.test 372 me :new");
        }
        assert!(c.status.truncated);
        assert_eq!(c.status.motd.len(), MAX_MOTD_LINES);
        feed(&mut c, ":irc.test 422 me :missing");
        assert!(c.status.unavailable && c.status.motd.is_empty());
        feed(&mut c, ":irc.test 372 me :fresh");
        assert_eq!(c.status.motd, ["fresh"]);
        c.reset_connection();
        assert!(c.status.open && c.status.server.is_empty() && c.status.motd.is_empty());
    }
}
