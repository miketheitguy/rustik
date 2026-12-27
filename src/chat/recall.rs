//! Submitted input belongs to the originating conversation, even if dispatch
//! subsequently opens another buffer or switches connections.
use super::{Buffer, Chat, VecDeque};
use zeroize::{Zeroize, Zeroizing};

const MAX_LINES: usize = 100;
const MAX_BYTES: usize = 32 * 1024;

#[derive(Default)]
pub(super) struct Recall {
    lines: VecDeque<Zeroizing<String>>,
    bytes: usize,
    browsing: Option<Browse>,
}

struct Browse {
    index: usize,
    draft: Zeroizing<String>,
    cursor: usize,
}

impl Chat {
    pub fn take_input(&mut self) -> String {
        let line = std::mem::take(&mut self.current_mut().draft);
        let keep = !line.trim().is_empty() && self.recallable(&line);
        let history = &mut self.current_mut().recall;
        history.browsing = None;
        if keep && history.lines.back().is_none_or(|last| **last != line) {
            history.bytes += line.len();
            history.lines.push_back(Zeroizing::new(line.clone()));
            while history.lines.len() > MAX_LINES || history.bytes > MAX_BYTES {
                let Some(old) = history.lines.pop_front() else {
                    break;
                };
                history.bytes -= old.len();
            }
        }
        line
    }
}

impl Buffer {
    pub fn browse_input(&mut self, cursor: &mut usize, older: bool) {
        let history = &mut self.recall;
        let index = match (&history.browsing, older) {
            (None, false) => return,
            (None, true) => history.lines.len().checked_sub(1),
            (Some(b), true) => b.index.checked_sub(1),
            (Some(b), false) => Some(b.index + 1),
        };
        let Some(index) = index else { return };
        let Some(line) = history.lines.get(index) else {
            self.restore_input(cursor);
            return;
        };
        if let Some(b) = &mut history.browsing {
            b.index = index;
            self.draft.zeroize();
        } else {
            history.browsing = Some(Browse {
                index,
                draft: Zeroizing::new(std::mem::take(&mut self.draft)),
                cursor: *cursor,
            });
        }
        self.draft.push_str(line);
        *cursor = self.draft.len();
    }

    pub fn restore_input(&mut self, cursor: &mut usize) {
        if let Some(position) = self.restore_draft() {
            *cursor = position;
        }
    }

    fn restore_draft(&mut self) -> Option<usize> {
        let mut b = self.recall.browsing.take()?;
        self.draft.zeroize();
        self.draft = std::mem::take(&mut *b.draft);
        Some(b.cursor)
    }

    pub fn clear_draft(&mut self) {
        self.recall.browsing = None;
        self.draft.zeroize();
    }

    pub(super) fn clear_recall(&mut self) {
        // /clear -all can run while another buffer is browsing.
        self.restore_draft();
        self.recall = Recall::default();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::login::Login;

    fn submit(chat: &mut Chat, line: &str) {
        chat.current_mut().draft = line.into();
        assert_eq!(chat.take_input(), line);
    }

    #[test]
    fn browse_and_restore_utf8_draft_without_editing_history() {
        let mut c = Chat::new("me", Login::default());
        for line in ["first", "🌍 café", "🌍 café", "", "   "] {
            submit(&mut c, line);
        }
        let b = c.current_mut();
        let mut cursor = "界".len();
        b.draft = "界! 🎉".into();
        b.browse_input(&mut cursor, false);
        assert_eq!(b.draft, "界! 🎉");
        b.browse_input(&mut cursor, true);
        assert_eq!(b.draft, "🌍 café");
        assert_eq!(cursor, b.draft.len());
        b.draft.push('X');
        b.browse_input(&mut cursor, true);
        b.browse_input(&mut cursor, true);
        assert_eq!(b.draft, "first");
        b.browse_input(&mut cursor, false);
        assert_eq!(b.draft, "🌍 café");
        b.browse_input(&mut cursor, false);
        assert_eq!(b.draft, "界! 🎉");
        assert_eq!(cursor, "界".len());
        b.browse_input(&mut cursor, true);
        b.restore_input(&mut cursor);
        assert_eq!(b.draft, "界! 🎉");
        assert_eq!(cursor, "界".len());
        b.browse_input(&mut cursor, true);
        b.clear_draft();
        b.browse_input(&mut cursor, false);
        assert!(b.draft.is_empty());
    }

    #[test]
    fn recall_stays_with_each_buffer_across_switches_and_reconnects() {
        let mut c = Chat::new("me", Login::default());
        let channel = c.open("#lab").unwrap();
        let query = c.open("Ada").unwrap();
        for (index, line) in [(0, "/join #lab"), (channel, "public"), (query, "private")] {
            c.select(index);
            submit(&mut c, line);
        }
        let mut cursor = 0;
        c.current_mut().draft = "unfinished".into();
        c.current_mut().browse_input(&mut cursor, true);
        assert_eq!(c.current().draft, "private");
        c.reset_connection();
        c.select(channel);
        c.current_mut().browse_input(&mut cursor, true);
        assert_eq!(c.current().draft, "public");
        c.current_mut().draft.push('!');
        assert_eq!(c.take_input(), "public!");
        c.current_mut().browse_input(&mut cursor, true);
        assert_eq!(c.current().draft, "public!");
        c.current_mut().browse_input(&mut cursor, true);
        assert_eq!(c.current().draft, "public");
        c.dispatch("/clear").unwrap();
        assert!(c.current().recall.lines.is_empty());
        c.select(0);
        c.current_mut().browse_input(&mut cursor, true);
        assert_eq!(c.current().draft, "/join #lab");
        c.dispatch("/clear -all").unwrap();
        assert_eq!(c.buffers[query].draft, "unfinished");
        assert!(c.buffers.iter().all(|b| b.recall.lines.is_empty()));
        let mut other = Chat::new("me", Login::default());
        other.open("#lab").unwrap();
        other.select(channel);
        other.current_mut().browse_input(&mut cursor, true);
        assert!(other.current().draft.is_empty());
    }

    #[test]
    fn secrets_and_failed_alias_expansions_never_enter_recall() {
        let mut c = Chat::new("me", Login::default());
        c.dispatch("/alias s /ns $*").unwrap();
        c.dispatch("/alias needs /msg Ada $2").unwrap();
        for line in [
            "/ns HELP CERT",
            "/s IDENTIFY dummy",
            "/needs dummy",
            "/mSg NickServ LOGIN user dummy",
            "/ns SET PASSWORD dummy",
            "/pass dummy",
            "/oper user dummy",
            "/authenticate ZGF0YQ==",
            "/quote @label=a PASS dummy",
            "/raw PRIVMSG NickServ :ID dummy",
            "/join #room dummy",
            "/mode #room +k dummy",
            "/set password dummy",
            "/connect ircs://user:dummy@host",
            "/identify dummy",
        ] {
            submit(&mut c, line);
        }
        assert_eq!(c.current().recall.lines.len(), 1);
        assert_eq!(c.current().recall.lines[0].as_str(), "/ns HELP CERT");
        let nickserv = c.open("NickServ").unwrap();
        c.select(nickserv);
        submit(&mut c, "IDENTIFY dummy");
        submit(&mut c, "/say register dummy");
        assert!(c.current().recall.lines.is_empty());
    }

    #[test]
    fn bounds_by_count_and_utf8_bytes() {
        let mut c = Chat::new("me", Login::default());
        for i in 0..=MAX_LINES {
            submit(&mut c, &i.to_string());
        }
        assert_eq!(c.current().recall.lines.len(), MAX_LINES);
        assert_eq!(c.current().recall.lines[0].as_str(), "1");
        for ch in ["🌐", "🌍", "🌎", "🌏", "🌙"] {
            submit(&mut c, &ch.repeat(2048));
        }
        assert_eq!(c.current().recall.bytes, MAX_BYTES);
        assert_eq!(c.current().recall.lines.len(), 4);
    }
}
