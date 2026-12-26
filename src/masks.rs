//! Channel list modes are server-owned. Maintain a bounded view, never
//! infer authorization or remaining server capacity from its contents.
use crate::{features::Features, wire::Message};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Default)]
pub struct Masks {
    live: BTreeMap<char, BTreeSet<String>>,
    pending: BTreeMap<char, Snapshot>,
    incomplete: bool,
}

#[derive(Default)]
struct Snapshot {
    rows: BTreeSet<String>,
    changes: BTreeMap<String, bool>,
}

impl Masks {
    fn room(&mut self) -> bool {
        let live: usize = self.live.values().map(BTreeSet::len).sum();
        let pending: usize = self
            .pending
            .values()
            .map(|s| s.rows.len() + s.changes.len())
            .sum();
        if live + pending >= 2048 {
            self.incomplete = true;
            return false;
        }
        true
    }

    pub fn begin(&mut self, mode: char) {
        self.pending.insert(mode, Snapshot::default());
    }

    pub fn change(&mut self, mode: char, mask: &str, add: bool) {
        if mask.is_empty() {
            return;
        }
        if add {
            if self.room() {
                self.live.entry(mode).or_default().insert(mask.into());
            }
        } else if let Some(list) = self.live.get_mut(&mode) {
            list.remove(mask);
        }
        if self.pending.contains_key(&mode)
            && self.room()
            && let Some(snapshot) = self.pending.get_mut(&mode)
        {
            snapshot.changes.insert(mask.into(), add);
        }
    }

    pub fn receive(&mut self, f: &Features, m: &Message<'_>) {
        let (mode, end) = match m.command.as_str() {
            "346" | "347" => (f.exception(true), m.command == "347"),
            "348" | "349" => (f.exception(false), m.command == "349"),
            "367" | "368" => ('b', m.command == "368"),
            _ => return,
        };
        if end {
            let mut snapshot = self.pending.remove(&mode).unwrap_or_default();
            for (mask, enabled) in snapshot.changes {
                if enabled {
                    snapshot.rows.insert(mask);
                } else {
                    snapshot.rows.remove(&mask);
                }
            }
            self.live.insert(mode, snapshot.rows);
        } else if !m.arg(2).is_empty() && self.room() {
            self.pending
                .entry(mode)
                .or_default()
                .rows
                .insert(m.arg(2).into());
        }
    }

    pub fn lines(&self) -> Vec<String> {
        let mut lines: Vec<_> = self
            .live
            .iter()
            .flat_map(|(mode, list)| list.iter().map(move |mask| format!("+{mode} {mask}")))
            .collect();
        if lines.is_empty() {
            lines.push("No cached masks. Query with /ban, /except or /invex".into());
        }
        if self.incomplete {
            lines.push("Mask cache limit reached. See server replies for additional masks.".into());
        }
        lines
    }
}
