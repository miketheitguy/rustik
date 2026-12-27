use crossterm::event::{MouseButton::Left, MouseEvent, MouseEventKind};
use ratatui::layout::Rect;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Pane {
    History,
    Older,
    Newer,
    Nicks,
    Status,
    Export,
}

#[derive(Default)]
pub(super) struct View {
    pub history: Rect,
    pub nicks: Rect,
    pub older: Rect,
    pub newer: Rect,
    pub anchor: (usize, usize),
}

impl View {
    pub fn hit(&self, event: MouseEvent) -> Option<Pane> {
        let pos = (event.column, event.row).into();
        if self.nicks.contains(pos) {
            Some(Pane::Nicks)
        } else if self.history.contains(pos) {
            Some(Pane::History)
        } else if self.older.contains(pos) {
            Some(Pane::Older)
        } else if self.newer.contains(pos) {
            Some(Pane::Newer)
        } else {
            None
        }
    }
}

#[derive(Default)]
pub(super) struct Pointer {
    drag: Option<(Pane, u16)>,
}

impl Pointer {
    // Positive rows move toward newer content. Keep a swipe in the pane
    // where it started, even if the pointer crosses the divider.
    pub fn motion(&mut self, event: MouseEvent, hit: Option<Pane>) -> Option<(Pane, isize)> {
        use MouseEventKind::*;
        if !event.modifiers.is_empty() {
            self.drag = None;
            return None;
        }
        match event.kind {
            ScrollUp | ScrollDown => {
                self.drag = None;
                Some((hit?, if event.kind == ScrollUp { -3 } else { 3 }))
            }
            Down(Left) => {
                self.drag = hit.map(|pane| (pane, event.row));
                None
            }
            Drag(Left) | Up(Left) => {
                let (pane, previous) = self.drag.take()?;
                if matches!(pane, Pane::Older | Pane::Newer) {
                    return (event.kind == Up(Left) && hit == Some(pane))
                        .then_some((pane, if pane == Pane::Older { -8 } else { 8 }));
                }
                if event.kind == Drag(Left) {
                    self.drag = Some((pane, event.row));
                }
                (previous != event.row).then_some((pane, previous as isize - event.row as isize))
            }
            _ => None,
        }
    }
}
