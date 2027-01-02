//! ConPTY can send a key-up between the two halves of a UTF-16 pair.
//! Filter releases before decoding to avoid losing supplementary characters.
mod vt;
use crossterm::event::{
    Event, KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind,
};
use crossterm_winapi::{
    Console, ConsoleMode, EventFlags, Handle, InputRecord, KeyEventRecord,
    MouseEvent as NativeMouse,
};
use std::{io, time::Duration};
use winapi::um::{
    wincon::{
        ENABLE_VIRTUAL_TERMINAL_INPUT, LEFT_ALT_PRESSED, LEFT_CTRL_PRESSED, RIGHT_ALT_PRESSED,
        RIGHT_CTRL_PRESSED, SHIFT_PRESSED,
    },
    winuser::{
        VK_BACK, VK_DELETE, VK_DOWN, VK_END, VK_ESCAPE, VK_F2, VK_F3, VK_F4, VK_HOME, VK_LEFT,
        VK_MENU, VK_NEXT, VK_PRIOR, VK_RETURN, VK_RIGHT, VK_TAB, VK_UP,
    },
};

pub struct Input {
    console: Console,
    decoder: vt::Decoder,
    repeat: Option<(KeyEventRecord, u16)>,
}

impl Input {
    pub fn new() -> io::Result<Self> {
        // EnableMouseCapture saved the prior console mode and restores it on exit.
        // Without VT input, ConPTY consumes the bracketed paste delimiters.
        let mode = ConsoleMode::from(Handle::current_in_handle()?);
        mode.set_mode(mode.mode()? | ENABLE_VIRTUAL_TERMINAL_INPUT)?;
        Ok(Self {
            console: Console::from(Handle::current_in_handle()?),
            decoder: vt::Decoder::default(),
            repeat: None,
        })
    }

    pub async fn next(&mut self) -> Option<io::Result<Event>> {
        loop {
            match self.read() {
                Ok(None) => tokio::time::sleep(Duration::from_millis(10)).await,
                Ok(Some(event)) => return Some(Ok(event)),
                Err(e) => return Some(Err(e)),
            }
        }
    }

    fn read(&mut self) -> io::Result<Option<Event>> {
        let mut pending = self.console.number_of_console_input_events()?;
        for _ in 0..128 {
            let record = if let Some((key, left)) = self.repeat.take() {
                if left > 1 {
                    self.repeat = Some((key.clone(), left - 1));
                }
                InputRecord::KeyEvent(key)
            } else {
                if pending == 0 {
                    return Ok(self.decoder.idle());
                }
                pending -= 1;
                let input = self.console.read_single_input_event()?;
                if let InputRecord::KeyEvent(k) = &input
                    && k.key_down
                    && k.repeat_count > 1
                {
                    self.repeat = Some((k.clone(), k.repeat_count - 1));
                }
                input
            };
            match record {
                InputRecord::WindowBufferSizeEvent(e) => {
                    return Ok(Some(Event::Resize(e.size.x as u16, e.size.y as u16)));
                }
                InputRecord::MouseEvent(m) if !self.decoder.pasting() => {
                    if let Some(event) = mouse(m) {
                        return Ok(Some(Event::Mouse(event)));
                    }
                }
                InputRecord::KeyEvent(k) => {
                    if let Some(event) = self.key(&k) {
                        return Ok(Some(event));
                    }
                }
                _ => {}
            }
        }
        Ok(None)
    }

    fn key(&mut self, k: &KeyEventRecord) -> Option<Event> {
        let vk = i32::from(k.virtual_key_code);
        if !k.key_down && !(vk == VK_MENU && k.u_char != 0) {
            return None;
        }
        if k.u_char != 0 {
            return self.decoder.unit(k.u_char);
        }
        if self.decoder.pasting() {
            return None;
        }
        // Some console hosts still supply native virtual keys for navigation.
        let code = match vk {
            VK_F2 => KeyCode::F(2),
            VK_F3 => KeyCode::F(3),
            VK_F4 => KeyCode::F(4),
            VK_ESCAPE => KeyCode::Esc,
            VK_UP => KeyCode::Up,
            VK_DOWN => KeyCode::Down,
            VK_LEFT => KeyCode::Left,
            VK_RIGHT => KeyCode::Right,
            VK_HOME => KeyCode::Home,
            VK_END => KeyCode::End,
            VK_DELETE => KeyCode::Delete,
            VK_BACK => KeyCode::Backspace,
            VK_RETURN => KeyCode::Enter,
            VK_PRIOR => KeyCode::PageUp,
            VK_NEXT => KeyCode::PageDown,
            VK_TAB if k.control_key_state.has_state(SHIFT_PRESSED) => KeyCode::BackTab,
            VK_TAB => KeyCode::Tab,
            _ => return None,
        };
        let modifiers = if matches!(code, KeyCode::Up | KeyCode::Down)
            && k.control_key_state
                .has_state(LEFT_CTRL_PRESSED | RIGHT_CTRL_PRESSED)
        {
            KeyModifiers::CONTROL
        } else {
            KeyModifiers::NONE
        };
        Some(Event::Key(KeyEvent::new(code, modifiers)))
    }
}

fn mouse(m: NativeMouse) -> Option<MouseEvent> {
    let buttons = m.button_state;
    let kind = match m.event_flags {
        EventFlags::MouseWheeled => match buttons.state() >> 16 {
            1.. => MouseEventKind::ScrollUp,
            ..=-1 => MouseEventKind::ScrollDown,
            _ => return None,
        },
        EventFlags::PressOrRelease | EventFlags::DoubleClick if buttons.left_button() => {
            MouseEventKind::Down(MouseButton::Left)
        }
        EventFlags::PressOrRelease if buttons.release_button() => {
            MouseEventKind::Up(MouseButton::Left)
        }
        EventFlags::MouseMoved if buttons.left_button() => MouseEventKind::Drag(MouseButton::Left),
        _ => return None,
    };
    let mut modifiers = KeyModifiers::NONE;
    for (flag, modifier) in [
        (SHIFT_PRESSED, KeyModifiers::SHIFT),
        (
            LEFT_CTRL_PRESSED | RIGHT_CTRL_PRESSED,
            KeyModifiers::CONTROL,
        ),
        (LEFT_ALT_PRESSED | RIGHT_ALT_PRESSED, KeyModifiers::ALT),
    ] {
        if m.control_key_state.has_state(flag) {
            modifiers.insert(modifier);
        }
    }
    Some(MouseEvent {
        kind,
        column: m.mouse_position.x.try_into().ok()?,
        row: m.mouse_position.y.try_into().ok()?,
        modifiers,
    })
}
