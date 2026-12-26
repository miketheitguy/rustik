//! ConPTY can send a key-up between the two halves of a UTF-16 pair.
//! Filter releases before decoding to avoid losing supplementary characters.
use crossterm::event::{Event, KeyCode, KeyEvent, KeyModifiers};
use crossterm_winapi::{Console, Handle, InputRecord, KeyEventRecord};
use std::{io, time::Duration};
use winapi::um::{
    wincon::SHIFT_PRESSED,
    winuser::{
        VK_BACK, VK_DELETE, VK_DOWN, VK_END, VK_ESCAPE, VK_F2, VK_HOME, VK_LEFT, VK_MENU, VK_NEXT,
        VK_PRIOR, VK_RETURN, VK_RIGHT, VK_TAB, VK_UP,
    },
};

pub struct Input {
    console: Console,
    high: Option<u16>,
    repeat: Option<(KeyEvent, u16)>,
}

impl Input {
    pub fn new() -> io::Result<Self> {
        Ok(Self {
            console: Console::from(Handle::current_in_handle()?),
            high: None,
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
        if let Some((event, left)) = self.repeat.take() {
            if left > 1 {
                self.repeat = Some((event, left - 1));
            }
            return Ok(Some(Event::Key(event)));
        }
        for _ in 0..self.console.number_of_console_input_events()?.min(128) {
            match self.console.read_single_input_event()? {
                InputRecord::WindowBufferSizeEvent(e) => {
                    return Ok(Some(Event::Resize(e.size.x as u16, e.size.y as u16)));
                }
                InputRecord::KeyEvent(k) => {
                    if let Some(event) = self.key(&k) {
                        if k.repeat_count > 1 {
                            self.repeat = Some((event, k.repeat_count - 1));
                        }
                        return Ok(Some(Event::Key(event)));
                    }
                }
                _ => {}
            }
        }
        Ok(None)
    }

    fn key(&mut self, k: &KeyEventRecord) -> Option<KeyEvent> {
        let vk = i32::from(k.virtual_key_code);
        if !k.key_down && !(vk == VK_MENU && k.u_char != 0) {
            return None;
        }
        let code = match vk {
            VK_F2 => KeyCode::F(2),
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
            _ => match k.u_char {
                0 => return None,
                1..=26 => {
                    return Some(KeyEvent::new(
                        KeyCode::Char((b'a' + k.u_char as u8 - 1) as char),
                        KeyModifiers::CONTROL,
                    ));
                }
                0xd800..=0xdbff => {
                    self.high = Some(k.u_char);
                    return None;
                }
                0xdc00..=0xdfff => KeyCode::Char(
                    char::decode_utf16([self.high.take()?, k.u_char])
                        .next()?
                        .ok()?,
                ),
                scalar => KeyCode::Char(char::from_u32(scalar.into())?),
            },
        };
        self.high = None;
        Some(KeyEvent::new(code, KeyModifiers::NONE))
    }
}
