//! Linux keeps only pre-opened Yubico USB FIDO devices across confinement.
//! No hidraw, sysfs or additional ioctl permission is added to Landlock or seccomp.
use super::{auth::*, *};
use crate::linux::LockedPin;
use crossterm::event::{Event, KeyCode, KeyEventKind, KeyModifiers};
use std::{
    ffi::CString,
    sync::{
        Condvar, MutexGuard,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use zeroize::Zeroize;
mod ffi;

static DEVICES: Mutex<Vec<ffi::Usb>> = Mutex::new(Vec::new());
static PROMPT: Mutex<Option<Prompt>> = Mutex::new(None);
static WAKE: Condvar = Condvar::new();
static DIRTY: AtomicBool = AtomicBool::new(false);

fn allowed(name: &str, info: &str, descriptor: &[u8]) -> bool {
    name.strip_prefix("hidraw")
        .is_some_and(|s| !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit()))
        && info.lines().any(|l| l.starts_with("HID_ID=0003:00001050:"))
        && descriptor.starts_with(&[0x06, 0xd0, 0xf1, 0x09, 0x01, 0xa1, 0x01])
}
pub fn prepare() -> Result<()> {
    let dir = Path::new("/sys/class/hidraw");
    if !dir.try_exists()? {
        return Ok(());
    }
    let mut paths = Vec::new();
    for ent in fs::read_dir(dir)?.take(128) {
        let ent = ent?;
        let Ok(name) = ent.file_name().into_string() else {
            continue;
        };
        let dev = ent.path().join("device");
        let Ok(info) = fs::read_to_string(dev.join("uevent")) else {
            continue;
        };
        if !info.contains("HID_ID=0003:00001050:") {
            continue;
        }
        let Ok(desc) = fs::read(dev.join("report_descriptor")) else {
            continue;
        };
        if allowed(&name, &info, &desc) {
            paths.push(CString::new(format!("/dev/{name}"))?);
        }
    }
    paths.sort();
    paths.truncate(4);
    if !paths.is_empty() {
        let devices = ffi::discover(&paths)?;
        ensure!(
            !devices.is_empty(),
            "Check hidraw permissions and configure a FIDO2 PIN before starting Rustik"
        );
        *DEVICES
            .lock()
            .map_err(|_| anyhow::anyhow!("Device lock failed"))? = devices;
    }
    Ok(())
}

enum State {
    Select,
    Pin,
    Touch,
    Cancelled,
    Expired,
    TooLong,
}
struct Prompt {
    title: String,
    count: usize,
    selected: usize,
    state: State,
    pin: Option<LockedPin>,
}
impl Prompt {
    fn event(&mut self, event: &Event) {
        let Event::Key(k) = event else { return };
        if k.kind != KeyEventKind::Press {
            return;
        }
        if k.code == KeyCode::Esc
            || (k.code == KeyCode::Char('c') && k.modifiers.contains(KeyModifiers::CONTROL))
        {
            self.state = State::Cancelled;
            self.pin = None;
            return;
        }
        if k.modifiers
            .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT)
        {
            return;
        }
        let Some(pin) = self.pin.as_mut() else { return };
        match (&self.state, k.code) {
            (State::Select, KeyCode::Char(n))
                if ('1'..='4').contains(&n) && (n as usize - '0' as usize) <= self.count =>
            {
                self.selected = n as usize - '1' as usize;
                self.state = State::Pin;
            }
            (State::Pin, KeyCode::Char(c)) if !c.is_control() => {
                if !pin.push(c) {
                    self.state = State::TooLong;
                    self.pin = None;
                }
            }
            (State::Pin, KeyCode::Backspace) => {
                pin.pop();
            }
            (State::Pin, KeyCode::Enter) if pin.count() >= 4 => {
                self.state = State::Touch;
            }
            _ => {}
        }
    }
}
fn dialog() -> MutexGuard<'static, Option<Prompt>> {
    PROMPT.lock().unwrap_or_else(|e| e.into_inner())
}
pub fn dirty() -> bool {
    DIRTY.swap(false, Ordering::AcqRel)
}
pub fn active() -> bool {
    dialog().is_some()
}
pub fn event(event: &mut Event) -> bool {
    let mut guard = dialog();
    let Some(p) = guard.as_mut() else {
        return false;
    };
    if let Event::Paste(s) = event {
        s.zeroize()
    }
    let expired = matches!(p.state, State::Expired);
    p.event(event);
    if expired && matches!(p.state, State::Cancelled) {
        *guard = None;
        return true;
    }
    if matches!(p.state, State::Cancelled | State::Touch) {
        WAKE.notify_one()
    }
    true
}
pub fn draw(f: &mut ratatui::Frame<'_>) {
    use ratatui::widgets::{Block, Clear, Paragraph, Wrap};
    if let Some(p) = dialog().as_ref() {
        let text = match p.state {
            State::Select => format!("Choose USB security key 1–{} by number", p.count),
            State::Pin => format!(
                "FIDO2 PIN  {}    Enter to confirm",
                "•".repeat(p.pin.as_ref().map_or(0, LockedPin::count))
            ),
            State::Touch => {
                "Touch the selected key when it flashes. A new credential may need a second touch."
                    .into()
            }
            State::Cancelled => "Cancelled. Waiting for device operation to finish…".into(),
            State::Expired => "Timed out. Press Esc to return to IRC.".into(),
            State::TooLong => "PIN exceeds 63 UTF-8 bytes. Press Esc to cancel.".into(),
        };
        let area = f.area();
        f.render_widget(Clear, area);
        f.render_widget(
            Paragraph::new(format!(
                "{}\n\n{text}\n\nEsc cancels · paste disabled",
                p.title
            ))
            .wrap(Wrap { trim: false })
            .block(Block::bordered().title(" Rustik · local FIDO2 verification ")),
            area,
        );
    }
}

pub(super) struct Token {
    devices: MutexGuard<'static, Vec<ffi::Usb>>,
    index: usize,
    pin: LockedPin,
}
impl Token {
    pub fn open(title: &str) -> Result<Self> {
        let devices = DEVICES
            .lock()
            .map_err(|_| anyhow::anyhow!("Device lock failed"))?;
        let count = devices.len();
        ensure!(
            count > 0,
            "Insert a USB YubiKey with FIDO2 PIN configured before starting Rustik · libfido2 required"
        );
        let mut g = dialog();
        ensure!(g.is_none(), "FIDO2 prompt already active");
        *g = Some(Prompt {
            title: title.into(),
            count,
            selected: 0,
            state: if count == 1 {
                State::Pin
            } else {
                State::Select
            },
            pin: Some(LockedPin::new()?),
        });
        DIRTY.store(true, Ordering::Release);
        let (mut g, _) = WAKE
            .wait_timeout_while(g, Duration::from_secs(60), |g| {
                g.as_ref()
                    .is_some_and(|p| matches!(p.state, State::Select | State::Pin | State::TooLong))
            })
            .map_err(|_| anyhow::anyhow!("FIDO2 prompt failed"))?;
        let p = g.as_mut().context("No FIDO2 prompt")?;
        if matches!(p.state, State::Touch) {
            return Ok(Self {
                devices,
                index: p.selected,
                pin: p.pin.take().context("FIDO2 prompt closed")?,
            });
        }
        p.pin = None;
        if !matches!(p.state, State::Cancelled) {
            // Do not forward subsequent PIN keystrokes to a chat draft on timeout.
            p.state = State::Expired;
            DIRTY.store(true, Ordering::Release);
            bail!("FIDO2 prompt timed out")
        }
        *g = None;
        DIRTY.store(true, Ordering::Release);
        bail!("FIDO2 cancelled")
    }

    fn check(&self) -> Result<()> {
        ensure!(
            dialog()
                .as_ref()
                .is_some_and(|p| matches!(p.state, State::Touch)),
            "FIDO2 cancelled"
        );
        Ok(())
    }
}
impl Drop for Token {
    fn drop(&mut self) {
        *dialog() = None;
        DIRTY.store(true, Ordering::Release);
    }
}
impl Device for Token {
    fn register(
        &mut self,
        client: &[u8],
        user: &[u8; 32],
        exclude: &[Vec<u8>],
        input: &[u8; 32],
    ) -> Result<Registration> {
        self.check()?;
        let data =
            self.devices[self.index].register(self.pin.as_c_str(), client, user, exclude, input)?;
        self.check()?;
        Ok(data)
    }
    fn assertion(
        &mut self,
        client: &[u8],
        cred: &Credential,
        input: &[u8; 32],
    ) -> Result<Assertion> {
        self.check()?;
        let data = self.devices[self.index].assertion(self.pin.as_c_str(), client, cred, input)?;
        self.check()?;
        Ok(data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crossterm::event::KeyEvent;
    #[test]
    fn only_fido_usb_interfaces() {
        let desc = [6, 0xd0, 0xf1, 9, 1, 0xa1, 1];
        let info = "HID_ID=0003:00001050:00000407";
        assert!(allowed("hidraw4", info, &desc));
        assert!(!allowed("hidraw../4", info, &desc));
        assert!(!allowed("hidraw3", info, &[5, 1, 9, 6]));
        assert!(!allowed("hidraw3", "HID_ID=0003:00001234:00000000", &desc));
    }
    #[test]
    fn pin_modal_captures_masks_cancels_and_never_truncates() -> Result<()> {
        use ratatui::{Terminal, backend::TestBackend};
        let key = |code| event(&mut Event::Key(KeyEvent::new(code, KeyModifiers::NONE)));
        let start = || -> Result<()> {
            *dialog() = Some(Prompt {
                title: "Test".into(),
                count: 2,
                selected: 0,
                state: State::Select,
                pin: Some(LockedPin::new()?),
            });
            Ok(())
        };
        start()?;
        assert!(key(KeyCode::Char('2')));
        let mut paste = Event::Paste("nope".into());
        assert!(event(&mut paste));
        assert_eq!(paste, Event::Paste(String::new()));
        for c in "Aβ34é".chars() {
            assert!(key(KeyCode::Char(c)))
        }
        assert!(key(KeyCode::Backspace));
        let mut terminal = Terminal::new(TestBackend::new(72, 12))?;
        terminal.draw(draw)?;
        let screen = format!("{:?}", terminal.backend().buffer());
        assert!(!screen.contains("Aβ34"));
        assert!(screen.contains("••••"));
        assert!(key(KeyCode::Enter));
        {
            let g = dialog();
            let p = g.as_ref().unwrap();
            assert_eq!(p.selected, 1);
            assert!(matches!(p.state, State::Touch));
            assert_eq!(
                p.pin.as_ref().unwrap().as_c_str().to_bytes(),
                "Aβ34".as_bytes()
            );
        }
        assert!(key(KeyCode::Esc));
        assert!(dialog().as_ref().unwrap().pin.is_none());
        start()?;
        key(KeyCode::Char('1'));
        for _ in 0..64 {
            key(KeyCode::Char('x'));
        }
        key(KeyCode::Enter);
        assert!(matches!(dialog().as_ref().unwrap().state, State::TooLong));
        dialog().as_mut().unwrap().state = State::Expired;
        assert!(key(KeyCode::Char('x')));
        assert!(key(KeyCode::Esc));
        assert!(!active());
        Ok(())
    }
}
