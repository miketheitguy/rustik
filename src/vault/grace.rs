//! One non-sliding unlock window per selected slot. Only the profile and its
//! authorized clones share this state. Enrollment and backup always bypass it.
use super::{sign::Shared, *};
use std::{
    sync::Arc,
    time::{Duration, SystemTime},
};
use tokio::{sync::oneshot, time::Instant};

const WINDOW: Duration = Duration::from_secs(5);
// The Linux PIN modal and Windows consent UI each have one active operation.
// Queue distinct slots here. Their key material and expiration remain separate.
static PROMPT: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
type Waiter = oneshot::Sender<Result<Shared, String>>;

#[derive(Default)]
enum State {
    #[default]
    Locked,
    Waiting(Arc<()>, Vec<Waiter>),
    Open(Arc<()>, Instant, SystemTime, Shared),
}
#[derive(Clone, Default)]
pub(super) struct Grace(Arc<Mutex<State>>);
impl Grace {
    pub fn lock(&self) {
        *self.0.lock().unwrap_or_else(|p| p.into_inner()) = State::Locked;
    }

    pub async fn acquire(
        &self,
        open: impl FnOnce() -> Result<Shared> + Send + 'static,
    ) -> Result<Unlocked> {
        let (tx, rx) = oneshot::channel();
        {
            let mut state = self
                .0
                .lock()
                .map_err(|_| anyhow::anyhow!("Identity lock failed"))?;
            match &mut *state {
                // Linux monotonic time excludes suspend. Also expire on a wall-clock jump.
                State::Open(_, expires, opened, key)
                    if Instant::now() < *expires
                        && opened.elapsed().is_ok_and(|age| age < WINDOW) =>
                {
                    return key.issue();
                }
                State::Waiting(_, waiters) => {
                    waiters.retain(|w| !w.is_closed());
                    ensure!(waiters.len() < 16, "Too many pending YubiKey requests");
                    waiters.push(tx);
                }
                _ => {
                    let id = Arc::new(());
                    *state = State::Waiting(id.clone(), vec![tx]);
                    let weak = Arc::downgrade(&self.0);
                    tokio::spawn(async move {
                        let turn = PROMPT.lock().await;
                        {
                            let Some(cache) = weak.upgrade() else { return };
                            let mut state = cache.lock().unwrap_or_else(|p| p.into_inner());
                            let State::Waiting(current, waiters) = &*state else {
                                return;
                            };
                            if !Arc::ptr_eq(current, &id) {
                                return;
                            }
                            if waiters.iter().all(oneshot::Sender::is_closed) {
                                *state = State::Locked;
                                return;
                            }
                        }
                        let result = tokio::task::spawn_blocking(move || {
                            let _turn = turn;
                            open()
                        })
                        .await
                        .context("YubiKey worker failed")
                        .and_then(|r| r)
                        .map_err(|e| format!("{e:#}"));
                        let expires = Instant::now() + WINDOW;
                        {
                            let Some(cache) = weak.upgrade() else { return };
                            let mut state = cache.lock().unwrap_or_else(|p| p.into_inner());
                            if !matches!(&*state, State::Waiting(current, _) if Arc::ptr_eq(current, &id))
                            {
                                return;
                            }
                            let State::Waiting(_, waiters) = std::mem::take(&mut *state) else {
                                return;
                            };
                            let mut delivered = false;
                            for waiter in waiters {
                                delivered |= waiter.send(result.clone()).is_ok();
                            }
                            let Ok(key) = result else { return };
                            if !delivered {
                                return;
                            }
                            *state = State::Open(id.clone(), expires, SystemTime::now(), key);
                        }
                        // Neither the timer nor a completed TLS connection retains key material.
                        tokio::time::sleep_until(expires).await;
                        if let Some(cache) = weak.upgrade() {
                            let mut state = cache.lock().unwrap_or_else(|p| p.into_inner());
                            if matches!(&*state, State::Open(current, ..) if Arc::ptr_eq(current, &id))
                            {
                                *state = State::Locked;
                            }
                        }
                    });
                }
            }
        }
        rx.await
            .context("YubiKey authorization cancelled")?
            .map_err(anyhow::Error::msg)?
            .issue()
    }
}
