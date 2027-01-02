//! rustls can resolve a CertificateRequest before verifying the peer. Expose
//! only the public leaf and supported scheme then. Its later CertificateVerify
//! signing callback is the only path to authorization.
use super::*;
use crate::vault::Locked;
use std::sync::{Mutex, mpsc};
use tokio::{sync::oneshot, time::Instant};
use tokio_rustls::rustls::{
    self, SignatureScheme,
    sign::{CertifiedKey, Signer, SigningKey},
};

const USER_LIMIT: Duration = Duration::from_secs(120);
type Reply = mpsc::Sender<Arc<CertifiedKey>>;

pub(super) struct Identity {
    pub algorithm: crate::vault::Algorithm,
    pub cert: Arc<CertifiedKey>,
    request: oneshot::Receiver<Reply>,
}

impl Identity {
    pub fn new(locked: &Locked) -> Self {
        let (tx, request) = oneshot::channel();
        let key = Deferred {
            scheme: locked.algorithm.scheme(),
            request: Arc::new(Mutex::new(Some(tx))),
        };
        let cert = Arc::new(CertifiedKey::new(
            vec![locked.cert.clone().into()],
            Arc::new(key),
        ));
        Self {
            algorithm: locked.algorithm,
            cert,
            request,
        }
    }

    pub async fn connect(
        self,
        connector: TlsConnector,
        name: ServerName<'static>,
        tcp: TcpStream,
        limit: Duration,
        locked: &mut Option<Locked>,
        (stop, committed): (Stop, Commit),
    ) -> Result<TlsStream<TcpStream>> {
        let Self { request, .. } = self;
        let start = Instant::now();
        // The synchronous sign callback must never run on the TUI's current-thread
        // executor. The executor continues driving socket readiness, timers, PIN
        // input and the shared grace-period worker while this handshake waits.
        let runtime = tokio::runtime::Handle::current();
        let (_cancel_on_drop, cancelled) = oneshot::channel::<()>();
        let progress = committed.clone();
        let mut worker = tokio::task::spawn_blocking(move || {
            runtime.block_on(async move {
                tokio::select! {
                    biased;
                    _ = cancelled => anyhow::bail!("TLS connection cancelled"),
                    result = connector.connect(name, tcp) => result.context("TLS handshake failed"),
                    // Return through the JoinHandle before another handshake starts.
                    error = stalled(&stop, &progress) => Err(error.into()),
                }
            })
        });

        // Dropping this future closes both the cancellation and reply channels.
        // A failed handshake or an omitted request must never start a ceremony.
        let reply = timeout(limit, async {
            tokio::select! {
                result = &mut worker => {
                    result.context("TLS worker failed")??;
                    anyhow::bail!("TLS server did not request a compatible client signature · refusing EXTERNAL")
                }
                Ok(reply) = request => Ok(reply),
            }
        }).await.context("TLS handshake timed out")??;
        let remaining = limit
            .checked_sub(start.elapsed())
            .context("TLS handshake timed out")?;
        committed.set();
        let locked = locked.take().context("Missing deferred authorization")?;
        let grant = timeout(USER_LIMIT, locked.unlock())
            .await
            .context("YubiKey verification timed out")??;
        reply
            .send(grant.cert.clone())
            .map_err(|_| anyhow::anyhow!("TLS signing request expired"))?;
        let stream = timeout(remaining, worker)
            .await
            .context("TLS handshake timed out")?
            .context("TLS worker failed")??;
        grant.require_signature()?;
        Ok(stream)
    }
}

#[derive(Clone)]
struct Deferred {
    scheme: SignatureScheme,
    request: Arc<Mutex<Option<oneshot::Sender<Reply>>>>,
}

impl std::fmt::Debug for Deferred {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Deferred YubiKey authorization")
    }
}

impl SigningKey for Deferred {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        if offered.contains(&self.scheme) && self.request.lock().ok()?.is_some() {
            Some(Box::new(self.clone()))
        } else {
            None
        }
    }
    fn algorithm(&self) -> rustls::SignatureAlgorithm {
        if self.scheme == SignatureScheme::ML_DSA_87 {
            rustls::SignatureAlgorithm::Unknown(0xff)
        } else {
            rustls::SignatureAlgorithm::ECDSA
        }
    }
}

impl Signer for Deferred {
    fn scheme(&self) -> SignatureScheme {
        self.scheme
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        let failed = || rustls::Error::General("YubiKey signature unavailable".into());
        let request = self
            .request
            .lock()
            .ok()
            .and_then(|mut slot| slot.take())
            .ok_or_else(failed)?;
        let (reply, authorization) = mpsc::channel();
        request.send(reply).map_err(|_| failed())?;
        // Only this blocking worker waits synchronously. The transcript stays
        // inside rustls and the signer is consumed by exactly one invocation.
        let cert = authorization
            .recv_timeout(USER_LIMIT)
            .map_err(|_| failed())?;
        cert.key
            .choose_scheme(&[self.scheme])
            .ok_or_else(failed)?
            .sign(message)
    }
}
