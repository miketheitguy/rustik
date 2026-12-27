use super::*;
use ml_dsa::{Keypair, MlDsa87, Signer as _, Verifier as _};
use rcgen::PublicKeyData;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};
use tokio_rustls::rustls::{
    self, SignatureScheme,
    pki_types::SubjectPublicKeyInfoDer,
    sign::{CertifiedKey, Signer, SigningKey},
};

#[derive(Clone, Copy, Serialize, Deserialize, Debug, PartialEq)]
pub enum Algorithm {
    P384,
    MlDsa87,
}
impl Algorithm {
    pub(super) fn length(self) -> usize {
        match self {
            Self::P384 => 48,
            Self::MlDsa87 => 32,
        }
    }
    pub(crate) fn scheme(self) -> SignatureScheme {
        match self {
            Self::P384 => SignatureScheme::ECDSA_NISTP384_SHA384,
            Self::MlDsa87 => SignatureScheme::ML_DSA_87,
        }
    }
}

enum Key {
    Ec(p384::ecdsa::SigningKey),
    Ml(Box<ml_dsa::SigningKey<MlDsa87>>),
}
pub(super) struct Material {
    key: Key,
    public: Vec<u8>,
}

impl Material {
    pub fn from_seed(algorithm: Algorithm, seed: &[u8]) -> Result<Self> {
        ensure!(seed.len() == algorithm.length(), "Wrong key length");
        Ok(match algorithm {
            Algorithm::P384 => {
                let key = p384::ecdsa::SigningKey::from_slice(seed)
                    .map_err(|_| anyhow::anyhow!("Invalid P-384 scalar"))?;
                let public = key.verifying_key().to_sec1_point(false).as_bytes().to_vec();
                Self {
                    public,
                    key: Key::Ec(key),
                }
            }
            Algorithm::MlDsa87 => {
                let mut input = Zeroizing::new(ml_dsa::Seed::default());
                input.copy_from_slice(seed);
                let key = Box::new(ml_dsa::SigningKey::from_seed(&input));
                let public = key.verifying_key().encode().to_vec();
                Self {
                    public,
                    key: Key::Ml(key),
                }
            }
        })
    }

    pub fn certificate(&self) -> Result<Vec<u8>> {
        let mut params = rcgen::CertificateParams::default();
        let now = time::OffsetDateTime::now_utc();
        params.not_before =
            (now - time::Duration::minutes(5)).max(time::OffsetDateTime::UNIX_EPOCH);
        params.not_after = crate::cert::expires(params.not_before)?;
        params.distinguished_name = rcgen::DistinguishedName::new();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "rustik IRC client");
        params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
        Ok(params.self_signed(self)?.der().to_vec())
    }

    fn signature(&self, msg: &[u8]) -> Result<Vec<u8>, ml_dsa::Error> {
        match &self.key {
            Key::Ec(key) => {
                let sig: p384::ecdsa::Signature = key.try_sign(msg)?;
                key.verifying_key().verify(msg, &sig)?;
                Ok(sig.to_der().as_bytes().to_vec())
            }
            Key::Ml(key) => {
                let sig: ml_dsa::Signature<MlDsa87> = key.try_sign(msg)?;
                key.verifying_key().verify(msg, &sig)?;
                Ok(sig.encode().to_vec())
            }
        }
    }

    pub fn bind(self, header: &Header) -> Result<Unlocked> {
        self.shared(header)?.issue()
    }
    pub fn shared(self, header: &Header) -> Result<Shared> {
        let shared = Shared {
            material: Arc::new(self),
            algorithm: header.algorithm,
            cert: header.cert.clone(),
        };
        shared
            .issue()?
            .cert
            .keys_match()
            .context("Unwrapped key does not match the selected certificate")?;
        Ok(shared)
    }
}

#[derive(Clone)]
pub(super) struct Shared {
    material: Arc<Material>,
    algorithm: Algorithm,
    cert: Vec<u8>,
}
impl Shared {
    pub fn issue(&self) -> Result<Unlocked> {
        let used = Arc::new(AtomicBool::new(false));
        let key = OnceKey {
            scheme: self.algorithm.scheme(),
            spki: self.material.subject_public_key_info(),
            material: Arc::new(Mutex::new(Some(self.material.clone()))),
            used: used.clone(),
        };
        let cert = CertifiedKey::new(vec![self.cert.clone().into()], Arc::new(key));
        Ok(Unlocked {
            cert: Arc::new(cert),
            used,
            algorithm: self.algorithm,
        })
    }
}

impl PublicKeyData for Material {
    fn der_bytes(&self) -> &[u8] {
        &self.public
    }
    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        match self.key {
            Key::Ec(_) => &rcgen::PKCS_ECDSA_P384_SHA384,
            Key::Ml(_) => &rcgen::PKCS_ML_DSA_87,
        }
    }
}
impl rcgen::SigningKey for Material {
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        self.signature(msg)
            .map_err(|_| rcgen::Error::RemoteKeyError)
    }
}

pub struct Unlocked {
    pub cert: Arc<CertifiedKey>,
    pub algorithm: Algorithm,
    used: Arc<AtomicBool>,
}
impl Unlocked {
    pub fn require_signature(&self) -> Result<()> {
        ensure!(
            self.used.load(Ordering::Acquire),
            "TLS server did not request a compatible client signature · refusing EXTERNAL"
        );
        Ok(())
    }
}

#[derive(Clone)]
struct OnceKey {
    scheme: SignatureScheme,
    spki: Vec<u8>,
    material: Arc<Mutex<Option<Arc<Material>>>>,
    used: Arc<AtomicBool>,
}

impl std::fmt::Debug for OnceKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("YubiKey-unlocked signer")
    }
}

impl SigningKey for OnceKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        if offered.contains(&self.scheme) && self.material.lock().ok()?.is_some() {
            Some(Box::new(self.clone()))
        } else {
            None
        }
    }
    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        Some(self.spki.as_slice().into())
    }
    fn algorithm(&self) -> rustls::SignatureAlgorithm {
        if self.scheme == SignatureScheme::ML_DSA_87 {
            rustls::SignatureAlgorithm::Unknown(0xff)
        } else {
            rustls::SignatureAlgorithm::ECDSA
        }
    }
}

impl Signer for OnceKey {
    fn scheme(&self) -> SignatureScheme {
        self.scheme
    }
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        let fail = || rustls::Error::General("One-use client signature failed".into());
        let key = self
            .material
            .lock()
            .ok()
            .and_then(|mut k| k.take())
            .ok_or_else(fail)?;
        let sig = key.signature(message).map_err(|_| fail())?;
        self.used.store(true, Ordering::Release);
        Ok(sig)
    }
}
