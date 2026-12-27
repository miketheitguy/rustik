use super::*;
mod handshake;
mod reuse;
#[test]
fn selectors_require_two_full_pins() {
    let s = format!("YUBIKEY:{}", "a".repeat(64));
    let hash = "b".repeat(128);
    for provider in ["YUBIKEY:../escape", "YUBIKEY:a", "PEM", ""] {
        assert!(Selection::parse(provider, Some(&hash)).is_err());
    }
    assert!(Selection::parse(&s, None).is_err());
    assert!(Selection::parse(&s, Some(&hash[..64])).is_err());
    assert_eq!(Selection::parse(&s, Some(&hash)).unwrap().provider(), s);
}
use auth::{Assertion, ctap_salt};
use ciborium::Value;
use p256::ecdsa::{Signature, SigningKey, signature::Signer};
use tokio_rustls::rustls::SignatureScheme;

struct Fake {
    id: u8,
    flags: u8,
    wrong_id: bool,
    stale: bool,
    secret: u8,
    previous: Vec<u8>,
}
impl Fake {
    fn new(id: u8) -> Self {
        Self {
            id,
            flags: 5,
            wrong_id: false,
            stale: false,
            secret: id,
            previous: vec![],
        }
    }
    fn key(&self) -> SigningKey {
        SigningKey::from_slice(&[self.id; 32]).unwrap()
    }
    fn data(&self, flags: u8) -> Vec<u8> {
        let mut data = Sha256::digest(auth::RP).to_vec();
        data.extend([flags, 0, 0, 0, 0]);
        data
    }
}

impl Device for Fake {
    fn register(&mut self, _: &[u8], _: &[u8; 32], exclude: &[u8]) -> Result<Vec<u8>> {
        ensure!(exclude != [self.id], "excluded");
        let mut data = self.data(0x45);
        data.extend([0; 16]);
        data.extend([0, 1, self.id]);
        let p = self.key().verifying_key().to_sec1_point(false);
        let cose = Value::Map(vec![
            (1.into(), 2.into()),
            (3.into(), (-7).into()),
            ((-1).into(), 1.into()),
            ((-2).into(), Value::Bytes(p.as_bytes()[1..33].to_vec())),
            ((-3).into(), Value::Bytes(p.as_bytes()[33..].to_vec())),
        ]);
        ciborium::into_writer(&cose, &mut data)?;
        Ok(data)
    }
    fn assertion(&mut self, client: &[u8], c: &Credential) -> Result<Assertion> {
        let data = self.data(self.flags);
        let mut msg = data.clone();
        if !self.stale {
            self.previous = client.to_vec()
        }
        msg.extend_from_slice(&Sha256::digest(&self.previous));
        let sig: Signature = self.key().sign(&msg);
        Ok(Assertion {
            id: vec![if self.wrong_id { 0 } else { self.id }],
            data,
            signature: sig.to_der().as_bytes().to_vec(),
            prf: Zeroizing::new(
                Sha256::new()
                    .chain_update([self.secret; 32])
                    .chain_update(ctap_salt(&c.input))
                    .finalize()
                    .to_vec(),
            ),
        })
    }
}

fn fixture(alg: Algorithm) -> Result<(Envelope, Fake)> {
    let seed = Zeroizing::new(vec![7; alg.length()]);
    let cert = Material::from_seed(alg, &seed)?.certificate()?;
    let mut token = Fake::new(1);
    let envelope = Envelope::wrap(alg, cert, seed, &mut token, &[])?;
    Ok((envelope, token))
}

#[test]
fn enrollment_requires_two_fresh_verified_results_before_saving() -> Result<()> {
    struct Probe {
        token: Fake,
        calls: usize,
        fail_on: usize,
        output: Vec<u8>,
    }
    impl Device for Probe {
        fn enrollment_report(&self) -> Option<&str> {
            Some("WebAuthn attestation v5 · PRF flag false · transport USB")
        }
        fn register(&mut self, client: &[u8], user: &[u8; 32], exclude: &[u8]) -> Result<Vec<u8>> {
            self.token.register(client, user, exclude)
        }
        fn assertion(&mut self, client: &[u8], credential: &Credential) -> Result<Assertion> {
            assert_ne!(client, self.token.previous);
            self.calls += 1;
            let mut response = self.token.assertion(client, credential)?;
            if self.calls == self.fail_on {
                response.prf = Zeroizing::new(self.output.clone());
            }
            Ok(response)
        }
    }
    let root = std::env::temp_dir().join(format!("rustik-check-{}", digest(&random::<32>()?)));
    fs::create_dir(&root)?;
    let algorithm = Algorithm::P384;
    let seed = Zeroizing::new(vec![7; algorithm.length()]);
    let cert = Material::from_seed(algorithm, &seed)?.certificate()?;
    let mut probe = Probe {
        token: Fake::new(1),
        calls: 0,
        fail_on: 0,
        output: vec![],
    };
    for (attempt, output) in [
        (1, vec![]),
        (1, vec![0; 32]),
        (1, vec![7; 31]),
        (2, vec![0; 32]),
        (2, vec![7; 33]),
        (2, vec![7; 32]),
    ] {
        probe.fail_on = attempt;
        probe.calls = 0;
        probe.output = output;
        let failure = wrap_and_save(
            &root,
            algorithm,
            cert.clone(),
            seed.clone(),
            &mut probe,
            &[],
        )
        .err()
        .context("An invalid assertion saved a key")?;
        assert_eq!(probe.calls, attempt);
        let message = format!("{failure:#}");
        assert!(message.contains("PRF flag false"));
        assert!(message.contains(if attempt == 1 {
            "First PRF"
        } else {
            "Second PRF"
        }));
        assert!(fs::read_dir(&root)?.next().is_none());
    }
    probe.calls = 0;
    probe.fail_on = 0;
    let (record, report) = wrap_and_save(&root, algorithm, cert, seed, &mut probe, &[])?;
    assert_eq!(report.as_deref(), probe.enrollment_report());
    assert_eq!(probe.calls, 2);
    assert_eq!(fs::read_dir(&root)?.count(), 1);
    record.selection.load(&root)?.unlock(&mut probe)?;
    assert_eq!(probe.calls, 3);
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn prf_interop_vector() {
    let input = std::array::from_fn(|i| i as u8);
    assert_eq!(
        ctap_salt(&input).as_slice(),
        crate::config::thumbprint(
            "dc1f4f3b3d759586245d5de7e2e115d2a056a2df27109db7cef9b4b3a89bb106"
        )
        .unwrap()
    );
}
#[test]
fn verified_presence_credential_and_freshness() -> Result<()> {
    let (e, mut t) = fixture(Algorithm::P384)?;
    t.stale = true;
    assert!(e.decrypt(&mut t).is_err());
    t.stale = false;
    for flags in [0, 1, 4, 13, 21, 69, 133] {
        t.flags = flags;
        assert!(e.decrypt(&mut t).is_err());
    }
    t.flags = 5;
    t.wrong_id = true;
    assert!(e.decrypt(&mut t).is_err());
    t.wrong_id = false;
    t.secret = 2;
    assert!(e.decrypt(&mut t).is_err());
    t.id = 2;
    assert!(e.decrypt(&mut t).is_err());
    Ok(())
}
#[test]
fn tamper_and_wrong_certificate() -> Result<()> {
    let (mut e, mut token) = fixture(Algorithm::P384)?;
    for i in 0..e.ciphertext.len() {
        e.ciphertext[i] ^= 1;
        assert!(e.decrypt(&mut token).is_err());
        e.ciphertext[i] ^= 1;
    }
    for field in ["cert", "salt", "nonce"] {
        let mut v = serde_json::to_value(&e)?;
        v["header"][field][0] = serde_json::json!(v["header"][field][0].as_u64().unwrap() ^ 1);
        let m: Envelope = serde_json::from_value(v)?;
        assert!(m.decrypt(&mut token).is_err());
    }
    assert!(
        Material::from_seed(Algorithm::P384, &[8; 48])?
            .bind(&e.header)
            .is_err()
    );
    e.header.version = 2;
    assert!(e.decrypt(&mut token).is_err());
    Ok(())
}
#[test]
fn one_use_signer() -> Result<()> {
    for (alg, scheme) in [
        (Algorithm::P384, SignatureScheme::ECDSA_NISTP384_SHA384),
        (Algorithm::MlDsa87, SignatureScheme::ML_DSA_87),
    ] {
        let (e, mut token) = fixture(alg)?;
        let u = e.unlock(&mut token)?;
        assert!(u.require_signature().is_err());
        assert!(
            u.cert
                .key
                .choose_scheme(&[SignatureScheme::RSA_PSS_SHA256])
                .is_none()
        );
        let a = u.cert.key.choose_scheme(&[scheme]).unwrap();
        let b = u.cert.key.choose_scheme(&[scheme]).unwrap();
        assert!(!a.sign(b"test transcript")?.is_empty());
        u.require_signature()?;
        assert!(b.sign(b"another transcript").is_err());
        assert!(u.cert.key.choose_scheme(&[scheme]).is_none());
    }
    Ok(())
}
#[test]
fn backup_and_pinned_storage() -> Result<()> {
    let (e, mut t) = fixture(Algorithm::P384)?;
    let mut backup = Fake::new(2);
    let dup = Envelope::wrap(
        e.header.algorithm,
        e.header.cert.clone(),
        e.decrypt(&mut t)?,
        &mut backup,
        &e.header.credential.id,
    )?;
    assert_ne!(e.ciphertext, dup.ciphertext);
    assert!(dup.unlock(&mut t).is_err());
    dup.unlock(&mut backup)?;
    let dir = std::env::temp_dir().join(format!("rustik-{}", digest(&random::<32>()?)));
    fs::create_dir(&dir)?;
    let rec = save(&dir, e)?;
    let second = save(&dir, dup)?;
    assert!(rec.selection.matches(&second.der));
    let path = dir.join(format!("yubikey-{}.json", rec.selection.slot));
    let data = fs::read(&path)?;
    assert!(!data.windows(48).any(|w| w == [7; 48]));
    let loaded = rec.selection.load(&dir)?;
    assert!(save(&dir, loaded).is_err());
    assert_eq!(scan(&dir, 10)?.len(), 2);
    fs::write(&path, b"{}")?;
    assert!(rec.selection.load(&dir).is_err());
    assert_eq!(scan(&dir, 10)?.len(), 1);
    fs::remove_dir_all(dir)?;
    Ok(())
}
#[cfg(windows)]
#[test]
fn windows_api_available_without_prompt() -> Result<()> {
    Token::open("probe")?;
    Ok(())
}
