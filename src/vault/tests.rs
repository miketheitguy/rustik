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
    registrations: usize,
    assertions: usize,
    on_create: bool,
    malformed: Option<Vec<u8>>,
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
            registrations: 0,
            assertions: 0,
            on_create: false,
            malformed: None,
        }
    }
    fn prf(&self, input: &[u8; 32]) -> Secret {
        Zeroizing::new(self.malformed.clone().unwrap_or_else(|| {
            Sha256::new()
                .chain_update([self.secret; 32])
                .chain_update(ctap_salt(input))
                .finalize()
                .to_vec()
        }))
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
    fn register(
        &mut self,
        _: &[u8],
        _: &[u8; 32],
        exclude: &[Vec<u8>],
        input: &[u8; 32],
    ) -> Result<auth::Registration> {
        self.registrations += 1;
        ensure!(!exclude.contains(&vec![self.id]), "excluded");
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
        Ok(auth::Registration {
            data,
            prf: self.on_create.then(|| self.prf(input)),
        })
    }
    fn assertion(&mut self, client: &[u8], _: &Credential, input: &[u8; 32]) -> Result<Assertion> {
        self.assertions += 1;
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
            prf: self.prf(input),
        })
    }
}

fn fixture(alg: Algorithm) -> Result<(Envelope, Fake)> {
    let seed = Zeroizing::new(vec![7; alg.length()]);
    let cert = Material::from_seed(alg, &seed)?.certificate()?;
    let mut token = Fake::new(1);
    let envelope = Envelope::wrap(alg, cert, seed, &mut token, Target::Fresh(vec![]))?;
    Ok((envelope, token))
}

#[test]
fn spki_inputs_and_shared_credential() -> Result<()> {
    use rcgen::PublicKeyData;
    let (first, mut token) = fixture(Algorithm::P384)?;
    assert_eq!((token.registrations, token.assertions), (1, 1));
    let original = Material::from_seed(Algorithm::P384, &[7; 48])?;
    let expected = Sha256::new()
        .chain_update(b"rustik.irc.external.v1\0")
        .chain_update(original.subject_public_key_info())
        .finalize();
    let input = prf_input(&first.header.cert)?;
    assert_eq!(input[..], expected[..]);
    let renewed = rcgen::CertificateParams::default().self_signed(&original)?;
    assert_eq!(prf_input(renewed.der())?, input);
    let seed = Zeroizing::new(vec![8; 48]);
    let cert = Material::from_seed(Algorithm::P384, &seed)?.certificate()?;
    let second = Envelope::wrap(
        Algorithm::P384,
        cert,
        seed,
        &mut token,
        Target::Reuse(first.header.credential.clone()),
    )?;
    assert_eq!((token.registrations, token.assertions), (1, 2));
    assert_ne!(input, prf_input(&second.header.cert)?);
    assert_ne!(first.header.salt, second.header.salt);
    assert_ne!(first.header.nonce, second.header.nonce);
    assert_eq!(*first.decrypt(&mut token)?, [7; 48]);
    assert_eq!(*second.decrypt(&mut token)?, [8; 48]);
    let mut json = serde_json::to_value(first)?;
    assert!(json["header"]["credential"].get("input").is_none());
    json["header"]["credential"]["input"] = serde_json::json!([1, 2, 3]);
    assert!(serde_json::from_value::<Envelope>(json).is_err());
    Ok(())
}
#[test]
fn registration_prf_and_first_independent_unlock() -> Result<()> {
    let mut token = Fake::new(1);
    token.on_create = true;
    let alg = Algorithm::P384;
    let cert = Material::from_seed(alg, &[7; 48])?.certificate()?;
    let e = Envelope::wrap(
        alg,
        cert,
        Zeroizing::new(vec![7; 48]),
        &mut token,
        Target::Fresh(vec![]),
    )?;
    assert_eq!((token.registrations, token.assertions), (1, 0));
    e.unlock(&mut token)?;
    assert_eq!(token.assertions, 1);
    token.secret = 2;
    assert!(e.unlock(&mut token).is_err());
    Ok(())
}
#[test]
fn invalid_prf_or_mismatched_seed_never_saved() -> Result<()> {
    let root = std::env::temp_dir().join(format!("rustik-check-{}", digest(&random::<32>()?)));
    fs::create_dir(&root)?;
    let alg = Algorithm::P384;
    let cert = Material::from_seed(alg, &[7; 48])?.certificate()?;
    for on_create in [true, false] {
        let mut token = Fake::new(1);
        token.on_create = on_create;
        for malformed in [
            Some(vec![]),
            Some(vec![0; 32]),
            Some(vec![7; 31]),
            Some(vec![7; 33]),
            None,
        ] {
            let byte = if malformed.is_none() { 8 } else { 7 };
            token.malformed = malformed;
            assert!(
                wrap_and_save(
                    &root,
                    alg,
                    cert.clone(),
                    Zeroizing::new(vec![byte; 48]),
                    &mut token,
                    Target::Fresh(vec![])
                )
                .is_err()
            );
            assert!(fs::read_dir(&root)?.next().is_none());
        }
    }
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
    e.header.version = 1;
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
        Target::Fresh(vec![e.header.credential.id.clone()]),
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
    let choices = [rec.selection.clone(), second.selection.clone()];
    assert!(choose(&dir, &choices, Choice::Auto, None).is_err());
    assert!(matches!(
        choose(&dir, &choices[..1], Choice::Auto, None)?,
        Target::Reuse(_)
    ));
    assert!(matches!(choose(&dir,&choices,Choice::New,None)?,Target::Fresh(ids) if ids.len()==2));
    assert!(
        choose(
            &dir,
            &choices,
            Choice::Reuse(rec.selection.clone()),
            Some(&loaded.header)
        )
        .is_err()
    );
    assert!(
        matches!(choose(&dir,&choices,Choice::Reuse(second.selection.clone()),None)?,Target::Reuse(c) if c.id==[2])
    );
    assert!(
        choose(
            &dir,
            &choices,
            Choice::Reuse(second.selection.clone()),
            Some(&loaded.header)
        )
        .is_err()
    );
    assert!(
        matches!(choose(&dir,&choices,Choice::Auto,Some(&loaded.header))?,Target::Fresh(ids) if ids.len()==2)
    );
    let mut old = serde_json::to_value(&loaded)?;
    old["header"]["version"] = 1.into();
    old["header"]["credential"]["input"] = serde_json::to_value([0u8; 32])?;
    let old_data = serde_json::to_vec(&old)?;
    let old_slot = digest(&old_data);
    let old_path = dir.join(format!("yubikey-{old_slot}.json"));
    fs::write(&old_path, &old_data)?;
    assert!(read(&dir, &old_slot).is_err());
    assert_eq!(fs::read(&old_path)?, old_data);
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
