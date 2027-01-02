//! Real TLS on loopback with a pinned client leaf. Verify RustCrypto signatures
//! independently with AWS-LC, including the TLS 1.3 ML-DSA CertificateVerify.
use super::*;
use rcgen::PublicKeyData;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{
        self, DigitallySignedStruct, DistinguishedName, Error, ServerConfig,
        client::danger::HandshakeSignatureValid,
        pki_types::{CertificateDer, UnixTime},
        server::danger::{ClientCertVerified, ClientCertVerifier},
    },
};

#[derive(Debug)]
struct Pin {
    mandatory: bool,
    leaf: Vec<u8>,
    public: Vec<u8>,
    scheme: SignatureScheme,
}
impl ClientCertVerifier for Pin {
    fn client_auth_mandatory(&self) -> bool {
        self.mandatory
    }
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![self.scheme]
    }
    fn verify_client_cert(
        &self,
        leaf: &CertificateDer<'_>,
        chain: &[CertificateDer<'_>],
        _: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        if leaf.as_ref() != self.leaf || !chain.is_empty() {
            return Err(Error::General("wrong client".into()));
        }
        Ok(ClientCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        msg: &[u8],
        leaf: &CertificateDer<'_>,
        sig: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.verify_tls13_signature(msg, leaf, sig)
    }
    fn verify_tls13_signature(
        &self,
        msg: &[u8],
        leaf: &CertificateDer<'_>,
        sig: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        use aws_lc_rs::signature::{self, UnparsedPublicKey, VerificationAlgorithm};
        let alg: &dyn VerificationAlgorithm = match sig.scheme {
            SignatureScheme::ML_DSA_87 => &signature::ML_DSA_87,
            SignatureScheme::ECDSA_NISTP384_SHA384 => &signature::ECDSA_P384_SHA384_ASN1,
            _ => return Err(Error::General("unexpected algorithm".into())),
        };
        if leaf.as_ref() != self.leaf || sig.scheme != self.scheme {
            return Err(Error::General("wrong identity".into()));
        }
        UnparsedPublicKey::new(alg, &self.public)
            .verify(msg, sig.signature())
            .map_err(|_| Error::General("bad client signature".into()))?;
        Ok(HandshakeSignatureValid::assertion())
    }
}

// A provider that selects a compatible key and fails only in CertificateVerify.
#[derive(Debug)]
struct BrokenKey;
impl rustls::sign::SigningKey for BrokenKey {
    fn algorithm(&self) -> rustls::SignatureAlgorithm {
        rustls::SignatureAlgorithm::ECDSA
    }
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn rustls::sign::Signer>> {
        assert!(offered.contains(&SignatureScheme::ECDSA_NISTP384_SHA384));
        Some(Box::new(Self))
    }
}
impl rustls::sign::Signer for BrokenKey {
    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ECDSA_NISTP384_SHA384
    }
    fn sign(&self, _: &[u8]) -> Result<Vec<u8>, Error> {
        Err(Error::General("simulated provider failure".into()))
    }
}

#[derive(PartialEq, Debug, Clone, Copy)]
enum Mode {
    Valid,
    Untrusted,
    NoRequest,
    WrongHost,
    Future,
    WrongScheme,
    OptionalWrongScheme,
    Denied,
    SignError,
    UntrustedRetry,
    Wait,
}
#[derive(Default)]
struct Attempts {
    grace: grace::Grace,
    prompts: Arc<AtomicUsize>,
}
async fn handshake(alg: Algorithm, tls12: bool, mode: Mode) -> Result<()> {
    let (env, _) = fixture(alg)?;
    let attempts = Attempts::default();
    connect(&env, &attempts, "localhost", tls12, mode).await?;
    let requested = matches!(mode, Mode::Valid | Mode::Denied | Mode::Wait);
    assert_eq!(
        attempts.prompts.load(Ordering::SeqCst),
        usize::from(requested),
        "{mode:?} tls12={tls12}"
    );
    Ok(())
}

#[tokio::test]
async fn identical_envelope_authenticates_to_two_independent_hostnames() -> Result<()> {
    let (env, _) = fixture(Algorithm::P384)?;
    let original = serde_json::to_vec(&env)?;
    let attempts = Attempts::default();
    let (one, two) = tokio::join!(
        connect(
            &env,
            &attempts,
            "irc.network-one.invalid",
            false,
            Mode::Valid
        ),
        connect(
            &env,
            &attempts,
            "chat.network-two.invalid",
            true,
            Mode::Valid
        ),
    );
    one?;
    two?;
    assert_eq!(attempts.prompts.load(Ordering::SeqCst), 1);
    assert_eq!(serde_json::to_vec(&env)?, original);
    Ok(())
}

async fn connect(
    env: &Envelope,
    attempts: &Attempts,
    host: &str,
    tls12: bool,
    mode: Mode,
) -> Result<()> {
    let prompts = attempts.prompts.clone();
    let (started, waiting) = tokio::sync::oneshot::channel();
    let (release, gate) = std::sync::mpsc::channel();
    let copy: Envelope = serde_json::from_slice(&serde_json::to_vec(env)?)?;
    let locked = copy.defer(attempts.grace.clone(), move |env| {
        prompts.fetch_add(1, Ordering::SeqCst);
        ensure!(mode != Mode::Denied, "simulated token refusal");
        if mode == Mode::Wait {
            started.send(()).unwrap();
            gate.recv_timeout(Duration::from_secs(8))?;
        }
        let mut token = Fake::new(1);
        let seed = env.decrypt(&mut token)?;
        let client: serde_json::Value = serde_json::from_slice(&token.previous)?;
        assert_eq!(client["origin"], "https://rustik.invalid");
        Ok(seed)
    });
    let signed = matches!(mode, Mode::Valid | Mode::Wait);
    let retry = matches!(mode, Mode::Denied | Mode::SignError | Mode::UntrustedRetry);
    let success = signed
        || matches!(
            mode,
            Mode::NoRequest | Mode::OptionalWrongScheme | Mode::Denied | Mode::SignError
        );
    let alg = env.header.algorithm;
    let selection = Selection {
        grace: Default::default(),
        slot: digest(&serde_json::to_vec(env)?),
        fingerprint: Sha512::digest(&env.header.cert).into(),
    };
    let mut profile=crate::config::test_profile(&serde_json::json!({
        "Server":host,"Nick":"tester","Sasl":"EXTERNAL","ClientCertProvider":selection.provider(),
        "ClientCertThumbprint":selection.fingerprint.iter().map(|x|format!("{x:02x}")).collect::<String>()
    }).to_string());
    let mut params = rcgen::CertificateParams::new(vec![if mode == Mode::WrongHost {
        "other.invalid".into()
    } else {
        host.into()
    }])?;
    let now = time::OffsetDateTime::now_utc();
    params.not_before = if mode == Mode::Future {
        now + time::Duration::hours(1)
    } else {
        // An isolated guest without an RTC can start just after the Unix epoch.
        // WebPKI rejects certificate times before that epoch.
        (now - time::Duration::minutes(5)).max(time::OffsetDateTime::UNIX_EPOCH)
    };
    params.not_after = now + time::Duration::days(1);
    let signing_key = rcgen::KeyPair::generate()?;
    let server = rcgen::CertifiedKey {
        cert: params.self_signed(&signing_key)?,
        signing_key,
    };
    #[cfg(windows)]
    if mode != Mode::Untrusted {
        profile.test_root = Some(server.cert.der().clone());
    }
    #[cfg(target_os = "linux")]
    {
        profile.server_roots = Some(if mode == Mode::Untrusted {
            crate::linux::trust::load()?
        } else {
            let mut roots = rustls::RootCertStore::empty();
            roots.add(server.cert.der().clone())?;
            Arc::new(roots)
        });
    }

    let version = if tls12 {
        &rustls::version::TLS12
    } else {
        &rustls::version::TLS13
    };
    let builder = ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[version])?;
    let builder = if mode == Mode::NoRequest {
        builder.with_no_client_auth()
    } else {
        builder.with_client_cert_verifier(Arc::new(Pin {
            mandatory: !retry && mode != Mode::OptionalWrongScheme,
            leaf: env.header.cert.clone(),
            public: Material::from_seed(alg, &[7; 48][..alg.length()])?
                .der_bytes()
                .to_vec(),
            scheme: if matches!(mode, Mode::WrongScheme | Mode::OptionalWrongScheme) {
                SignatureScheme::ED25519
            } else if alg == Algorithm::P384 {
                SignatureScheme::ECDSA_NISTP384_SHA384
            } else {
                SignatureScheme::ML_DSA_87
            },
        }))
    };
    let server = builder.clone().with_single_cert(
        vec![server.cert.der().clone()],
        rustls::pki_types::PrivatePkcs8KeyDer::from(server.signing_key.serialize_der()).into(),
    )?;
    // Like tests/terminal.py, retry only ephemeral-port collisions at listen().
    let mut retries = 4;
    let addr = loop {
        match TcpListener::bind("127.0.0.1:0").await {
            Ok(listener) => break listener,
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse && retries > 0 => retries -= 1,
            Err(e) => return Err(e.into()),
        }
    };
    let endpoint = addr.local_addr()?;
    profile.port = endpoint.port();
    let outcome = if signed {
        ":s 903 tester :ok"
    } else {
        ":s 904 tester :rejected"
    };
    let exchange = [
        ("CAP * LS :sasl=PLAIN,EXTERNAL", "CAP REQ :sasl"),
        ("CAP * ACK :sasl", "AUTHENTICATE EXTERNAL"),
        ("AUTHENTICATE +", "AUTHENTICATE +"),
        (outcome, "CAP END"),
    ];
    let accept = async {
        let mut acceptor = TlsAcceptor::from(Arc::new(server));
        if retry {
            assert!(acceptor.accept(addr.accept().await?.0).await.is_err());
        }
        if mode == Mode::UntrustedRetry {
            let other = rcgen::generate_simple_self_signed(vec![host.to_string()])?;
            let changed = builder.with_single_cert(
                vec![other.cert.der().clone()],
                rustls::pki_types::PrivatePkcs8KeyDer::from(other.signing_key.serialize_der())
                    .into(),
            )?;
            acceptor = TlsAcceptor::from(Arc::new(changed));
        }
        let mut stream = acceptor.accept(addr.accept().await?.0).await?;
        if !success {
            let mut buf = [0; 1];
            return Ok::<_, anyhow::Error>(stream.read(&mut buf).await.unwrap_or(0));
        }
        assert_eq!(
            stream
                .get_ref()
                .1
                .peer_certificates()
                .is_some_and(|certs| !certs.is_empty()),
            signed
        );
        let mut buf = [0; 12];
        stream.read_exact(&mut buf).await?;
        assert_eq!(&buf, b"CAP LS 302\r\n");
        for (line, expected) in exchange {
            stream.write_all(format!("{line}\r\n").as_bytes()).await?;
            stream.flush().await?;
            let mut buf = vec![0; expected.len() + 2];
            stream.read_exact(&mut buf).await?;
            assert_eq!(buf, format!("{expected}\r\n").as_bytes());
        }
        stream.write_all(b":s 001 tester :welcome\r\n").await?;
        stream.flush().await?;
        Ok(12)
    };
    let dial = async {
        let tls = if matches!(mode, Mode::SignError | Mode::UntrustedRetry) {
            let key = rustls::sign::CertifiedKey::new(
                vec![env.header.cert.clone().into()],
                Arc::new(BrokenKey),
            );
            crate::tls::Handshake::with_test_key(&profile, Arc::new(key))?
        } else {
            crate::tls::Handshake::new(&profile, Some(locked))?
        };
        let (mut stream, notice) = crate::session::loopback(&profile, endpoint, tls).await?;
        assert_eq!(
            notice.contains("without a client certificate"),
            retry,
            "{mode:?} {notice}"
        );
        let (mut login, lines) = profile.registration()?;
        stream
            .write_all(format!("{}\r\n", lines[0]).as_bytes())
            .await?;
        stream.flush().await?;
        for (line, _) in exchange {
            let mut buf = vec![0; line.len() + 2];
            stream.read_exact(&mut buf).await?;
            let msg = std::str::from_utf8(&buf)?.trim_end();
            let lines = login.receive(&crate::wire::Message::parse(msg).unwrap())?;
            assert_eq!(lines.len(), 1);
            stream
                .write_all(format!("{}\r\n", lines[0]).as_bytes())
                .await?;
            stream.flush().await?;
        }
        let mut welcome = [0; b":s 001 tester :welcome\r\n".len()];
        stream.read_exact(&mut welcome).await?;
        login.receive(
            &crate::wire::Message::parse(std::str::from_utf8(&welcome)?.trim_end()).unwrap(),
        )?;
        assert!(login.ready);
        assert_eq!(login.external_failure.is_some(), !signed);
        Ok::<_, anyhow::Error>(())
    };
    let ui = async {
        if mode == Mode::Wait {
            waiting.await?;
            // Advance past the network deadline while the token is still blocked.
            tokio::time::pause();
            tokio::time::advance(Duration::from_secs(21)).await;
            tokio::time::resume();
            tokio::time::sleep(Duration::from_millis(10)).await;
            let mut chat = crate::chat::Chat::new("tester", profile.registration()?.0);
            chat.dispatch("/status")?;
            assert!(chat.status.open);
            let ping = crate::wire::Message::parse("PING :alive").unwrap();
            assert_eq!(chat.receive(&ping)?, ["PONG :alive"]);
            release.send(())?;
        }
        Ok::<_, anyhow::Error>(())
    };
    let res = tokio::time::timeout(Duration::from_secs(50), async {
        tokio::join!(accept, dial, ui)
    })
    .await;
    let (server, client, ui) = res?;
    ui?;
    if success {
        client?;
        assert_eq!(server?, 12);
    } else {
        assert!(client.is_err());
        assert!(server.is_err() || server? == 0);
    }
    Ok(())
}
#[tokio::test(flavor = "current_thread")]
async fn ui_and_keepalive_run_during_slow_authentication() -> Result<()> {
    handshake(Algorithm::P384, false, Mode::Wait).await
}
#[tokio::test]
async fn authenticated_tls_and_external() -> Result<()> {
    handshake(Algorithm::P384, false, Mode::Valid).await?;
    handshake(Algorithm::P384, true, Mode::Valid).await?;
    handshake(Algorithm::MlDsa87, false, Mode::Valid).await
}
#[tokio::test]
async fn optional_client_auth_reaches_external_and_welcome_without_a_signature() -> Result<()> {
    for mode in [
        Mode::NoRequest,
        Mode::OptionalWrongScheme,
        Mode::Denied,
        Mode::SignError,
    ] {
        handshake(Algorithm::P384, false, mode).await?;
        handshake(Algorithm::P384, true, mode).await?;
    }
    Ok(())
}
#[tokio::test]
async fn failed_handshakes_send_no_irc() -> Result<()> {
    for mode in [
        Mode::Untrusted,
        Mode::UntrustedRetry,
        Mode::WrongHost,
        Mode::WrongScheme,
        Mode::Future,
    ] {
        handshake(Algorithm::P384, false, mode).await?;
        handshake(Algorithm::P384, true, mode).await?;
    }
    Ok(())
}
