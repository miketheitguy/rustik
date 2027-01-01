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
    net::{TcpListener, TcpStream},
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
    leaf: Vec<u8>,
    public: Vec<u8>,
    scheme: SignatureScheme,
}
impl ClientCertVerifier for Pin {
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

#[derive(PartialEq, Debug, Clone, Copy)]
enum Mode {
    Valid,
    #[cfg(all(windows, feature = "msix"))]
    Untrusted,
    NoRequest,
    WrongHost,
    Future,
    WrongScheme,
    Denied,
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
    let success = matches!(mode, Mode::Valid | Mode::Wait);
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
    #[cfg(all(windows, feature = "msix"))]
    if mode != Mode::Untrusted {
        profile.test_root = Some(server.cert.der().clone());
    }
    #[cfg(not(all(windows, feature = "msix")))]
    let path = {
        let path = std::env::temp_dir().join(format!("rustik-{}.pem", digest(&random::<32>()?)));
        fs::File::create_new(&path)?.write_all(server.cert.pem().as_bytes())?;
        profile.ca_file = Some(crate::certificate_file::CaFile::new(
            &std::env::temp_dir(),
            path.clone(),
        ));
        path
    };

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
            leaf: env.header.cert.clone(),
            public: Material::from_seed(alg, &[7; 48][..alg.length()])?
                .der_bytes()
                .to_vec(),
            scheme: if mode == Mode::WrongScheme {
                SignatureScheme::ED25519
            } else if alg == Algorithm::P384 {
                SignatureScheme::ECDSA_NISTP384_SHA384
            } else {
                SignatureScheme::ML_DSA_87
            },
        }))
    };
    let server = builder.with_single_cert(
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
    let exchange = [
        ("CAP * LS :sasl=PLAIN,EXTERNAL", "CAP REQ :sasl"),
        ("CAP * ACK :sasl", "AUTHENTICATE EXTERNAL"),
        ("AUTHENTICATE +", "AUTHENTICATE +"),
        (":s 903 tester :ok", "CAP END"),
    ];
    let accept = async {
        let (socket, _) = addr.accept().await?;
        let mut stream = TlsAcceptor::from(Arc::new(server)).accept(socket).await?;
        if !success {
            let mut buf = [0; 1];
            return Ok::<_, anyhow::Error>(stream.read(&mut buf).await.unwrap_or(0));
        }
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
        Ok(12)
    };
    let dial = async {
        let tcp = TcpStream::connect(endpoint).await?;
        let (mut stream, _) = crate::tls::connect(&profile, tcp, Some(locked)).await?;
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
    #[cfg(not(all(windows, feature = "msix")))]
    fs::remove_file(path)?;
    let (server, client, ui) = res?;
    ui?;
    if success {
        client?;
        assert_eq!(server?, 12);
    } else {
        assert!(client.is_err());
        if mode == Mode::Denied {
            assert!(format!("{:#}", client.unwrap_err()).contains("simulated token refusal"));
        }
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
async fn failed_handshakes_send_no_irc() -> Result<()> {
    for mode in [
        #[cfg(all(windows, feature = "msix"))]
        Mode::Untrusted,
        Mode::NoRequest,
        Mode::WrongHost,
        Mode::WrongScheme,
        Mode::Future,
        Mode::Denied,
    ] {
        handshake(Algorithm::P384, false, mode).await?;
        handshake(Algorithm::P384, true, mode).await?;
    }
    Ok(())
}
