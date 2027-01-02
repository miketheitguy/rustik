use super::*;
use std::sync::Arc;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    time::timeout,
};
use tokio_rustls::{TlsAcceptor, rustls};

fn profile() -> Config {
    crate::config::test_profile(r#"{"Server":"localhost","Nick":"tester"}"#)
}

#[tokio::test]
async fn native_resolution_and_literal_bypass() -> Result<()> {
    let mut config = profile();
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    config.port = listener.local_addr()?.port();
    let mut race = Race::new(&config, None);
    assert_eq!(race.next(2).await?.0.peer_addr()?, listener.local_addr()?);
    drop(race);
    config.server = "::1".into();
    let race = Race::new(&config, None);
    assert!(race.lookups.iter().all(Option::is_none));
    assert_eq!(race.queue[0].len(), 1);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn grace_negative_answer_and_scoped_duplicates() {
    let config = profile();
    let mut race = Race::new(&config, None);
    race.preferred = 0;
    let a = "127.0.0.1:6697".parse().unwrap();
    race.answer(1, Ok(vec![a, a]));
    assert_eq!(race.next, Instant::now() + GRACE);
    race.answer(0, Ok(vec![]));
    assert_eq!(race.next, Instant::now());
    assert_eq!(race.queue[1].len(), 1);
    let mut race = Race::new(&config, None);
    race.answer(
        0,
        Ok(vec![
            "[fe80::1%3]:6697".parse().unwrap(),
            "[fe80::1%4]:6697".parse().unwrap(),
        ]),
    );
    assert_eq!(race.queue[0].len(), 2);
}

#[tokio::test(start_paused = true)]
async fn stalled_attempt_allows_other_family_and_deadline_holds() {
    let config = profile();
    let mut race = Race::new(&config, None);
    race.answer(0, Ok(vec!["[::1]:6697".parse().unwrap()]));
    race.launch(2).unwrap();
    race.active[0].1 = Box::pin(std::future::pending());
    let start = Instant::now();
    race.answer(1, Ok(vec!["127.0.0.1:6697".parse().unwrap()]));
    assert_eq!(race.preferred, 1);
    assert_eq!(race.next, start + DELAY);
    race.queue[1].clear();
    assert!(race.next(2).await.is_err());
    assert_eq!(start.elapsed(), BUDGET);
}

async fn tls_fixture(stall: bool, wrong_name: bool) -> Result<()> {
    let mut config = profile();
    let host = if wrong_name {
        "wrong.invalid"
    } else {
        "localhost"
    };
    let key = rcgen::generate_simple_self_signed(vec![host.to_string()])?;
    let der = key.cert.der().clone();
    #[cfg(windows)]
    {
        config.test_root = Some(der.clone());
    }
    #[cfg(target_os = "linux")]
    {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(der.clone())?;
        config.server_roots = Some(Arc::new(roots));
    }
    let server = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_no_client_auth()
    .with_single_cert(
        vec![der],
        rustls::pki_types::PrivatePkcs8KeyDer::from(key.signing_key.serialize_der()).into(),
    )?;
    let acceptor = TlsAcceptor::from(Arc::new(server));
    let first = TcpListener::bind("[::1]:0").await?;
    let second = TcpListener::bind("127.0.0.1:0").await?;
    let mut race = Race::new(&config, None);
    race.answer(0, Ok(vec![first.local_addr()?]));
    race.answer(1, Ok(vec![second.local_addr()?]));
    let initial = race.next(2).await?;
    assert!(initial.0.peer_addr()?.is_ipv6());
    let primary = async {
        let (mut socket, _) = first.accept().await?;
        if wrong_name {
            assert!(acceptor.accept(socket).await.is_err());
        } else if stall {
            let mut buf = Vec::new();
            let _ = socket.read_to_end(&mut buf).await;
            assert!(!buf.is_empty());
        }
        Ok::<_, anyhow::Error>(())
    };
    let backup = async {
        if !wrong_name {
            let mut stream = acceptor.accept(second.accept().await?.0).await?;
            let mut buf = [0; 12];
            stream.read_exact(&mut buf).await?;
            assert_eq!(&buf, b"CAP LS 302\r\n");
        }
        Ok::<_, anyhow::Error>(())
    };
    let client = async {
        let result = secure(race, initial, tls::Handshake::new(&config, None)?).await;
        if wrong_name {
            assert!(result.is_err());
            assert!(
                timeout(Duration::from_millis(100), second.accept())
                    .await
                    .is_err()
            );
        } else {
            let (mut stream, _, _, _) = result?;
            stream.write_all(b"CAP LS 302\r\n").await?;
            stream.flush().await?;
        }
        Ok::<_, anyhow::Error>(())
    };
    timeout(Duration::from_secs(9), async {
        tokio::try_join!(client, primary, backup)
    })
    .await??;
    Ok(())
}

#[tokio::test]
async fn stalled_tls_promotes_standby() -> Result<()> {
    tls_fixture(true, false).await
}
#[tokio::test]
async fn eof_before_tls_promotes_alternate() -> Result<()> {
    tls_fixture(false, false).await
}
#[tokio::test]
async fn certificate_rejection_is_terminal() -> Result<()> {
    tls_fixture(false, true).await
}

#[tokio::test(start_paused = true)]
async fn older_failure_preserves_tls_progress_timer() {
    let config = profile();
    let mut race = Race::new(&config, None);
    race.lookups = [None, None];
    race.launches = 2;
    race.last_success = 1;
    let newer = Instant::now() + DELAY;
    race.next = newer;
    race.failed(race.last_success);
    assert_eq!(race.next, newer);
    race.last_success = 2;
    race.active.push((
        Instant::now(),
        Box::pin(async { anyhow::bail!("older refusal") }),
        1,
    ));
    let extended = Instant::now() + 2 * DELAY;
    race.next = extended;
    assert!(race.next(1).await.is_err());
    assert_eq!(race.next, extended);
}

#[tokio::test]
async fn changed_route_prevents_new_attempt() {
    let config = profile();
    let mut race = Race::new(&config, None);
    race.network[0] = Some("127.0.0.99".parse().unwrap());
    race.answer(0, Ok(vec!["[::1]:6697".parse().unwrap()]));
    assert!(race.launch(2).unwrap_err().is::<route::Changed>());
    assert!(race.active.is_empty());
}

#[tokio::test]
async fn slow_ident_does_not_block_the_other_family() -> Result<()> {
    let mut config = profile();
    config.ident.user = Some("alias".into());
    let (client, mut events) = crate::ident::delayed_first();
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let mut race = Race::new(&config, Some(&client));
    race.answer(0, Ok(vec!["[::1]:6697".parse()?]));
    race.answer(1, Ok(vec![listener.local_addr()?]));
    race.preferred = 0;
    let winner = timeout(Duration::from_secs(2), race.next(2)).await??;
    drop(race);
    assert_eq!(winner.0.peer_addr()?, listener.local_addr()?);
    drop(winner);
    drop(client);
    let mut log = Vec::new();
    while let Some(event) = events.recv().await {
        log.push(event);
    }
    assert_eq!(
        log,
        [
            (1, "begin"),
            (2, "begin"),
            (2, "confirm"),
            (1, "end"),
            (2, "end")
        ]
    );
    Ok(())
}
