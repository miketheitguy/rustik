use super::*;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use tokio::time::{Duration, advance};

fn open() -> Result<sign::Shared> {
    let (env, mut t) = fixture(Algorithm::P384)?;
    Material::from_seed(env.header.algorithm, &env.decrypt(&mut t)?)?.shared(&env.header)
}
#[tokio::test(start_paused = true)]
async fn one_prompt_independent_signers_fixed_expiry() -> Result<()> {
    let cache = grace::Grace::default();
    let calls = Arc::new(AtomicUsize::new(0));
    let request = || {
        let calls = calls.clone();
        cache.acquire(move || {
            calls.fetch_add(1, Ordering::SeqCst);
            open()
        })
    };
    let (a, b, c) = tokio::join!(request(), request(), request());
    let (a, b, c) = (a?, b?, c?);
    for (i, key) in [&a, &b, &c].iter().enumerate() {
        assert!(key.require_signature().is_err());
        let signer = key
            .cert
            .key
            .choose_scheme(&[SignatureScheme::ECDSA_NISTP384_SHA384])
            .unwrap();
        signer.sign(&[i as u8])?;
        key.require_signature()?;
        assert!(signer.sign(b"again").is_err());
    }
    advance(Duration::from_millis(4900)).await;
    let later = request().await?;
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(later.cert.cert, a.cert.cert);
    advance(Duration::from_millis(101)).await;
    let _fresh = request().await?;
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    cache.lock();
    let _new = request().await?;
    assert_eq!(calls.load(Ordering::SeqCst), 3);
    Ok(())
}

#[tokio::test]
async fn assigned_slots_queue_independently_and_share_only_matching_grants() -> Result<()> {
    use crate::config::{Authentication, Identity};
    let row = |host: &str, id: &str| {
        serde_json::json!({"Endpoint":format!("ircs://{host}"),
        "ClientCertProvider":format!("YUBIKEY:{}",id.repeat(64)),"ClientCertThumbprint":id.repeat(128)})
    };
    let config = crate::config::test_profile(&serde_json::json!({"Server":"one.invalid","Nick":"tester",
        "CertificateAssignments":[row("one.invalid","1"),row("two.invalid","2"),row("three.invalid","1")]}).to_string());
    let slot = |host| match config.assignments.lookup(host, 6697).unwrap() {
        Authentication::External {
            identity: Identity::YubiKey(s),
            ..
        } => s.grace.clone(),
        _ => panic!("expected assigned slot"),
    };
    let a = slot("one.invalid");
    let b = slot("two.invalid");
    let c = slot("three.invalid");
    let active = Arc::new(AtomicUsize::new(0));
    let prompts = Arc::new(AtomicUsize::new(0));
    let prompt = || {
        let active = active.clone();
        let prompts = prompts.clone();
        move || {
            assert_eq!(active.fetch_add(1, Ordering::SeqCst), 0);
            prompts.fetch_add(1, Ordering::SeqCst);
            let result = open();
            active.fetch_sub(1, Ordering::SeqCst);
            result
        }
    };
    let (first, second, third) = tokio::join!(
        a.acquire(prompt()),
        b.acquire(prompt()),
        c.acquire(prompt())
    );
    first?;
    second?;
    third?;
    assert_eq!(prompts.load(Ordering::SeqCst), 2);
    a.lock();
    b.acquire(|| bail!("other slot must stay open")).await?;
    assert!(
        c.acquire(|| bail!("shared slot must be locked"))
            .await
            .is_err()
    );
    Ok(())
}

#[tokio::test]
async fn cancellation_is_shared_and_does_not_authorize_retry() -> Result<()> {
    let cache = grace::Grace::default();
    let (first, second) = tokio::join!(biased;
        cache.acquire(||bail!("cancelled")),
        cache.acquire(open)
    );
    assert!(first.is_err() && second.is_err());
    cache.acquire(open).await?;
    let unrelated = grace::Grace::default();
    assert!(unrelated.acquire(|| bail!("other key")).await.is_err());
    cache.lock();
    let (tx, rx) = std::sync::mpsc::channel();
    let (started, ready) = tokio::sync::oneshot::channel();
    let cache2 = cache.clone();
    let waiter = tokio::spawn(async move {
        cache2
            .acquire(move || {
                let _ = started.send(());
                rx.recv()?;
                open()
            })
            .await
    });
    ready.await?;
    cache.lock();
    tx.send(())?;
    assert!(waiter.await?.is_err());
    assert!(cache.acquire(|| bail!("must verify again")).await.is_err());
    Ok(())
}
