mod common;
use common::driver::*;
use rtk_env::Clock;
use rtk_types::*;
use rtk_webhooks::{dispatcher::Dispatch, registration::Stance, signing::NoMac, *};
fn keys() -> rotation::SigningKeys {
    rotation::SigningKeys::new(Generation(1), WebhookSigner::Ed25519(common::key()), 100).unwrap()
}

#[tokio::test]
async fn plain_http_is_refused_and_policy_refresh_cannot_rewrite_a_retry() {
    let f = Fixture::new().await;
    let clear = config("http://sink.example/hook", registration::Kind::Egress, 1);
    assert_eq!(
        registration::Registration::propose(clear, checks(), &f.dispatcher.network, f.clock.now())
            .await
            .err()
            .unwrap()
            .outcome(),
        Outcome::PolicyDenied
    );
    let mut cfg = config(&f.origin.url, registration::Kind::Egress, 1);
    cfg.stance = Stance::DuplicateTolerant;
    let reg = f.with_config(cfg).await;
    let mut signing = keys();
    let mut job = f.job(&reg, 1, &mut signing).await;
    f.origin.sink.set_reply(rtk_testkit::Reply::Fail(503));
    let mut rng = rtk_crypto::SeededRng::from_u64(8);
    f.dispatcher
        .attempt(
            &mut job,
            &reg,
            &signing,
            &f.executor,
            &f.host,
            &NoMac,
            &mut rng,
        )
        .await
        .unwrap();
    f.clock.set(job.machine().next_attempt_at().unwrap());
    *f.host.consent.lock().unwrap() = Some(Outcome::PolicyStaleSyncRequired);
    assert_eq!(
        f.dispatcher
            .attempt(
                &mut job,
                &reg,
                &signing,
                &f.executor,
                &f.host,
                &NoMac,
                &mut rng
            )
            .await
            .unwrap(),
        Dispatch::Deferred(Outcome::PolicyStaleSyncRequired)
    );
    let mut rewritten = job.event().snapshot().unwrap();
    let at = rewritten
        .windows(b"message text".len())
        .position(|w| w == b"message text")
        .unwrap();
    rewritten[at..at + 12].copy_from_slice(b"changed text");
    assert_eq!(
        event::FrozenEvent::restore(&rewritten, job.event().digest())
            .err()
            .unwrap()
            .outcome(),
        Outcome::HeaderMismatch
    );
    *f.host.consent.lock().unwrap() = None;
    f.origin.sink.set_reply(rtk_testkit::Reply::Ok);
    f.dispatcher
        .attempt(
            &mut job,
            &reg,
            &signing,
            &f.executor,
            &f.host,
            &NoMac,
            &mut rng,
        )
        .await
        .unwrap();
    let sent = f.origin.sink.deliveries();
    assert_eq!(sent.len(), 2);
    assert_eq!(sent[0].body, sent[1].body);
    assert_eq!(sent[0].headers["webhook-id"], sent[1].headers["webhook-id"]);
}
