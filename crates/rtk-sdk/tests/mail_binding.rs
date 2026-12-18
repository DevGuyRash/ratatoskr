//! The email bridge encrypts relay-sealed mail only to a key a live mail-encryption binding names,
//! read at a fresh witnessed key-transparency head (PRD §4.11, §17.6).
mod common;

use common::Pki;
use rtk_proto::PrincipalKind;
use rtk_types::{DurationMs, HasOutcome, Outcome, Timestamp};
use std::sync::Arc;

fn binding(role: &str, at: u64, now: Timestamp) -> rtk_kt::ExternalKeyRoleBinding {
    rtk_kt::ExternalKeyRoleBinding {
        key_fingerprint: vec![0x4d; 20],
        role: role.into(),
        kt_position: at,
        valid_from: now,
        expires_at: Some(now.saturating_add(DurationMs::from_days(1))),
        revoked_at: None,
        compromised_since: None,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_a_live_mail_encryption_binding_at_a_fresh_head_names_a_key() {
    let clock = rtk_env::ManualClock::new(Timestamp::from_millis(
        DurationMs::from_days(20_000).as_millis(),
    ));
    let pki = Pki::new(Arc::new(clock.clone()));
    let bridge = common::Member::enroll(&pki, 10951, PrincipalKind::Service).await;
    let mut human = common::Member::enroll(&pki, 10952, PrincipalKind::Human).await;
    let certificate = human
        .endpoint
        .identity()
        .await
        .unwrap()
        .certificate
        .statement;
    let read = |member: &common::Member| {
        let endpoint = bridge.endpoint.clone();
        let principal = member.principal;
        async move { endpoint.mail_encryption_binding(principal, None).await }
    };
    // A principal this endpoint has never looked up has no binding it can use.
    assert_eq!(read(&human).await.unwrap_err().outcome(), Outcome::NotFound);
    // A controller binding of the same key authorizes no encryption.
    let next = human.facts.kt[0].lookup.head.size + 1;
    human.facts.kt.push(pki.kt_with_attributes(
        certificate.clone(),
        vec![rtk_kt::KtAttribute::ExternalKeyRole(binding(
            "controller",
            next,
            pki.now(),
        ))],
    ));
    bridge
        .endpoint
        .record_principal(human.facts.clone())
        .await
        .unwrap();
    assert_eq!(read(&human).await.unwrap_err().outcome(), Outcome::NotFound);
    // A live mail-encryption binding at a fresh head names its key.
    let next = human.facts.kt.last().unwrap().lookup.head.size + 1;
    let live = binding("mail-encryption", next, pki.now());
    human.facts.kt.push(pki.kt_with_attributes(
        certificate.clone(),
        vec![rtk_kt::KtAttribute::ExternalKeyRole(live.clone())],
    ));
    bridge
        .endpoint
        .record_principal(human.facts.clone())
        .await
        .unwrap();
    let found = read(&human).await.unwrap();
    assert_eq!(found.principal, human.principal);
    assert_eq!(found.fingerprint, live.key_fingerprint);
    // A stale head cannot establish it.
    let fresh = pki.now();
    clock.advance(DurationMs::from_hours(2));
    assert_eq!(
        read(&human).await.unwrap_err().outcome(),
        Outcome::PolicyInputStale
    );
    clock.set(fresh);
    // Revoked at the head the reader uses: no binding.
    let next = human.facts.kt.last().unwrap().lookup.head.size + 1;
    let mut revoked = live;
    revoked.revoked_at = Some(next);
    human.facts.kt.push(pki.kt_with_attributes(
        certificate,
        vec![rtk_kt::KtAttribute::ExternalKeyRole(revoked)],
    ));
    bridge
        .endpoint
        .record_principal(human.facts.clone())
        .await
        .unwrap();
    assert_eq!(read(&human).await.unwrap_err().outcome(), Outcome::NotFound);
}
