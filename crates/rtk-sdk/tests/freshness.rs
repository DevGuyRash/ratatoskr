//! Authority attestations retain their actual observation time (§5.1, §7.6, §12.1).
mod common;

use common::{Member, Pki};
use rtk_env::{Clock, ManualClock, SystemClock};
use rtk_policy::SpaceTemplate;
use rtk_proto::PrincipalKind;
use rtk_sdk::SpaceKind;
use rtk_types::DurationMs;
use rtk_types::{HasOutcome, Outcome};

#[tokio::test]
async fn forged_feeds_and_kt_lookups_are_refused() {
    let pki = common::system_pki();
    let alice = Member::enroll(&pki, 3502, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 3503, PrincipalKind::Human).await;
    let mut feeds = pki.feeds(2);
    feeds.statement.revoked_tokens.push(vec![1, 2, 3]);
    assert_eq!(
        alice
            .endpoint
            .apply_feeds(feeds)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::SignatureInvalid
    );
    let mut facts = bob.facts.clone();
    facts.kt[0].lookup.entry.devices.clear();
    assert!(alice.endpoint.record_principal(facts).await.is_err());
    alice
        .endpoint
        .record_principal(bob.facts.clone())
        .await
        .unwrap();
    alice
        .endpoint
        .apply_kt_checkpoint(bob.facts.kt[0].checkpoint.clone(), Vec::new())
        .await
        .unwrap();
}
use std::sync::Arc;

#[tokio::test]
async fn a_replayed_feed_cannot_refresh_kt_age() {
    let clock = Arc::new(ManualClock::new(SystemClock.now()));
    let pki = Pki::new(clock.clone());
    let member = Member::enroll(&pki, 3501, PrincipalKind::Human).await;
    let space = member
        .endpoint
        .create_space(pki.template(SpaceTemplate::Solo), SpaceKind::Solo)
        .await
        .unwrap();
    let old = pki.feeds(1);
    clock.advance(rtk_types::defaults::KT_MAX_STALENESS.saturating_add(DurationMs::from_millis(1)));
    assert!(member.endpoint.automation_paused(space).await.unwrap());
    member.endpoint.apply_feeds(old).await.unwrap();
    assert!(
        member.endpoint.automation_paused(space).await.unwrap(),
        "replaying a head must not attest that it is current now"
    );
}
