//! The partner orgs an administrator lists (PRD §18.1): whom an endpoint takes for a person of
//! another org, by which root and which log, and what it does when a partner's log contradicts
//! itself or a partner is taken off the list.
#[path = "common/mod.rs"]
mod common;

use common::{Member, Pki, introduce, manual_pki};
use rtk_proto::PrincipalKind;
use rtk_types::{HasOutcome, Outcome};

/// A connection file of `org`. Nothing here dials it.
fn file(org: &Pki) -> rtk_sdk::provision::Connection {
    org.connection("127.0.0.1:9443".parse().unwrap(), vec![1; 32])
}

async fn outcome_of(member: &Member, other: &Member) -> Option<Outcome> {
    let recorded = member.endpoint.record_principal(other.facts.clone()).await;
    recorded.err().map(|error| error.outcome())
}

#[tokio::test]
async fn only_people_of_listed_orgs_are_recorded() {
    let (home, _) = manual_pki();
    let (partner, stranger) = (home.separate_org(9), home.separate_org(11));
    let alice = Member::enroll(&home, 1, PrincipalKind::Human).await;
    let bob = Member::enroll(&partner, 2, PrincipalKind::Human).await;
    let eve = Member::enroll(&stranger, 3, PrincipalKind::Human).await;
    assert_eq!(outcome_of(&alice, &bob).await, Some(Outcome::NotAdmitted));

    let list = home.partners(vec![file(&partner)]);
    alice.endpoint.trust_partners(Some(list)).await.unwrap();
    assert_eq!(outcome_of(&alice, &bob).await, None);
    assert_eq!(outcome_of(&alice, &eve).await, Some(Outcome::NotAdmitted));
    let listed = alice.endpoint.partners().await.unwrap().unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!((listed[0].org, listed[0].witnesses), (partner.org, 3));
    // The logs of the two orgs have the same name and key here, and say different things. That is
    // no contradiction of either.
    let carol = Member::enroll(&home, 4, PrincipalKind::Human).await;
    introduce(&alice, &carol).await;
    let listed = alice.endpoint.partners().await.unwrap().unwrap();
    assert!(!listed[0].contradicted);

    // Taken off the list, its people are strangers again.
    let list = home.partners(vec![file(&stranger)]);
    alice.endpoint.trust_partners(Some(list)).await.unwrap();
    assert_eq!(outcome_of(&alice, &bob).await, Some(Outcome::NotAdmitted));
    assert_eq!(outcome_of(&alice, &eve).await, None);
    alice.endpoint.trust_partners(None).await.unwrap();
    assert_eq!(outcome_of(&alice, &eve).await, Some(Outcome::NotAdmitted));
    assert!(alice.endpoint.partners().await.unwrap().unwrap().is_empty());
}

/// A list counts only with the signature of the endpoint's own org, and as a whole.
#[tokio::test]
async fn a_list_that_is_not_the_own_orgs_counts_for_nothing() {
    let (home, _) = manual_pki();
    let (partner, stranger) = (home.separate_org(9), home.separate_org(11));
    let alice = Member::enroll(&home, 1, PrincipalKind::Human).await;
    let bob = Member::enroll(&partner, 2, PrincipalKind::Human).await;
    let good = || home.partners(vec![file(&partner)]);

    let mut resigned = good();
    resigned.statement.partners = vec![file(&stranger)];
    let forged = rtk_proto::Signed::sign(good().statement, &stranger.root).unwrap();
    for (list, expected) in [
        (resigned, Outcome::SignatureInvalid),
        (forged, Outcome::SignatureInvalid),
        (
            stranger.partners(vec![file(&partner)]),
            Outcome::NotAdmitted,
        ),
        (
            home.partners(vec![file(&partner), file(&partner)]),
            Outcome::Malformed,
        ),
        (home.partners(vec![file(&home)]), Outcome::Malformed),
    ] {
        alice.endpoint.trust_partners(Some(good())).await.unwrap();
        let refused = alice.endpoint.trust_partners(Some(list)).await;
        assert_eq!(refused.unwrap_err().outcome(), expected);
        // What was trusted before does not stand in for it, and the endpoint says why.
        assert_eq!(alice.endpoint.partners().await.unwrap(), Err(expected));
        assert_eq!(outcome_of(&alice, &bob).await, Some(Outcome::NotAdmitted));
    }
    alice.endpoint.trust_partners(Some(good())).await.unwrap();
    assert_eq!(outcome_of(&alice, &bob).await, None);
}

/// A partner's log that shows two histories admits nobody any more. The own org's people, and the
/// own log, are not touched by it.
#[tokio::test]
async fn a_partners_forked_log_stops_only_that_partner() {
    let (home, _) = manual_pki();
    // The same org twice: one operator that keeps two logs under one key.
    let (shown, hidden) = (home.separate_org(9), home.separate_org(9));
    let alice = Member::enroll(&home, 1, PrincipalKind::Human).await;
    let bob = Member::enroll(&shown, 2, PrincipalKind::Human).await;
    let eve = Member::enroll(&hidden, 3, PrincipalKind::Human).await;
    let list = || home.partners(vec![file(&shown)]);
    alice.endpoint.trust_partners(Some(list())).await.unwrap();
    assert_eq!(outcome_of(&alice, &bob).await, None);
    assert_eq!(outcome_of(&alice, &eve).await, Some(Outcome::PolicyDenied));
    let listed = alice.endpoint.partners().await.unwrap().unwrap();
    assert!(listed[0].contradicted);
    // The evidence outlives a new copy of the list.
    alice.endpoint.trust_partners(Some(list())).await.unwrap();
    assert!(outcome_of(&alice, &bob).await.is_some());

    let carol = Member::enroll(&home, 4, PrincipalKind::Human).await;
    introduce(&alice, &carol).await;
    alice.endpoint.require_fresh_authority().await.unwrap();
}
