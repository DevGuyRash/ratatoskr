//! PRD §5.1 and §8: unknown authority admits protective holds and refuses loosening.
mod common;
use common::{Member, system_pki};
use rtk_proto::PrincipalKind;
use rtk_sdk::{
    SpaceKind,
    space_management::{CreationOptions, PolicyChange},
};
use rtk_types::{
    Confidentiality, Discoverability, DurationMs, Generation, HasOutcome, Outcome, RetentionClass,
};

#[tokio::test]
async fn stale_authority_admits_a_protective_hold_but_not_a_retention_relaxation() {
    let pki = system_pki();
    let member = Member::enroll_with_feeds(
        &pki,
        8910,
        PrincipalKind::Human,
        rtk_proto::Signed::sign(rtk_sdk::AuthorityFeeds::default(), &pki.broker).unwrap(),
    )
    .await;
    let options = || CreationOptions {
        name: "retained notes".into(),
        policy: None,
        confidentiality: Confidentiality::Sealed,
        discoverability: Discoverability::Private,
        retention: RetentionClass::new(DurationMs::from_hours(1), None),
        group: Default::default(),
        witness_k: None,
        kt_max_staleness: None,
        verified_within: None,
    };
    let hold = member
        .endpoint
        .create_named_space(
            pki.template(rtk_policy::SpaceTemplate::Solo),
            SpaceKind::Solo,
            options(),
        )
        .await
        .unwrap();
    let loosen = member
        .endpoint
        .create_named_space(
            pki.template(rtk_policy::SpaceTemplate::Solo),
            SpaceKind::Solo,
            options(),
        )
        .await
        .unwrap();
    assert_eq!(
        member
            .endpoint
            .require_fresh_authority()
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyInputStale
    );
    assert_eq!(
        member
            .endpoint
            .change_space_policy(
                loosen,
                Generation(1),
                PolicyChange {
                    retention: RetentionClass::new(DurationMs::ZERO, None),
                    ..Default::default()
                }
            )
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyInputStale
    );
    // An admitted hold is durably queued; only its broker commit can apply generation 2.
    let (queued, next) = member
        .endpoint
        .change_space_policy(
            hold,
            Generation(1),
            PolicyChange {
                retention: RetentionClass::new(DurationMs::from_hours(2), None),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(next, Generation(2));
    assert_eq!(
        member.endpoint.outbox_status(queued).await.unwrap(),
        rtk_sdk::OutboxStatus::Queued
    );
}
