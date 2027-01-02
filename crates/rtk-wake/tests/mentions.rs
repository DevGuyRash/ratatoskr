use rtk_types::{DurationMs, Generation, Outcome, PrincipalId, Timestamp, WakeLevel};
use rtk_wake::*;
use std::collections::{BTreeMap, BTreeSet};
fn p(n: u128) -> PrincipalId {
    PrincipalId::from_bytes(n.to_le_bytes())
}
fn recipient(n: u128) -> MentionRecipient {
    MentionRecipient {
        principal: p(n),
        in_roster: true,
        subscribed: true,
        pull_allowed: false,
        max_level: NotificationLevel::Wake(WakeLevel::Urgent),
        policy_allows: true,
    }
}
fn limiter(count: u32) -> MentionRateLimiter {
    MentionRateLimiter::new(WakeBudget::new(count, DurationMs::from_secs(60)))
}
fn input<'a>(recipients: &'a [MentionRecipient], wake: &'a WakeRequest) -> MentionRequest<'a> {
    MentionRequest {
        target: MentionTarget::Role {
            membership_epoch: Generation(57),
        },
        recipients,
        mention_all_right: true,
        multicast_right: true,
        wake,
        claimant: None,
    }
}
#[test]
fn mention_denials_are_uniform_for_nonmember_missing_scope_muted_and_flood() {
    let none = WakeRequest::none();
    let mut expected = None;
    for facts in [
        MentionRecipient {
            in_roster: false,
            ..recipient(1)
        },
        MentionRecipient {
            policy_allows: false,
            ..recipient(1)
        },
        MentionRecipient {
            max_level: NotificationLevel::Delivered,
            ..recipient(1)
        },
    ] {
        let recipients = [facts];
        let resolution = resolve_mention(
            Timestamp::UNIX_EPOCH,
            &input(&recipients, &none),
            &mut limiter(1),
            1,
        )
        .unwrap();
        assert_eq!(
            resolution.statuses.get(&p(1)).copied().unwrap().outcome(),
            Some(Outcome::NotNotifiedRecipientPolicy)
        );
        if let Some(expected) = &expected {
            assert_eq!(&resolution, expected);
        } else {
            expected = Some(resolution);
        }
    }
    let recipients = [recipient(1)];
    let flooded = resolve_mention(
        Timestamp::UNIX_EPOCH,
        &input(&recipients, &none),
        &mut limiter(0),
        1,
    )
    .unwrap();
    assert_eq!(Some(flooded), expected);
}
#[test]
fn per_member_consent_and_pull_limit_flags_and_wake_levels() {
    let recipients = [
        recipient(1),
        MentionRecipient {
            policy_allows: false,
            ..recipient(2)
        },
        MentionRecipient {
            subscribed: false,
            ..recipient(3)
        },
        MentionRecipient {
            subscribed: false,
            pull_allowed: true,
            max_level: NotificationLevel::Flag,
            ..recipient(4)
        },
        MentionRecipient {
            max_level: NotificationLevel::Wake(WakeLevel::Normal),
            ..recipient(5)
        },
    ];
    let wake = WakeRequest::new(WakeLevel::Urgent, (1..=5).map(p)).unwrap();
    let resolution = resolve_mention(
        Timestamp::UNIX_EPOCH,
        &input(&recipients, &wake),
        &mut limiter(1),
        5,
    )
    .unwrap();
    assert_eq!(resolution.flag_targets, BTreeSet::from([p(1), p(4), p(5)]));
    assert_eq!(
        resolution.wake_targets,
        BTreeMap::from([(p(1), WakeLevel::Urgent), (p(5), WakeLevel::Normal)])
    );
    assert_eq!(
        resolution.statuses.get(&p(2)),
        Some(&MentionStatus::NotNotified)
    );
    assert_eq!(
        resolution.statuses.get(&p(3)),
        Some(&MentionStatus::ValidNotDelivered)
    );
    assert_eq!(resolution.role_membership_epoch, Some(Generation(57)));
}
#[test]
fn large_group_flags_ignore_wake_fanout_cap_and_flood_limit_counts_one_operation() {
    let recipients: Vec<_> = (0..200).map(recipient).collect();
    let none = WakeRequest::none();
    let mut rate = limiter(1);
    let resolution = resolve_mention(
        Timestamp::UNIX_EPOCH,
        &input(&recipients, &none),
        &mut rate,
        0,
    )
    .unwrap();
    assert_eq!(resolution.flag_targets.len(), 200);
    assert!(resolution.wake_targets.is_empty());
    let exhausted = resolve_mention(
        Timestamp::UNIX_EPOCH,
        &input(&recipients, &none),
        &mut rate,
        0,
    )
    .unwrap();
    assert!(exhausted.flag_targets.is_empty());
    assert!(
        exhausted
            .statuses
            .values()
            .all(|status| *status == MentionStatus::NotNotified)
    );
    let wake = WakeRequest::new(WakeLevel::Normal, (0..200).map(p)).unwrap();
    let limited = resolve_mention(
        Timestamp::UNIX_EPOCH,
        &input(&recipients, &wake),
        &mut limiter(1),
        1,
    )
    .unwrap();
    assert_eq!(limited.flag_targets.len(), 200);
    assert!(limited.wake_targets.is_empty());
    assert_eq!(limited.wake_outcome, Some(Outcome::Overloaded));
}
#[test]
fn role_anycast_and_group_multicast_never_fabricate_a_wake_request() {
    let recipients = [recipient(1), recipient(2)];
    let wake = WakeRequest::new(WakeLevel::Normal, [p(1), p(2)]).unwrap();
    let mut request = input(&recipients, &wake);
    request.multicast_right = false;
    request.claimant = Some(p(2));
    let anycast = resolve_mention(Timestamp::UNIX_EPOCH, &request, &mut limiter(1), 1).unwrap();
    assert_eq!(anycast.flag_targets.len(), 2);
    assert_eq!(
        anycast.wake_targets,
        BTreeMap::from([(p(2), WakeLevel::Normal)])
    );
    request.claimant = Some(p(9));
    let no_claim = resolve_mention(Timestamp::UNIX_EPOCH, &request, &mut limiter(1), 1).unwrap();
    assert_eq!(no_claim.wake_outcome, Some(Outcome::NoWillingExecutor));
    assert_eq!(no_claim.flag_targets.len(), 2);
    request.target = MentionTarget::Group;
    let group = resolve_mention(Timestamp::UNIX_EPOCH, &request, &mut limiter(1), 2).unwrap();
    assert!(group.wake_targets.is_empty());
    assert_eq!(group.flag_targets.len(), 2);
    request.mention_all_right = false;
    assert_eq!(
        resolve_mention(Timestamp::UNIX_EPOCH, &request, &mut limiter(1), 2),
        Err(WakeError::MentionRightRequired)
    );
    let none = WakeRequest::none();
    let no_wake = resolve_mention(
        Timestamp::UNIX_EPOCH,
        &input(&recipients, &none),
        &mut limiter(1),
        2,
    )
    .unwrap();
    assert!(no_wake.wake_targets.is_empty());
}
#[test]
fn a_principal_mention_never_notifies_a_missing_roster_member_or_an_unsigned_wake_target() {
    let recipients = [recipient(1)];
    let wake = WakeRequest::new(WakeLevel::Urgent, [p(2)]).unwrap();
    let mut request = input(&recipients, &wake);
    request.target = MentionTarget::Principal(p(1));
    let resolution = resolve_mention(Timestamp::UNIX_EPOCH, &request, &mut limiter(0), 1).unwrap();
    assert_eq!(resolution.flag_targets, BTreeSet::from([p(1)]));
    assert!(resolution.wake_targets.is_empty());
    request.target = MentionTarget::Principal(p(3));
    let resolution = resolve_mention(Timestamp::UNIX_EPOCH, &request, &mut limiter(0), 1).unwrap();
    assert_eq!(
        resolution.statuses,
        BTreeMap::from([(p(3), MentionStatus::NotNotified)])
    );
    assert!(resolution.flag_targets.is_empty());
}

/// A receiver forgets a limiter once nothing taken from it counts, and decides as if it had kept it.
#[test]
fn a_limiter_counts_for_its_window_and_then_is_as_good_as_a_new_one() {
    let none = WakeRequest::none();
    let recipients = [recipient(1)];
    let mut used = limiter(1);
    let at = |seconds| Timestamp::UNIX_EPOCH.saturating_add(DurationMs::from_secs(seconds));
    assert!(!used.counts_at(at(0)));
    let mention = |limiter: &mut MentionRateLimiter, seconds| {
        resolve_mention(at(seconds), &input(&recipients, &none), limiter, 1).unwrap()
    };
    mention(&mut used, 0);
    assert!(used.counts_at(at(59)));
    assert!(!used.counts_at(at(60)));
    let (mut kept, mut fresh) = (used, limiter(1));
    assert_eq!(mention(&mut kept, 60), mention(&mut fresh, 60));
    assert!(kept.counts_at(at(61)));
}
