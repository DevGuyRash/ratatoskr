use rtk_policy::*;
use rtk_types::{HasOutcome, LinkLevel, ReachClass, Timestamp};

fn join(level: LinkLevel, reader: ReachClass) -> LinkRequest {
    LinkRequest {
        level,
        verb: LinkVerb::JoinGuest,
        reader,
        expiry: Some(Timestamp::from_millis(3_600_000)),
        now: Timestamp::UNIX_EPOCH,
        author_allows: true,
        approve_on_redeem: true,
        ..Default::default()
    }
}

// PRD §13.5/§13.6 and spec 11 T-JL-9: these are creation-time refusals,
// including when L2 would otherwise return its server-passphrase downgrade.
#[test]
fn forbidden_membership_links_precede_passphrase_and_reach_class_verdicts() {
    let registry = OperationRegistry::core();
    for level in [LinkLevel::L1, LinkLevel::L2] {
        for verb in [LinkVerb::JoinGuest, LinkVerb::Enroll] {
            for reader in [
                ReachClass::R0,
                ReachClass::R1,
                ReachClass::R2,
                ReachClass::R3,
            ] {
                for passphrase_checked_by_server in [false, true] {
                    let request = LinkRequest {
                        verb,
                        passphrase_checked_by_server,
                        ..join(level, reader)
                    };
                    let locked = LinkRequest {
                        target_locked: true,
                        ..request.clone()
                    };
                    let error = evaluate_link(&registry, &locked).unwrap_err();
                    assert_eq!(
                        error,
                        PolicyError::LinkForbidden(LinkForbiddenReason::JoinLockedSpace)
                    );
                    assert_eq!(error.outcome().to_string(), "policy-denied");

                    let unapproved = LinkRequest {
                        target_host_confidential: true,
                        approve_on_redeem: false,
                        ..request
                    };
                    let error = evaluate_link(&registry, &unapproved).unwrap_err();
                    assert_eq!(
                        error,
                        PolicyError::LinkForbidden(
                            LinkForbiddenReason::JoinHostConfidentialWithoutApproval
                        )
                    );
                    assert_eq!(error.outcome().to_string(), "policy-denied");
                }
            }
        }
    }
}

#[test]
fn membership_verbs_remain_unavailable_at_l0_and_l3() {
    let registry = OperationRegistry::core();
    for level in [LinkLevel::L0, LinkLevel::L3] {
        for verb in [LinkVerb::JoinGuest, LinkVerb::Enroll] {
            for (holder_bound, plaintext_by_broker) in
                [(false, false), (true, false), (false, true), (true, true)]
            {
                let request = LinkRequest {
                    verb,
                    holder_bound,
                    plaintext_by_broker,
                    target_locked: true,
                    target_host_confidential: true,
                    approve_on_redeem: false,
                    ..join(level, ReachClass::R3)
                };
                let decision = evaluate_link(&registry, &request).unwrap();
                assert_eq!(decision.verdict, LinkVerdict::NotAvailable);
                assert_eq!(decision.label, None);
            }
        }
    }
}
