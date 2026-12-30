mod common;
use common::*;
use rtk_crypto::SeededRng;
use rtk_delivery::*;
use rtk_proto::NoticePayload;
use rtk_types::*;
use std::collections::BTreeSet;

#[test]
fn outbound_horizon_and_redrive_window_are_timeouts_not_ceiling_expiry() {
    let classification = contract(EffectClass::E3, E3Stance::AtMostOnce);
    let mut machine = OutboundMachine::new(
        OutboundKind::EgressWebhook,
        effect(1),
        r(1),
        classification,
        t(1),
    )
    .unwrap();
    let horizon = t(1).saturating_add(defaults::RETRY_HORIZON);
    assert_eq!(
        machine
            .authorize(AuthorizationDecision::Authorized, horizon)
            .unwrap_err()
            .outcome()
            .to_string(),
        "timed-out (state unknown)"
    );
    assert!(machine.expire(horizon));
    assert_eq!(
        machine
            .redrive(
                RedriveMode::Manual,
                AuthorizationDecision::Authorized,
                classification,
                horizon.saturating_add(defaults::REDRIVE_WINDOW)
            )
            .unwrap_err()
            .outcome()
            .to_string(),
        "timed-out (state unknown)"
    );
}

#[test]
fn late_commitments_and_expired_notices_do_not_claim_a_retention_ceiling() {
    let mut round = CommitRevealRound::new(BTreeSet::from([p(1)]), t(10), t(20)).unwrap();
    assert_eq!(
        round
            .add_commitment(p(1), [1; 32], t(10))
            .unwrap_err()
            .outcome()
            .to_string(),
        "timed-out (state unknown)"
    );
    let notice = Notice {
        id: m(1),
        author: p(1),
        pin: false,
        burn: BurnClass::none(),
        retention: RetentionClass::default(),
        payload: NoticePayload {
            safety: false,
            text: "maintenance".into(),
            scope: "all".into(),
            expiry: t(10),
            supersedes: None,
        },
    };
    let mut board = NoticeBoard::default();
    assert_eq!(
        board
            .add(notice, true, false, t(10))
            .unwrap_err()
            .outcome()
            .to_string(),
        "timed-out (state unknown)"
    );
}

#[test]
fn retry_time_overflow_exhausts_the_schedule_without_claiming_a_burn() {
    let policy = RetryPolicy {
        base: DurationMs::from_secs(5),
        cap: DurationMs::from_secs(5),
        horizon: DurationMs::from_secs(10),
        max_attempts: 5,
        poison_after: 5,
    };
    assert_eq!(
        retry_after(
            policy,
            1,
            t(u64::MAX),
            t(u64::MAX - 1),
            &mut SeededRng::from_u64(42)
        ),
        Ok(RetryDecision::DeadLetter)
    );
}

#[test]
fn backwards_clock_input_is_malformed_and_does_not_dead_letter_work() {
    let mut machine = OutboundMachine::new(
        OutboundKind::EgressWebhook,
        effect(1),
        r(1),
        contract(EffectClass::E3, E3Stance::AtMostOnce),
        t(2),
    )
    .unwrap();
    assert!(!machine.expire(t(1)));
    assert_eq!(
        machine
            .authorize(AuthorizationDecision::Authorized, t(1))
            .unwrap_err()
            .outcome(),
        Outcome::Malformed
    );
    assert_eq!(machine.state(), OutboundState::Queued);
}
