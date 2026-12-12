//! Token lifetime, revocation and dispatch boundaries (PRD §4.7, §4.10, §12.1).
use super::*;
use rtk_env::{Clock, ManualClock};
use rtk_policy::{
    AuthorityConjunct, AuthorityInput, Boundary, CapabilityClaims, CapabilityIssuer, ConsentResult,
    OperationRegistry, OperationRequest, PolicyError, Right, effective_authority,
    verify_capability,
};

pub(super) fn run(
    results: &mut Results,
    rng: &mut SeededRng,
    holder: &SigningKey,
    now: Timestamp,
) -> Result<(), Error> {
    let mut seed = zeroize::Zeroizing::new([0; 32]);
    (rng as &mut dyn rtk_crypto::Rng).fill_bytes(seed.as_mut());
    let issuer = CapabilityIssuer::from_bytes(&seed);
    let root = issuer.root()?;
    let holder = holder.verifying_key().to_bytes();
    let registry = OperationRegistry::core();
    let mut send = OperationRequest::new("send", vec![]);
    send.target = Some(p(2));
    let slow = ManualClock::new(now);
    let deadline = now.saturating_add(DurationMs::from_mins(5));
    let fast = ManualClock::new(deadline.saturating_add(DurationMs::from_millis(1)));
    let claims = CapabilityClaims::new(
        "issuer",
        "endpoint",
        holder,
        [Right::new("send")?],
        now,
        deadline,
    );
    let token = issuer.mint(&registry, now, &claims, rng)?;
    let verify = |time, head, revoked: &[Vec<u8>]| {
        verify_capability(
            &registry, &token, root, time, &send, "endpoint", holder, revoked, head,
        )
    };
    let snapshot = verify(slow.now(), now, &[])?;
    let input = AuthorityInput {
        registry: &registry,
        principal: p(1),
        operation: &send,
        role_rights: &BTreeSet::new(),
        grants: &[],
        token: Some(&snapshot),
        inherited: &Default::default(),
        restrictions: &Default::default(),
        member: Some(&Default::default()),
        space_minimums: None,
        consent: Some(&ConsentResult::Allow { ceiling: None }),
        revoked: false,
        boundary: Boundary::Dispatch,
        now: slow.now(),
    };
    let race = results.entry("H-RACE-3").or_default();
    race.push(check(
        "revocation feed invalidates a previously admitted token",
        matches!(
            verify(now, now, &token.revocation_ids(root)?),
            Err(PolicyError::TokenRevoked)
        ),
    ));
    for boundary in [
        Boundary::Dispatch,
        Boundary::Injection,
        Boundary::ToolCall,
        Boundary::SecretUse,
        Boundary::AttemptJournal,
        Boundary::BudgetReservation,
        Boundary::ExternalCall,
        Boundary::EgressDelivery,
    ] {
        let decide = |now, revoked| {
            effective_authority(&AuthorityInput {
                boundary,
                now,
                revoked,
                ..input
            })
        };
        race.push(check(
            &format!("{boundary:?} refuses revoked or expired cached authority"),
            decide(now, false).allowed
                && decide(now, true).denied_by == Some(AuthorityConjunct::NotRevoked)
                && decide(fast.now(), false).denied_by
                    == Some(AuthorityConjunct::TokenOrGrantScope),
        ));
    }
    let skew = results.entry("H-CNT-3").or_default();
    skew.push(check(
        "only the slow clock still accepts the cached token",
        effective_authority(&input).allowed
            && !effective_authority(&AuthorityInput {
                now: fast.now(),
                ..input
            })
            .allowed,
    ));
    skew.push(check(
        "future and expired revocation heads fail closed",
        refused(
            verify(slow.now(), fast.now(), &[]),
            Outcome::PolicyInputStale,
        ) && refused(
            verify(fast.now(), slow.now(), &[]),
            Outcome::PolicyInputStale,
        ),
    ));
    Ok(())
}
