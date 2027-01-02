//! Local locator visibility, recipient capabilities and consent races (§6.12, §7.11, §12.9).
use super::*;
use rtk_links::locator::{
    LocatorKey, LocatorKind, LocatorTarget, Resolution, TargetState, native, parse, resolve,
};
use rtk_policy::{ConsentResult, ConsentWorld, evaluate_private_consent, merge_narrowings};
use rtk_proto::{
    ConsentAction, ConsentDecision, ConsentManifest, ConsentRule, ConsentScope, ConsentSubject,
    PrincipalKind,
};
use rtk_secrets::custody::{
    CapabilityEvidence, CarryMode, ClassBasis, Custody, RecipientPath, check_recipient,
};
use rtk_types::{CustodianClass, EnforcementClass, SecretKind};

pub(super) fn run(results: &mut Results, rng: &mut SeededRng, now: Timestamp) -> Result<(), Error> {
    mentions(results, now)?;
    let key = LocatorKey::generate(rng);
    let target = LocatorTarget {
        space: space(),
        kind: LocatorKind::Message,
        seq: Seq(1),
        header_digest: message().header_digest,
    };
    let locator = parse(&native(&key.seal(&target, rng)?))?;
    let mut state = TargetState {
        target,
        visible: true,
        burned: false,
        header_digest: message().header_digest,
        superseded: false,
    };
    let keys = std::slice::from_ref(&key);
    let checks = results.entry("H-RPL-7").or_default();
    checks.push(check(
        "current member resolves locally",
        resolve(&locator, keys, &state)? == Resolution::Resolved,
    ));
    checks.push(check(
        "non-member without keys learns nothing",
        refused(resolve(&locator, &[], &state), Outcome::NotVisible),
    ));
    let host = LocatorKey::from_sealed_control(key.id, zeroize::Zeroizing::new([0; 32]));
    checks.push(check(
        "host with only the key identifier learns nothing",
        refused(resolve(&locator, &[host], &state), Outcome::NotVisible),
    ));
    state.visible = false;
    let saved = key.open(&locator)?;
    checks.push(check(
        "former member retains the reference but cannot read the message",
        saved.space == space()
            && saved.seq == Seq(1)
            && refused(resolve(&locator, keys, &state), Outcome::NotVisible),
    ));
    state.burned = true;
    checks.push(check(
        "burn state stays private from a former member",
        refused(resolve(&locator, keys, &state), Outcome::NotVisible),
    ));
    state.visible = true;
    checks.push(check(
        crate::coverage::LOCATOR_BURN,
        refused(resolve(&locator, keys, &state), Outcome::TargetBurned),
    ));

    let (evidence, capable) = recipient();
    let checks = results.entry("H-SEC-1").or_default();
    checks.push(check(
        "X1 with SC-2 can receive this S2 token",
        check_recipient(&evidence, capable).is_ok(),
    ));
    for (name, path) in [
        (
            "X0 agent",
            RecipientPath {
                enforcement: EnforcementClass::X0,
                ..capable
            },
        ),
        (
            "SC-3 member",
            RecipientPath {
                agent: false,
                custody: Custody {
                    class: CustodianClass::Sc3,
                    ..capable.custody
                },
                ..capable
            },
        ),
    ] {
        for mode in [
            CarryMode::S2Bound,
            CarryMode::S2Contained,
            CarryMode::S1,
            CarryMode::S3,
        ] {
            let result = check_recipient(&evidence, RecipientPath { mode, ..path });
            checks.push(check(
                &format!("{name} {mode:?}"),
                match mode {
                    CarryMode::S2Bound | CarryMode::S2Contained => {
                        refused(result, Outcome::UnsupportedForRecipient)
                    }
                    CarryMode::S1 | CarryMode::S3 => result.is_ok(),
                },
            ));
        }
    }

    let manifest = |version, ceiling, millis| -> Result<ConsentManifest, Error> {
        Ok(ConsentManifest {
            principal: p(1),
            version,
            base_version: (version > 1).then_some(1),
            issued_at: now,
            rules: vec![ConsentRule::new(
                ConsentSubject::Anyone,
                ConsentAction::Wake,
                ConsentDecision::Allow,
                Some(ceiling),
                ConsentScope::Global,
                Some(now.saturating_add(DurationMs::from_millis(millis))),
                false,
                None,
                None,
            )?],
        })
    };
    let base = manifest(1, WakeLevel::Urgent, 1000)?;
    let lower = manifest(2, WakeLevel::Normal, 1000)?;
    let shorter = manifest(2, WakeLevel::Urgent, 100)?;
    let checks = results.entry("H-RPL-13").or_default();
    for (order, left, right) in [
        ("lower first", &lower, &shorter),
        ("shorter first", &shorter, &lower),
    ] {
        let merged = merge_narrowings(&base, left, right)?;
        let evaluate = |ms| {
            evaluate_private_consent(
                now.saturating_add(DurationMs::from_millis(ms)),
                Some(&merged),
                ConsentAction::Wake,
                &ConsentWorld::default(),
                PrincipalKind::Human,
                None,
            )
        };
        checks.push(check(
            &format!("{order} preserves the lower ceiling"),
            evaluate(99)
                == ConsentResult::Allow {
                    ceiling: Some(WakeLevel::Normal),
                },
        ));
        checks.push(check(
            &format!("{order} expires to ask without reviving the old grant"),
            evaluate(101) == ConsentResult::Ask,
        ));
    }
    // A snapshot clone has the same next ordinal, while the outside observer retains its log.
    use rtk_secrets::{
        CustodianId, SliceId,
        budget::{BudgetMode, BudgetPolicy, CountBudget, SliceGrant, SpendAudit},
    };
    let custodian = CustodianId([7; 32]);
    let slice = SliceId([1; 16]);
    let grant = BudgetPolicy {
        mode: BudgetMode::Partitioned,
        count: Some(1),
        carry: None,
        grown: None,
        slices: vec![SliceGrant {
            id: slice,
            custodian,
            size: 1,
        }],
    };
    spend_rules(
        results,
        now,
        evidence,
        grant.clone(),
        custodian,
        rng,
        capable,
    )?;
    let mut budget = CountBudget::new(&grant, [custodian].into())?;
    let mut snapshot = budget.clone();
    let mut audit = SpendAudit::default();
    let first = budget.spend_partitioned(custodian, slice)?;
    audit.observe(first)?;
    results.entry("H-RACE-7").or_default().push(check(
        "parallel claims on a partitioned last use serialize",
        refused(
            budget.spend_partitioned(custodian, slice),
            Outcome::SecretBudgetExhausted,
        ) && budget.total_remaining() == Some(0),
    ));
    let repeated = snapshot.spend_partitioned(custodian, slice)?;
    results.insert(
        "H-REST-4",
        vec![
            check(
                "first spend accepted without contradiction",
                !audit.contradicted(),
            ),
            check(
                "restoring a slice without a counter repeats its ordinal",
                repeated == first,
            ),
            check(
                "independent audit detects the repeated ordinal",
                audit.observe(repeated).is_err() && audit.contradicted(),
            ),
        ],
    );
    Ok(())
}

/// One unspent use, first assigned to a single custodian, then shared through a sequencer (§7.11).
fn spend_rules(
    results: &mut Results,
    now: Timestamp,
    evidence: CapabilityEvidence,
    budget: rtk_secrets::budget::BudgetPolicy,
    custodian: rtk_secrets::CustodianId,
    rng: &mut SeededRng,
    path: RecipientPath,
) -> Result<(), Error> {
    use rtk_secrets::{
        CustodianId,
        budget::{BudgetMode, Rate, SpendRegister},
        machine::UseState,
        policy::{ContainedForm, Destination, Recipient, Reveal, UseClause, UseForm, UsePolicy},
    };
    use rtk_types::{LineageId, MraClass, SecretHandleId, UseClass};
    let other = CustodianId([8; 32]);
    let bound = DurationMs::from_mins(5);
    let mut policy = UsePolicy {
        handle: SecretHandleId::from_bytes([1; 16]),
        lineage: LineageId::from_bytes([1; 16]),
        creator: p(1),
        generation: Generation(1),
        evidence,
        recipients: vec![Recipient {
            device: None,
            principal: p(2),
            agent: true,
            custodian,
        }],
        uses: vec![UseClause {
            name: "http-header".into(),
            form: UseForm::Contained {
                form: ContainedForm::HttpHeader,
                position: "Authorization".into(),
                method: None,
                path_prefix: None,
            },
            destination: Destination::Origin {
                origin: "https://example.test".into(),
                identity_pin: [5; 32],
            },
            class: UseClass::Mediated(MraClass::Mra4),
            parameters: Default::default(),
            effect: EffectClass::E1,
            charged: false,
            response_alphabet: rtk_secrets::ledger::Charge::bits(1)?,
            rate: Some(Rate {
                count: 1,
                per: DurationMs::from_mins(1),
            }),
            twin: None,
        }],
        relay: None,
        depth: 0,
        budget,
        q_l: None,
        expires: now.saturating_add(DurationMs::from_hours(1)),
        reveal: Reveal::Never,
        acknowledgments: Default::default(),
        high_value: false,
        require_charged: false,
        require_attested: false,
        carry_key: None,
        leak_holders: None,
        revocation_freshness: bound,
    };
    let checks = results.entry("H-SEC-9").or_default();
    checks.push(check(
        "contained agent use needs a reveal-equivalent acknowledgment",
        refused(policy.validate(now), Outcome::PolicyDenied),
    ));
    policy.acknowledgments.reveal_equivalent = true;
    let mut state = UseState::new(&policy, now)?;
    let edge = now.saturating_add(bound);
    let later = edge.saturating_add(DurationMs::from_millis(1));
    let current = state.live(&policy, edge, now).is_ok();
    let stale = refused(state.live(&policy, later, now), Outcome::PolicyInputStale);
    checks.push(check(
        "acknowledgment and an assigned slice admit the policy",
        current,
    ));
    let event = super::recovery::replay(
        results.entry("H-REST-1").or_default(),
        now,
        rtk_proto::AuthorityEvent::Revocation {
            id: rtk_proto::RevocationId([4; 16]),
            target: rtk_proto::RevocationTarget::Secret {
                space: space(),
                handle: policy.handle,
            },
            compromised_since: None,
            at: now,
        },
    )?;
    if matches!(event, rtk_proto::AuthorityEvent::Revocation {
        target: rtk_proto::RevocationTarget::Secret {space: at, handle}, ..
    } if at == space() && handle == policy.handle)
    {
        state.revoke();
    }
    let revoked = refused(
        state.live(&policy, edge, edge),
        Outcome::SecretUseDenied { reason: None },
    );
    let before_sharing = policy.clone();
    policy.recipients.push(Recipient {
        device: None,
        principal: p(3),
        agent: true,
        custodian: other,
    });
    policy.budget.slices.clear();
    let checks = results.entry("H-SEC-9").or_default();
    checks.push(check(
        "an unsliced count cannot be shared between two custodians",
        refused(policy.validate(now), Outcome::PolicyDenied),
    ));
    policy.budget.mode = BudgetMode::Sequenced;
    checks.push(check(
        "the same count can be shared through a sequencer",
        policy.validate(now).is_ok(),
    ));
    let mut register = SpendRegister::new(&policy)?;
    results.insert(
        "H-OFF-3",
        vec![
            check(
                "a partitioned slice stops at stale revocation evidence without debiting a use",
                current && stale && state.counts().remaining(custodian) == Some(1),
            ),
            check(
                "offline sequenced reservation is unreachable, with its slot still available",
                refused(
                    register.reserve(custodian, [1; 32], None, Seq(1), 1, false),
                    Outcome::SecretBudgetUnreachable,
                ) && register.remaining() == 1
                    && register.sequence().is_none(),
            ),
        ],
    );
    results.entry("H-REST-1").or_default().push(check(
        "secret revocation denies use after rollback",
        current && revoked,
    ));
    let checks = results.entry("H-RACE-7").or_default();
    checks.push(check(
        "revocation takes effect before the next admission even with a fresh feed",
        current && revoked,
    ));
    for (first, second) in [(custodian, other), (other, custodian)] {
        let mut raced = register.clone();
        let won = raced.reserve(first, [1; 32], None, Seq(1), 1, true).is_ok();
        let lost = refused(
            raced.reserve(second, [2; 32], None, Seq(2), 1, true),
            Outcome::CasConflict,
        );
        let exhausted = refused(
            raced.reserve(second, [2; 32], Some(Seq(1)), Seq(2), 1, true),
            Outcome::SecretBudgetExhausted,
        );
        checks.push(check(
            "one custodian wins the last use and the losing retry is exhausted",
            won && lost && exhausted && raced.remaining() == 0,
        ));
    }
    let a = register
        .clone()
        .reserve(custodian, [1; 32], None, Seq(1), 1, true)?;
    let b = register.reserve(other, [2; 32], None, Seq(1), 1, true)?;
    let (consistent, contradicted) = super::retention::compare_winners(rng, now, a, b)?;
    results.insert(
        "H-ADV-1",
        vec![
            check(
                "two members agreeing about the same signed chain do not flag a fork",
                consistent,
            ),
            check(crate::coverage::SPEND_FORK, contradicted),
        ],
    );
    super::relay::run(results, rng, now, before_sharing, path)
}

pub(super) fn reply_chain(results: &mut Results) -> Result<(), Error> {
    use rtk_wake::{WakeError, check_auto_reply_depth, reply_depth};
    let cap = rtk_types::defaults::MAX_AUTO_REPLY_DEPTH;
    let mut chain = BTreeMap::new();
    let mut parent = None;
    let checks = results.entry("H-RPL-17").or_default();
    for turn in 0..=8u8 {
        let sender = if turn % 2 == 0 { "alice" } else { "bob" };
        let held = reply_depth(0, parent, |target| {
            Ok::<_, Error>(chain.get(&target).copied())
        })?;
        let decision = check_auto_reply_depth(0, Some(held.depth.into()), cap);
        checks.push(check(
            &format!("{sender} checks understated depth at turn {turn}"),
            held.verified
                && held.depth == u32::from(turn)
                && if turn == 8 {
                    decision == Err(WakeError::ReplyDepthLimit)
                } else {
                    decision.is_ok()
                },
        ));
        if decision.is_err() {
            break;
        }
        let current = MessageRef {
            space: space(),
            seq: Seq(u64::from(turn) + 1),
            header_digest: HeaderDigest::from_bytes([turn; 32]),
        };
        chain.insert(current, (current, parent));
        parent = Some(current);
    }
    let high = reply_depth(11, parent, |target| {
        Ok::<_, Error>(chain.get(&target).copied())
    })?;
    checks.push(check(
        "a higher claim is preserved",
        high.verified && high.depth == 11,
    ));
    chain.remove(&MessageRef {
        space: space(),
        seq: Seq(3),
        header_digest: HeaderDigest::from_bytes([2; 32]),
    });
    let gap = reply_depth(3, parent, |target| {
        Ok::<_, Error>(chain.get(&target).copied())
    })?;
    checks.push(check(
        "missing ancestor keeps the claim and marks depth unverified",
        !gap.verified && gap.depth == 3,
    ));
    Ok(())
}

fn mentions(results: &mut Results, now: Timestamp) -> Result<(), Error> {
    use rtk_wake::{
        MentionRateLimiter, MentionRecipient, MentionRequest, MentionResult, MentionStatus,
        MentionTarget, NotificationLevel, WakeBudget, WakeRequest, resolve_mention,
    };
    let checks = results.entry("H-RPL-6").or_default();
    let wake = WakeRequest::new(WakeLevel::Normal, [p(2)])?;
    let mut rate = MentionRateLimiter::new(WakeBudget::new(1, DurationMs::from_secs(60)));
    let mut resolve = |target, in_roster, policy_allows, all| {
        resolve_mention(
            now,
            &MentionRequest {
                target,
                mention_all_right: all,
                multicast_right: true,
                claimant: None,
                wake: &wake,
                recipients: &[MentionRecipient {
                    principal: p(2),
                    in_roster,
                    subscribed: true,
                    pull_allowed: false,
                    max_level: NotificationLevel::Wake(WakeLevel::Normal),
                    policy_allows,
                }],
            },
            &mut rate,
            1,
        )
    };
    let silent = |result: &rtk_wake::MentionResolution| {
        result.flag_targets.is_empty()
            && result.wake_targets.is_empty()
            && result.statuses.get(&p(2)).is_some_and(|status| {
                status.outcome() == Some(Outcome::NotNotifiedRecipientPolicy)
                    && MentionResult::from(*status).outcome() == Some(Outcome::MentionUnresolved)
            })
    };
    let person = MentionTarget::Principal(p(2));
    let hidden = resolve(person, false, true, false)?;
    let denied = resolve(person, true, false, false)?;
    checks.push(check("nonmember and out-of-scope delegate cannot distinguish a hidden roster from recipient refusal",
        silent(&hidden) && hidden == denied));
    // Neither actor is handed a roster. Each asks about somebody seen in its own thread, a member
    // that is only elsewhere, and an outsider.
    for (actor, readable) in [("gateway delegate", 11), ("bridge identity", 12)] {
        let thread = |n| rtk_types::ThreadId::from_bytes([n; 16]);
        let seen = BTreeMap::from([(p(2), thread(readable)), (p(3), thread(13))]);
        let ask = |target| {
            rtk_wake::resolve_scoped_mention(
                seen.contains_key(&target),
                &[thread(readable)].into(),
                |at| Ok::<_, Error>(seen.get(&target) == Some(at)),
            )
        };
        let member_elsewhere = ask(p(3))?;
        checks.push(check(
            &format!("a {actor} cannot tell a member outside its threads from an outsider"),
            ask(p(2))? == MentionResult::Valid
                && member_elsewhere == ask(p(4))?
                && member_elsewhere.outcome() == Some(Outcome::MentionUnresolved)
                && hidden
                    .statuses
                    .get(&p(2))
                    .is_some_and(|status| MentionResult::from(*status) == member_elsewhere),
        ));
    }
    checks.push(check(
        "@all requires its own right",
        refused(
            resolve(MentionTarget::Group, true, true, false),
            Outcome::PolicyDenied,
        ),
    ));
    let first = resolve(MentionTarget::Group, true, true, true)?;
    let flood = resolve(MentionTarget::Group, true, true, true)?;
    checks.push(check(
        "one authorized group notification then a silent flood refusal",
        first.statuses.get(&p(2)) == Some(&MentionStatus::Notified)
            && first.flag_targets.contains(&p(2))
            && first.wake_targets.get(&p(2)) == Some(&WakeLevel::Normal)
            && silent(&flood),
    ));
    Ok(())
}

pub(super) fn recipient() -> (CapabilityEvidence, RecipientPath) {
    let evidence = CapabilityEvidence {
        kind: SecretKind::Token,
        recognized_kind: None,
        policy_decrypts: false,
        policy_mints: false,
        destination_mints: false,
        issuer_scope_mints: false,
        creator_declares_minting: false,
        production: false,
    };
    let capable = RecipientPath {
        mode: CarryMode::S2Bound,
        agent: true,
        enforcement: EnforcementClass::X1,
        custody: Custody {
            class: CustodianClass::Sc2,
            basis: ClassBasis::Declared,
        },
        veiled: false,
        signed_same_host_ack: false,
        require_attested: false,
    };
    (evidence, capable)
}
