//! §7.11 and §23.3. Drive the same signed use through custody and last-use budget decisions.
use super::*;
use rtk_crypto::{FrankingKey, X25519Secret, hpke_seal};
use rtk_proto::{Payload, SealedBody, SecretEnvelope, SecretPayload};
use rtk_secrets::{
    budget::{BudgetMode, SpendRegister, SpendStamp, epoch_count_command},
    custody::{CarryMode, RecipientPath},
    ledger::LeakageLedger,
    machine::{UseContext, UseState},
    passport::VerifiedPassport,
    policy::{PolicyCredential, PolicyVerification, UsePolicy},
};
use rtk_types::CustodianClass;

pub(super) fn run(
    checks: &mut Checks,
    rng: &mut SeededRng,
    now: Timestamp,
    original: &UsePolicy,
    passport: &VerifiedPassport<'_>,
    context: &UseContext<'_>,
    ledger: &LeakageLedger,
) -> Result<(), Error> {
    let request = passport.request();
    let contained = context.contained.is_some();
    let mode = if contained {
        CarryMode::S2Contained
    } else {
        CarryMode::S2Bound
    };
    let mut seed = zeroize::Zeroizing::new([0; 32]);
    (rng as &mut dyn rtk_crypto::Rng).fill_bytes(&mut *seed);
    let issuer = rtk_policy::CapabilityIssuer::from_bytes(&seed);
    let holder = request.cell_key.to_bytes();
    let key = X25519Secret::generate(rng);
    let envelope = SecretEnvelope {
        device: d(2),
        custodian_key: key.public_key(),
        envelope: hpke_seal(
            &key.public_key(),
            b"rehearsal",
            request.handle.as_bytes(),
            &[9; 32],
        )?,
    };
    for (budget, name) in [
        (BudgetMode::Partitioned, "partitioned"),
        (BudgetMode::Sequenced, "sequenced"),
    ] {
        let mut policy = original.clone();
        policy.budget.mode = budget;
        if budget == BudgetMode::Sequenced {
            policy.budget.slices.clear();
        }
        let credential =
            PolicyCredential::mint(policy.clone(), &issuer, holder, now, policy.expires, rng)?;
        let valid = credential.verify(
            issuer.root()?,
            &PolicyVerification {
                caller_is_agent: true,
                relay_signers: &BTreeMap::new(),
                now,
                caller: passport.caller(),
                holder,
                space: request.space,
                relay: false,
                revoked: &[],
                revocation_as_of: now,
            },
        )?;
        for class in [
            CustodianClass::Sc1,
            CustodianClass::Sc2,
            CustodianClass::Sc3,
        ] {
            let mut state = UseState::new(&policy, now)?;
            if let Some(grant) = context.grant {
                state.record_pass_through_grant(&valid, grant, now)?;
            }
            let mut balance = ledger.clone();
            let custody = rtk_secrets::custody::Custody {
                class,
                ..context.custody
            };
            let path = RecipientPath {
                mode,
                agent: true,
                enforcement: context.enforcement,
                custody,
                veiled: false,
                signed_same_host_ack: false,
                require_attested: false,
            };
            let handle = super::secrecy::panel(&policy, &state, &balance, path);
            let body = SealedBody::new(
                Payload::Secret(SecretPayload {
                    handle: handle.clone(),
                    envelopes: vec![envelope.clone()],
                    policy: credential.token().to_bytes(),
                    authority: None,
                }),
                FrankingKey::generate(rng),
            );
            let projected = rtk_sdk::SealedBodyView::of(&body, None, None);
            let Payload::Secret(view) = projected.payload else {
                return Err(Error::Malformed);
            };
            let redacted = view.handle == handle
                && view.handle.id() == request.handle
                && view.envelopes.is_empty()
                && view.policy.is_empty();
            let ctx = UseContext {
                custody,
                ..*context
            };
            let initial = state.admit(&valid, passport, &ctx, &mut balance, now);
            let remaining = state.remaining_count(Some(ctx.custodian));
            let expected = if class == CustodianClass::Sc3 {
                refused(initial, Outcome::UnsupportedForRecipient) && remaining == Some(1)
            } else {
                let admitted = if budget == BudgetMode::Sequenced {
                    if !refused(initial, Outcome::SecretBudgetUnreachable) || remaining != Some(1) {
                        return Err(Error::Malformed);
                    }
                    let mut register = SpendRegister::new(&policy)?;
                    let won = register.reserve(
                        ctx.custodian,
                        epoch_count_command(request, ctx.count_epoch)?,
                        None,
                        Seq(1),
                        1,
                        true,
                    )?;
                    state.admit(
                        &valid,
                        passport,
                        &UseContext {
                            register: Some(&won),
                            ..ctx
                        },
                        &mut balance,
                        now,
                    )?
                } else {
                    initial?
                };
                let stamp = if budget == BudgetMode::Sequenced {
                    SpendStamp::Sequenced {
                        slot: 0,
                        seq: Seq(1),
                        uses: 1,
                    }
                } else {
                    SpendStamp::Partitioned {
                        slice: context.count_slice,
                        ordinal: 1,
                    }
                };
                admitted.handle() == view.handle.id()
                    && admitted.count() == stamp
                    && admitted.reveal_equivalent() == contained
                    && state.remaining_count(Some(context.custodian)) == Some(0)
            };
            checks.push(check(
                &crate::coverage::spend_check(contained, class, name),
                redacted && expected,
            ));
        }
    }
    Ok(())
}
