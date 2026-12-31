//! Controller objections, re-identification, and consent rollback (§4.6, §4.11, §12.9).
use super::*;
use rtk_identity::{
    AnnouncementSigner, ControllerCard, ControllerSet, DeviceSet, IdentityAuthorityKeyCertificate,
    IdentityContext, IdentityEvent, IdentityMarking, IdentityRecord, JournaledIdentity, OrgRoot,
    RecoveryAnnouncement, RecoveryEventKind, StatementState, replay_identity,
};
use rtk_proto::{
    ConsentAction, ConsentDecision, ConsentManifest, ConsentRule, ConsentScope, ConsentSubject,
    ControllerSetChange, ControllerStatement, ControllerStatementBody, KeyMaterial, PrincipalKind,
    SignedControllerStatement,
};
use rtk_types::OrgId;

pub(super) fn run(
    results: &mut Results,
    rng: &mut SeededRng,
    devices: &DeviceSet,
    agent: &SigningKey,
    now: Timestamp,
) -> Result<(), Error> {
    let at = |hours| now.saturating_add(DurationMs::from_hours(hours));
    let root_key = SigningKey::generate(rng, KeyClass::OrgRoot);
    let org = OrgId::from_bytes([1; 16]);
    let root = OrgRoot::new(org, root_key.verifying_key());
    let authority = SigningKey::generate(rng, KeyClass::IdentityAuthority);
    let certificate = IdentityAuthorityKeyCertificate::sign(
        org,
        authority.verifying_key(),
        now,
        at(500),
        &root_key,
    )?;
    let a = SigningKey::generate(rng, KeyClass::Controller);
    let b = SigningKey::generate(rng, KeyClass::Controller);
    let key = |signer: &SigningKey| KeyMaterial::Ed25519(signer.verifying_key());
    let pair = ControllerSet::new(1, vec![key(&a), key(&b)], 1, 2)?;
    let solo = ControllerSet::new(1, vec![key(&a)], 1, 1)?;
    let sign = |body, signer, time| {
        SignedControllerStatement::sign_ed25519(
            ControllerStatement {
                principal: p(1),
                body,
                signed_at: time,
            },
            &[signer],
        )
    };
    let proposal = |rng: &mut SeededRng, signer| {
        sign(
            ControllerStatementBody::ControllerChange {
                base_version: 1,
                change: ControllerSetChange::AddKey(key(&SigningKey::generate(
                    rng,
                    KeyClass::Controller,
                ))),
                proposed_at: now,
            },
            signer,
            now,
        )
    };
    let first = proposal(rng, &a)?;
    let second = proposal(rng, &b)?;
    let veto = |proposal: &SignedControllerStatement, signer| -> Result<IdentityEvent, Error> {
        Ok(IdentityEvent::ControllerVeto(sign(
            ControllerStatementBody::Veto {
                change: proposal.digest()?,
            },
            signer,
            at(2),
        )?))
    };
    let entry = |position, hour, event| JournaledIdentity {
        position,
        sequenced_at: at(hour),
        event,
    };
    let replay = |set: &ControllerSet, journal: &[JournaledIdentity], hour, suspect: &[_]| {
        let time = at(hour);
        replay_identity(
            journal,
            &IdentityContext {
                owner: p(1),
                initial_set: set,
                device_set: devices,
                root: Some(&root),
                bindings: &[],
                kt_head_at: time,
                kt_max_staleness: DurationMs::from_hours(1),
                windows: &DurationMs::from_hours(72).into(),
                suspect,
                recorded: &[],
                verifier: None,
            },
            time,
        )
    };
    let replaced = sign(
        ControllerStatementBody::ControllerChange {
            base_version: 1,
            change: ControllerSetChange::ReplaceKey {
                old: key(&a).id()?,
                new: key(&b),
            },
            proposed_at: now,
        },
        &a,
        now,
    )?;
    let rtk_proto::AuthorityEvent::ControllerSetChange(restored) = super::recovery::replay(
        results.entry("H-REST-1").or_default(),
        now,
        rtk_proto::AuthorityEvent::ControllerSetChange(replaced),
    )?
    else {
        return Err(Error::Malformed);
    };
    let recovered = replay(
        &solo,
        &[entry(1, 1, IdentityEvent::Statement(restored))],
        74,
        &[],
    )?;
    results.entry("H-REST-1").or_default().push(check(
        "replaced controller cannot return after restore",
        recovered.controller_set == Some(ControllerSet::new(2, vec![key(&b)], 1, 1)?),
    ));
    let initial = entry(1, 1, IdentityEvent::Statement(first.clone()));
    let mut journal = vec![initial.clone()];
    let mut takeover = Vec::new();
    for (name, set) in [("one key", &solo), ("two keys", &pair)] {
        let pending = replay(set, &journal, 72, &[])?;
        let matured = replay(set, &journal, 73, &[])?;
        takeover.push(check(
            &format!("{name} waits 72 hours from sequencing"),
            pending.controller_set.as_ref() == Some(set)
                && pending
                    .statements
                    .iter()
                    .any(|s| matches!(s.state, StatementState::Pending(_))),
        ));
        takeover.push(check(
            &format!("{name} unopposed change takes effect at the deadline"),
            matured
                .controller_set
                .is_some_and(|s| s.version() == 2 && s.keys().len() == set.keys().len() + 1),
        ));
    }
    takeover.push(check(
        "single-controller card warns of one-key takeover",
        ControllerCard::from_set(&solo).marking == Some(IdentityMarking::OneKeyControllerTakeover)
            && ControllerCard::from_set(&pair).marking.is_none(),
    ));
    journal.push(entry(2, 2, veto(&first, &b)?));
    let vetoed = replay(&pair, &journal, 100, &[])?;
    let mut race = vec![check(
        "timely veto prevents a set change after the window",
        vetoed.controller_set.as_ref() == Some(&pair) && !vetoed.contested(),
    )];
    // The proposal is sequenced at hour 1. A veto signed at hour 2 counts by
    // sequencing time, even if its notice arrives after a device's deadline.
    // Journal reads contain every position up to the certified time. A read at
    // hour 73 can precede a veto sequenced exactly then.
    for hour in [72, 73, 74] {
        let objection = entry(2, hour, veto(&first, &b)?);
        let time = at(75);
        let context = IdentityContext {
            owner: p(1),
            initial_set: &pair,
            device_set: devices,
            root: Some(&root),
            bindings: &[],
            kt_head_at: time,
            kt_max_staleness: DurationMs::from_hours(6),
            windows: &DurationMs::from_hours(72).into(),
            suspect: &[],
            recorded: &[],
            verifier: None,
        };
        let mut versions = Vec::new();
        for seen in 0..16 {
            let complete = seen & READ != 0;
            let elapsed = seen & DEADLINE != 0;
            let mut received = Vec::new();
            if seen & PROPOSAL != 0 || complete {
                received.push(initial.clone());
            }
            if seen & VETO != 0 || (complete && hour < 73) {
                received.push(objection.clone());
            }
            let read = if complete {
                rtk_identity::JournalPoint {
                    at: at(73),
                    position: if hour < 73 { 2 } else { 1 },
                }
            } else {
                rtk_identity::JournalPoint::first_at(now)
            };
            let state = rtk_identity::replay_observed_identity(
                &received,
                &context,
                if elapsed { time } else { at(72) },
                read,
            )?;
            versions.push(state.controller_set.map(|set| set.version()));
        }
        // Interleaving deliveries to different devices cannot change either
        // local prefix. Check every pair of independent orders and each prefix.
        let orders = delivery_orders();
        let mut passed = true;
        for left in &orders {
            for right in &orders {
                let mut observed = [0usize, 0];
                for (&a, &b) in left.iter().zip(right) {
                    for (seen, event) in observed.iter_mut().zip([a, b]) {
                        *seen |= event;
                        let effective =
                            hour >= 73 && *seen & (READ | DEADLINE) == (READ | DEADLINE);
                        passed &= versions[*seen] == Some(if effective { 2 } else { 1 });
                    }
                }
                passed &= versions[observed[0]] == versions[observed[1]];
            }
        }
        race.push(check(
            &format!(
                "delayed propagation of veto at hour {hour}, {} two-device orders",
                orders.len().pow(2)
            ),
            passed,
        ));
    }
    journal = vec![
        initial,
        entry(2, 1, IdentityEvent::Statement(second.clone())),
        entry(3, 2, veto(&first, &b)?),
        entry(4, 2, veto(&second, &a)?),
    ];
    let contested = replay(&pair, &journal, 100, &[])?;
    race.push(check(
        "mutual vetoes cannot resolve by waiting",
        contested.contested()
            && contested.controller_set.as_ref() == Some(&pair)
            && contested
                .statements
                .iter()
                .filter(|s| s.state == StatementState::Deadlocked)
                .count()
                == 2,
    ));
    journal.push(entry(5, 101, IdentityEvent::Statement(proposal(rng, &b)?)));
    let bypass = replay(&pair, &journal, 200, &[])?;
    race.push(check(
        "ordinary proposals cannot clear the dispute",
        bypass.contested() && bypass.controller_set.as_ref() == Some(&pair),
    ));
    let replacement = ControllerSet::new(2, vec![key(&b)], 1, 1)?;
    let announcement = Signed::sign(
        RecoveryAnnouncement {
            principal: p(1),
            kind: RecoveryEventKind::ControllerSetReestablished,
            signer: AnnouncementSigner::Authority,
            device: None,
            approving_device: None,
            removed_device: None,
            replacement: None,
            org: Some(org),
            controller_set: Some(replacement.clone()),
            proposed_at: at(202),
        },
        &authority,
    )?;
    journal.push(entry(
        6,
        202,
        IdentityEvent::Record(IdentityRecord::Recovery {
            announcement,
            authority: Some(certificate),
            certificate: None,
            controllers: None,
            code: None,
        }),
    ));
    let open = replay(&pair, &journal, 273, &[])?;
    let resolved = replay(&pair, &journal, 274, &[])?;
    race.push(check(
        "certified re-identification also waits out its objection window",
        open.contested()
            && open.controller_set.as_ref() == Some(&pair)
            && !resolved.contested()
            && resolved.controller_set.as_ref() == Some(&replacement),
    ));
    takeover.extend(race.iter().cloned());
    results.insert("H-RACE-9", race);

    let manifest = |version, decision| -> Result<ConsentManifest, Error> {
        Ok(ConsentManifest {
            principal: p(1),
            version,
            base_version: (version > 1).then_some(1),
            issued_at: now,
            rules: vec![ConsentRule::new(
                ConsentSubject::Anyone,
                ConsentAction::Contact,
                decision,
                None,
                ConsentScope::Global,
                Some(at(48)),
                false,
                None,
                None,
            )?],
        })
    };
    let floor = manifest(1, ConsentDecision::Deny)?;
    let loosened = manifest(2, ConsentDecision::Allow)?;
    let statement = sign(
        ControllerStatementBody::ConsentLoosen(loosened.clone()),
        &a,
        at(3),
    )?;
    let shared = replay(
        &solo,
        &[entry(1, 3, IdentityEvent::Statement(statement.clone()))],
        100,
        &[],
    )?;
    let device_denied = matches!(
        sign(
            ControllerStatementBody::ConsentLoosen(loosened.clone()),
            agent,
            at(3)
        ),
        Err(rtk_proto::ProtoError::Crypto(
            rtk_crypto::CryptoError::KeyClassMismatch { .. }
        ))
    );
    separation(
        results,
        devices,
        agent,
        now,
        device_denied,
        shared
            .statements
            .iter()
            .any(|s| matches!(s.state, StatementState::Applied { .. })),
    )?;
    let suspect = replay(
        &pair,
        &[entry(1, 3, IdentityEvent::Statement(statement))],
        4,
        &[(key(&a).id()?, at(2))],
    )?;
    let reverted = rtk_policy::revert_consent_to_floor(&loosened, &floor, at(4))?;
    let decide = |manifest| {
        rtk_policy::evaluate_private_consent(
            at(4),
            Some(manifest),
            ConsentAction::Contact,
            &rtk_policy::ConsentWorld::default(),
            PrincipalKind::Human,
            None,
        )
    };
    takeover.push(check(
        "compromised-since rejects the loosening and restores the earlier denial",
        suspect
            .statements
            .iter()
            .any(|s| s.state == StatementState::Suspect)
            && matches!(decide(&loosened), rtk_policy::ConsentResult::Allow { .. })
            && matches!(decide(&reverted), rtk_policy::ConsentResult::Deny { .. }),
    ));
    results.insert("H-RPL-11", takeover);
    Ok(())
}

fn separation(
    results: &mut Results,
    devices: &DeviceSet,
    agent: &SigningKey,
    now: Timestamp,
    device_denied: bool,
    controller_allowed: bool,
) -> Result<(), Error> {
    use rtk_api::dto::Reply;
    use rtk_policy::{Constraint, InheritedConstraints, MemberDeclaration, OperationRequest};
    use rtk_proto::{CeremonyChannel, CeremonyConfirmation, CeremonyDecision};
    use rtk_sdk::{CeremonyLabel, Separation};
    use rtk_types::ControllerSeparation::{Cc1, Cc2, Cc3};
    let expires = now.saturating_add(DurationMs::from_hours(1));
    let proposal = rtk_sdk::make_proposal(
        p(1),
        &rtk_sdk::TypedDecision::MentionPull {
            space: space(),
            sender: p(2),
            generation: 1,
            expires,
        },
        now,
        expires,
    )?;
    let rendered = rtk_sdk::render_proposal(&proposal)?;
    let Some(reply) =
        rtk_identity::require_human_separation(None, Some(devices), &proposal, &rendered.text)
            .err()
            .and_then(|err| match err {
                rtk_identity::IdentityError::CeremonyRequired { proposal } => {
                    Some(Reply::<rtk_api::dto::Committed>::ceremony(proposal))
                }
                _ => None,
            })
    else {
        return Err(Error::Malformed);
    };
    let shell = Signed::sign(
        CeremonyConfirmation {
            proposal: proposal.id,
            class: proposal.class,
            decision: CeremonyDecision::Confirm,
            rendered: rendered.digest,
            channel: CeremonyChannel::SharedShell,
            device: d(1),
            confirmed_at: now,
        },
        agent,
    )?;
    let confirm = |mode| rtk_sdk::verify_confirmation(&proposal, &shell, devices, mode, now);
    let labeled = confirm(Separation::Labeled)? == CeremonyLabel::WithoutSeparatedConfirmation;
    use rtk_api::Operation;
    let response = rtk_api::ops::ConsentLoosen::response(reply).map_err(|_| Error::Malformed)?;
    let mut separated = shell.statement.clone();
    separated.channel = CeremonyChannel::SeparateDevice;
    let separate_key = SigningKey::generate(&mut SeededRng::from_u64(872), KeyClass::Device);
    let separate_cert = Signed::sign(
        rtk_proto::DeviceCertificate {
            principal: p(1),
            device: d(8),
            device_key: separate_key.verifying_key(),
            client_class: rtk_types::ClientClass::Native,
            key_custody: rtk_types::KeyCustody::PrincipalHeld,
            admitted_by: rtk_proto::Admitter::Device(d(8)),
            issued_at: now,
        },
        &separate_key,
    )?;
    let controller_devices =
        DeviceSet::from_initial(separate_cert, &separate_key.verifying_key(), None)?;
    separated.device = d(8);
    let impostor = Signed::sign(separated.clone(), agent)?;
    let confirmed = Signed::sign(separated, &separate_key)?;
    results.insert("H-RCH-3",vec![
        check("a device signature cannot stand in for a separate controller device",refused(
            rtk_sdk::verify_confirmation(&proposal,&impostor,&controller_devices,Separation::Required,now),Outcome::SignatureInvalid)),
        check("signed separated confirmation succeeds only before expiry",
            rtk_sdk::verify_confirmation(&proposal,&confirmed,&controller_devices,Separation::Required,now)?==CeremonyLabel::Separated &&
            refused(rtk_sdk::verify_confirmation(&proposal,&confirmed,&controller_devices,Separation::Required,expires),Outcome::PolicyDenied)),
        check("API without a confirmation returns ceremony-required and the original proposal ID",
            matches!(response.reply,Reply::Reported{outcome: Outcome::CeremonyRequired,proposal_id:Some(id),..} if id==proposal.id)),
        check("a shared pseudo-terminal is labeled without a separated confirmation", labeled),
    ]);
    let checks = results.entry("H-RPL-10").or_default();
    checks.push(check(
        "agent device key cannot sign a controller consent loosening",
        device_denied,
    ));
    for class in [Cc1, Cc2, Cc3] {
        let member = MemberDeclaration {
            controller_separation: class,
            ..Default::default()
        };
        let mut floors = true;
        for floor in [Cc1, Cc2] {
            let policy =
                InheritedConstraints::new([Constraint::MinimumControllerSeparation(floor)].into());
            floors &= policy.permits(
                &OperationRequest::new("send", vec![]),
                Some(&member),
                EffectClass::E1,
            ) == matches!((class, floor), (Cc1, _) | (Cc2, Cc2));
        }
        let shell_gate = if class == Cc3 {
            labeled && controller_allowed
        } else {
            refused(confirm(Separation::Required), Outcome::SeparationRequired)
        };
        checks.push(check(
            &format!("{class:?} applies channel and consent separation floors"),
            floors && shell_gate,
        ));
    }
    Ok(())
}

// Independent inputs to the two device views of H-RACE-9.
const PROPOSAL: usize = 1;
const VETO: usize = 2;
const DEADLINE: usize = 4;
const READ: usize = 8;

fn delivery_orders() -> Vec<[usize; 4]> {
    let events = [PROPOSAL, VETO, DEADLINE, READ];
    let mut orders = Vec::new();
    for a in events {
        for b in events.into_iter().filter(|e| *e != a) {
            for c in events.into_iter().filter(|e| *e != a && *e != b) {
                orders.push([a, b, c, 15 ^ a ^ b ^ c]);
            }
        }
    }
    orders
}
