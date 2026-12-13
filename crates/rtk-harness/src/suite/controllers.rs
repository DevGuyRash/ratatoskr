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
                window: DurationMs::from_hours(72),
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
    let restored = super::recovery::restore_authority(results, now, replaced)?;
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
    // NG-18. The signature is made by a bound external controller. Its
    // authority must be re-evaluated at the original journal position.
    use rtk_identity::{
        BINDING_REVOCATION, ExternalRoleBinding, IdentityAttestation,
        valid_controller_signature_count,
    };
    use rtk_proto::{BindingRole, ControllerSignature, RoleBinding, Statement};
    let external = SigningKey::generate(rng, KeyClass::Controller);
    let material = KeyMaterial::ExternalEd25519(external.verifying_key());
    let attestation = IdentityAttestation::sign_ed25519(
        p(1),
        material.clone(),
        now,
        at(24),
        &a,
        &external,
        None,
    )?;
    let authorization = SignedControllerStatement::sign_ed25519(
        ControllerStatement {
            principal: p(1),
            signed_at: now,
            body: ControllerStatementBody::RoleBinding(RoleBinding {
                role: BindingRole::Controller,
                key: material.clone(),
                validity_start: now,
                expiry: at(24),
                status_sources: Vec::new(),
            }),
        },
        &[&a, &b],
    )?;
    let bound = DurationMs::from_hours(1);
    let mut binding = ExternalRoleBinding::new_verified_ed25519(
        p(1),
        BindingRole::Controller,
        attestation,
        &pair,
        &[],
        &authorization,
        &external.verifying_key(),
        now,
        None,
        now,
        bound,
        None,
        None,
    )?;
    let set = ControllerSet::new(2, vec![key(&a), key(&b), material.clone()], 1, 2)?;
    let consent = ControllerStatement {
        principal: p(1),
        signed_at: at(3),
        body: ControllerStatementBody::ConsentLoosen(loosened.clone()),
    };
    let signature = external.sign(consent.statement_class(), &consent)?;
    let signed = SignedControllerStatement {
        statement: consent,
        signatures: vec![(material.id()?, ControllerSignature::Ed25519(signature))],
    };
    let count = |binding: &ExternalRoleBinding, time| {
        valid_controller_signature_count(
            &set,
            &signed,
            std::slice::from_ref(binding),
            time,
            at(3),
            time,
            bound,
            None,
        )
    };
    let before = count(&binding, at(3))?;
    let revoke = binding.revocation_statement(Some(at(2)))?;
    let signatures = [&a, &b]
        .into_iter()
        .map(|signer| -> Result<_, Error> {
            Ok((
                key(signer).id()?,
                ControllerSignature::Ed25519(signer.sign(BINDING_REVOCATION, &revoke)?),
            ))
        })
        .collect::<Result<Vec<_>, _>>()?;
    binding.revoke_by_controllers(
        &revoke,
        &signatures,
        &set,
        &[],
        at(4),
        at(4),
        at(4),
        bound,
        None,
    )?;
    let after = count(&binding, at(4))?;
    let effective = if after == 0 && binding.statement_is_suspect(at(3)) {
        rtk_policy::revert_consent_to_floor(&loosened, &floor, at(4))?
    } else {
        loosened.clone()
    };
    takeover.push(check(
        crate::coverage::EXTERNAL_CONSENT,
        before == 1
            && after == 0
            && !binding.statement_is_suspect(at(1))
            && matches!(decide(&loosened), rtk_policy::ConsentResult::Allow { .. })
            && matches!(decide(&effective), rtk_policy::ConsentResult::Deny { .. }),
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
