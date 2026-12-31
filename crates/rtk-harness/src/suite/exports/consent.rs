//! §4.11, §12.9, §23.3 NG-18. Re-evaluate an export after a proven controller compromise.
use super::*;
use rtk_identity::{
    BINDING_REVOCATION, BindingRevocationProof, DeviceSet, ExternalRoleBinding,
    IdentityAttestation, IdentityContext, IdentityEvent, IdentityRecord, JournaledIdentity,
    RevocationState, StatementState, replay_identity,
};
use rtk_proto::{
    BindingRole, ConsentDecision, ConsentRule, ConsentScope, ConsentSubject, ControllerSet,
    ControllerSignature, ControllerStatement, ControllerStatementBody, KeyMaterial, RoleBinding,
    SignedControllerStatement,
};

pub(super) fn loosening(
    principal: PrincipalId,
    devices: &DeviceSet,
    rng: &mut SeededRng,
    now: Timestamp,
) -> Result<(ConsentManifest, ConsentManifest), Error> {
    let first = SigningKey::generate(rng, KeyClass::Controller);
    let second = SigningKey::generate(rng, KeyClass::Controller);
    let external = SigningKey::generate(rng, KeyClass::Controller);
    let local = [&first, &second];
    let keys = local.map(|key| KeyMaterial::Ed25519(key.verifying_key()));
    let initial = ControllerSet::new(1, keys.to_vec(), 2, 2)?;
    let material = KeyMaterial::ExternalEd25519(external.verifying_key());
    let expiry = now.saturating_add(DurationMs::from_hours(8));
    let bound = DurationMs::from_hours(1);
    let attestation = IdentityAttestation::sign_ed25519(
        principal,
        material.clone(),
        now,
        expiry,
        &first,
        &external,
        None,
    )?;
    let grant = SignedControllerStatement::sign_ed25519(
        ControllerStatement {
            principal,
            signed_at: now,
            body: ControllerStatementBody::RoleBinding(RoleBinding {
                role: BindingRole::Controller,
                key: material.clone(),
                validity_start: now,
                expiry,
                status_sources: vec![],
            }),
        },
        &local,
    )?;
    let binding = ExternalRoleBinding::new_verified_ed25519(
        principal,
        BindingRole::Controller,
        attestation,
        &initial,
        &[],
        &grant,
        &external.verifying_key(),
        now,
        None,
        now,
        bound,
        None,
        None,
    )?;
    let set = rtk_identity::apply_controller_change(
        &initial,
        &rtk_proto::ControllerSetChange::AddKey(material),
        &[],
    )?;
    let signed_at = now.saturating_add(DurationMs::from_secs(1));
    let later = signed_at.saturating_add(DurationMs::from_mins(2));
    let manifest = |version, issued_at, decision| -> Result<_, Error> {
        Ok(ConsentManifest {
            principal,
            version,
            issued_at,
            base_version: (version > 1).then_some(1),
            rules: [ConsentAction::Derivatives, ConsentAction::Secrets]
                .into_iter()
                .map(|action| {
                    ConsentRule::new(
                        ConsentSubject::Anyone,
                        action,
                        decision,
                        None,
                        ConsentScope::Global,
                        Some(expiry),
                        false,
                        None,
                        None,
                    )
                })
                .collect::<Result<_, _>>()?,
        })
    };
    let floor = manifest(1, now, ConsentDecision::Deny)?;
    let live = manifest(2, signed_at, ConsentDecision::Allow)?;
    let change = SignedControllerStatement::sign_ed25519(
        ControllerStatement {
            principal,
            signed_at,
            body: ControllerStatementBody::ConsentLoosen(live.clone()),
        },
        &[&first, &external],
    )?;
    let context = IdentityContext {
        owner: principal,
        initial_set: &set,
        device_set: devices,
        root: None,
        bindings: std::slice::from_ref(&binding),
        kt_head_at: later,
        kt_max_staleness: bound,
        windows: &DurationMs::from_hours(72).into(),
        suspect: &[],
        recorded: &[],
        verifier: None,
    };
    let mut history = vec![JournaledIdentity {
        position: 1,
        sequenced_at: signed_at,
        event: IdentityEvent::Statement(change),
    }];
    let before = replay_identity(&history, &context, later)?;
    let revocation = binding.revocation_statement(Some(now))?;
    let signatures = local
        .into_iter()
        .zip(keys)
        .map(|(signer, key)| -> Result<_, Error> {
            Ok((
                key.id()?,
                ControllerSignature::Ed25519(signer.sign(BINDING_REVOCATION, &revocation)?),
            ))
        })
        .collect::<Result<Vec<_>, _>>()?;
    history.push(JournaledIdentity {
        position: 2,
        sequenced_at: later,
        event: IdentityEvent::Record(IdentityRecord::BindingRevocation {
            proof: BindingRevocationProof::Controllers {
                statement: revocation.clone(),
                signatures,
            },
            revocation,
        }),
    });
    // The first replay decides the proof at its journal position. The SDK
    // then feeds the recorded compromise interval into historical replay.
    let authorized = replay_identity(&history, &context, later)?;
    let [record] = authorized.revocations.as_slice() else {
        return Err(Error::Malformed);
    };
    if record.state != RevocationState::Authorized
        || record.revocation.binding != binding.binding_id()?
    {
        return Err(Error::Refused(Outcome::PolicyDenied));
    }
    let mut revoked = binding.clone();
    revoked.record_journaled_revocation(
        &record.revocation,
        rtk_identity::JournalPoint {
            at: record.sequenced_at,
            position: record.position,
        },
    )?;
    let suspect = [(
        revoked.key().id()?,
        revoked.compromised_since().ok_or(Error::Malformed)?,
    )];
    let after = replay_identity(
        &history,
        &IdentityContext {
            suspect: &suspect,
            recorded: &[record.position],
            ..context
        },
        later,
    )?;
    if !before
        .statements
        .first()
        .is_some_and(|s| matches!(s.state, StatementState::Applied { .. }))
        || !after
            .statements
            .first()
            .is_some_and(|s| s.state == StatementState::Suspect)
    {
        return Err(Error::Refused(Outcome::PolicyDenied));
    }
    let reverted = rtk_policy::revert_consent_to_floor(&live, &floor, later)?;
    Ok((live, reverted))
}
