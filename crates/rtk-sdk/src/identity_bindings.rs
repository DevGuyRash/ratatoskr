//! External-key role bindings of this endpoint's principal (§4.11), and the suspect-range
//! reversion a declared `compromised-since` time requires (§4.11, §12.9).
//!
//! A binding is installed only when its controller-direction statement (`RoleBinding`) takes
//! effect in the principal's identity journal: at once under the change threshold, or after
//! its objection window when one key signed it (F1). The two-way attestation evidence the
//! caller supplied waits until then and is verified at installation by the identity crate's
//! constructors. The installed record keeps that evidence, the inputs it was verified with and
//! where the journal holds each step of its history; every read rebuilds all the bindings
//! through the same constructors, one step at a time in journal order, so no stored record can
//! grant more than its evidence proves where the journal holds it.
//! A revocation is an authority event the principal's sequencer journals before it is recorded
//! here, once the replay of the journal found its proof authorizes it at its journal position;
//! its `compromised-since` time makes statements signed by the key after it suspect, also those
//! the journal holds before the revocation: a grant or renewal one of them makes counts for
//! nothing, and no other step counts the key's signature from that time on.

use rtk_env::log::{self, note};
use rtk_identity::{
    BindingEvidence, BindingRevocation, BindingRevocationProof, ExternalRoleBinding,
    IdentityAttestation, IdentityState, RevocationState, StatementState,
};
use rtk_proto::{
    ConsentManifest, ControllerKeyId, ControllerSet, ControllerStatementBody, KeyMaterial,
    SignedControllerStatement,
};
use rtk_types::{Outcome, PrincipalId, Timestamp};
use serde::{Deserialize, Serialize};

use crate::endpoint::Ctx;
use crate::store::kind;
use crate::{Endpoint, Result, SdkError};

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
struct RevocationRecord {
    /// The verified authorization, kept as evidence.
    proof: BindingRevocationProof,
    /// What it revoked and from when its key's statements are suspect.
    statement: BindingRevocation,
    /// When the sequencer journaled the revocation.
    at: Timestamp,
    /// Where in the principal's journal: statements it holds before the revocation, also in the
    /// same instant, keep their binding. A record stored without one keeps the shape stored
    /// before positions were kept (`rtk_broker::wire::compat`) and holds from the first point
    /// of its time.
    #[serde(skip_serializing_if = "Option::is_none")]
    position: Option<u64>,
}

impl<'de> Deserialize<'de> for RevocationRecord {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        use rtk_broker::wire::compat;
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Fields {
            proof: BindingRevocationProof,
            statement: BindingRevocation,
            at: Timestamp,
            #[serde(default)]
            position: compat::Newer<Option<u64>>,
        }
        let fields: Fields = compat::fields(deserializer)?;
        Ok(RevocationRecord {
            proof: fields.proof,
            statement: fields.statement,
            at: fields.at,
            position: fields.position.0,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
struct BindingRecord {
    authorization: SignedControllerStatement,
    evidence: BindingEvidence,
    /// The controller set the authorization was verified against.
    set: ControllerSet,
    /// When the binding took effect.
    installed_at: Timestamp,
    /// When the KT head used at installation was current.
    kt_head_at: Timestamp,
    /// Renewals that re-signed both directions before the binding expired (§4.5, §4.11).
    renewals: Vec<Renewal>,
    revocations: Vec<RevocationRecord>,
    /// Where the principal's journal holds the authorization: its controllers count through
    /// the bindings live there (§4.11). A record stored without one keeps the shape stored
    /// before points were kept (`rtk_broker::wire::compat`) and is decided at `installed_at`.
    #[serde(skip_serializing_if = "Option::is_none")]
    authorized: Option<rtk_identity::JournalPoint>,
    /// Where the journal put the binding in force, when later than `authorized`: at the end
    /// of its objection window (§12.9).
    #[serde(skip_serializing_if = "Option::is_none")]
    granted: Option<rtk_identity::JournalPoint>,
}

impl<'de> Deserialize<'de> for BindingRecord {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        use rtk_broker::wire::compat;
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Fields {
            authorization: SignedControllerStatement,
            evidence: BindingEvidence,
            set: ControllerSet,
            installed_at: Timestamp,
            kt_head_at: Timestamp,
            renewals: Vec<Renewal>,
            revocations: Vec<RevocationRecord>,
            #[serde(default)]
            authorized: compat::Newer<Option<rtk_identity::JournalPoint>>,
            #[serde(default)]
            granted: compat::Newer<Option<rtk_identity::JournalPoint>>,
        }
        let fields: Fields = compat::fields(deserializer)?;
        Ok(BindingRecord {
            authorization: fields.authorization,
            evidence: fields.evidence,
            set: fields.set,
            installed_at: fields.installed_at,
            kt_head_at: fields.kt_head_at,
            renewals: fields.renewals,
            revocations: fields.revocations,
            authorized: fields.authorized.0,
            granted: fields.granted.0,
        })
    }
}

impl BindingRecord {
    /// Whether every step of its history was stored with where the journal holds it: a record
    /// stored before journal points were kept has them looked up in the journal.
    fn complete(&self) -> bool {
        self.authorized.is_some()
            && self
                .renewals
                .iter()
                .all(|renewal| renewal.authorized.is_some())
            && self
                .revocations
                .iter()
                .all(|revocation| revocation.position.is_some())
    }
}

/// Where the principal's identity journal held here puts each controller statement and binding
/// revocation: the authenticated receipts of the entries this endpoint read, for the binding
/// records stored before journal points were kept.
struct JournalIndex<'a> {
    entries: &'a [rtk_identity::JournaledIdentity],
}

impl JournalIndex<'_> {
    fn point(entry: &rtk_identity::JournaledIdentity) -> rtk_identity::JournalPoint {
        rtk_identity::JournalPoint {
            at: entry.sequenced_at,
            position: entry.position,
        }
    }

    /// Where the journal holds `statement`; a statement it does not hold here cannot be ordered
    /// (`policy-input-stale`), and is never decided anywhere else.
    fn statement(
        &self,
        statement: &SignedControllerStatement,
    ) -> Result<rtk_identity::JournalPoint> {
        let digest = statement.digest()?;
        self.entries
            .iter()
            .find(|entry| {
                matches!(&entry.event, rtk_identity::IdentityEvent::Statement(held)
                    if held.digest().ok() == Some(digest))
            })
            .map(Self::point)
            .ok_or(SdkError::Outcome(Outcome::PolicyInputStale))
    }

    /// Where the journal holds `revocation`, as for a statement.
    fn revocation(&self, revocation: &RevocationRecord) -> Result<rtk_identity::JournalPoint> {
        self.entries
            .iter()
            .find(|entry| {
                matches!(&entry.event, rtk_identity::IdentityEvent::Record(
                    rtk_identity::IdentityRecord::BindingRevocation { proof, revocation: held },
                ) if *proof == revocation.proof && *held == revocation.statement)
            })
            .map(Self::point)
            .ok_or(SdkError::Outcome(Outcome::PolicyInputStale))
    }
}

/// Where the principal's journal holds each step of a stored binding's history: its
/// authorization, each renewal's and each revocation.
struct History {
    grant: rtk_identity::JournalPoint,
    renewals: Vec<rtk_identity::JournalPoint>,
    revocations: Vec<rtk_identity::JournalPoint>,
}

impl History {
    /// The points `record` was stored with, and for a record stored before they were kept,
    /// where `journal` holds each of its steps.
    fn of(record: &BindingRecord, journal: &JournalIndex<'_>) -> Result<Self> {
        Ok(Self {
            grant: match record.authorized {
                Some(point) => point,
                None => journal.statement(&record.authorization)?,
            },
            renewals: record
                .renewals
                .iter()
                .map(|renewal| match renewal.authorized {
                    Some(point) => Ok(point),
                    None => journal.statement(&renewal.authorization),
                })
                .collect::<Result<_>>()?,
            revocations: record
                .revocations
                .iter()
                .map(|revocation| match revocation.position {
                    Some(position) => Ok(rtk_identity::JournalPoint {
                        at: revocation.at,
                        position,
                    }),
                    None => journal.revocation(revocation),
                })
                .collect::<Result<_>>()?,
        })
    }
}

/// A renewal of an installed binding: its `RoleBinding` statement, the re-signed attestation
/// and the inputs it was verified with when it took effect.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
struct Renewal {
    authorization: SignedControllerStatement,
    evidence: BindingEvidence,
    set: ControllerSet,
    at: Timestamp,
    kt_head_at: Timestamp,
    /// Where the principal's journal holds the renewal's authorization, as for
    /// [`BindingRecord`].
    #[serde(skip_serializing_if = "Option::is_none")]
    authorized: Option<rtk_identity::JournalPoint>,
    /// The actual objection-window end, when the journal opened one. Absence preserves the
    /// earlier encoding; old one-signature renewals identify that path unambiguously.
    #[serde(skip_serializing_if = "Option::is_none")]
    granted: Option<rtk_identity::JournalPoint>,
}

impl<'de> Deserialize<'de> for Renewal {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        use rtk_broker::wire::compat;
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Fields {
            authorization: SignedControllerStatement,
            evidence: BindingEvidence,
            set: ControllerSet,
            at: Timestamp,
            kt_head_at: Timestamp,
            #[serde(default)]
            authorized: compat::Newer<Option<rtk_identity::JournalPoint>>,
            #[serde(default)]
            granted: compat::Newer<Option<rtk_identity::JournalPoint>>,
        }
        let fields: Fields = compat::fields(deserializer)?;
        Ok(Renewal {
            authorization: fields.authorization,
            evidence: fields.evidence,
            set: fields.set,
            at: fields.at,
            kt_head_at: fields.kt_head_at,
            authorized: fields.authorized.0,
            granted: fields.granted.0,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct ConsentVersion {
    /// When this manifest stopped being the one in force.
    replaced_at: Timestamp,
    /// The digest of the statement that replaced it.
    manifest: ConsentManifest,
}

/// The attestation a `RoleBinding` statement and its evidence form.
fn binding_attestation(
    principal: PrincipalId,
    authorization: &SignedControllerStatement,
    evidence: &BindingEvidence,
) -> Result<(rtk_proto::RoleBinding, IdentityAttestation)> {
    let ControllerStatementBody::RoleBinding(binding) = &authorization.statement.body else {
        return Err(Outcome::Malformed.into());
    };
    let attestation = IdentityAttestation::from_signatures(
        principal,
        binding.key.clone(),
        binding.validity_start,
        binding.expiry,
        evidence.controller_signature.clone(),
        evidence.external_signature.clone(),
        evidence.external_key_expiry,
    )?;
    Ok((binding.clone(), attestation))
}

/// The OpenPGP certificate the evidence carries, parsed.
fn openpgp_certificate(evidence: &BindingEvidence) -> Result<Option<rtk_identity::OpenPgpCert>> {
    #[cfg(feature = "openpgp")]
    {
        evidence
            .openpgp_certificate
            .as_deref()
            .map(rtk_identity::OpenPgpCert::from_armored)
            .transpose()
            .map_err(|_| SdkError::Outcome(Outcome::SignatureInvalid))
    }
    // Without the OpenPGP verifier a certificate cannot be checked (§22.8).
    #[cfg(not(feature = "openpgp"))]
    match evidence.openpgp_certificate {
        Some(_) => Err(Outcome::CapabilityAbsent.into()),
        None => Ok(None),
    }
}

/// Whose bindings are decided, with the objection windows of that principal's credential.
#[derive(Clone, Copy)]
struct Owner<'a> {
    id: PrincipalId,
    windows: &'a rtk_proto::ObjectionWindows,
}

impl Owner<'_> {
    fn authorized(self, at: rtk_identity::JournalPoint) -> rtk_identity::Authorized {
        rtk_identity::Authorized {
            at: Some(at),
            windows: self.windows.clone(),
        }
    }
}

/// The objection windows of `principal`'s credential.
fn windows(ctx: &Ctx<'_>, principal: PrincipalId) -> Result<rtk_proto::ObjectionWindows> {
    Ok(crate::facts::load(ctx.tx, principal)?
        .map(|facts| facts.credential.statement.objection_windows)
        .unwrap_or_default())
}

/// The binding `record` grants, built through the identity crate's constructors from its
/// evidence and inputs and decided at `at`, where the principal's journal holds its
/// authorization: the controllers that sign it count only through the bindings of `earlier`
/// live there, so a later grant does not reach back to it and a later revocation does not undo
/// it, and it is in force only after its grant: at once under the controller set's change
/// threshold, after the set's objection window when one key signed it (§4.11, F1). Every passkey
/// signature among them, of the key bound or of a controller authorizing it, is verified with
/// the adopted WebAuthn `verifier`; without one a passkey binding is refused as
/// `capability-absent`, and a passkey controller's signature counts for nothing.
fn grant(
    owner: Owner<'_>,
    record: &BindingRecord,
    at: rtk_identity::JournalPoint,
    earlier: &[ExternalRoleBinding],
    verifier: Option<&dyn rtk_identity::WebAuthnVerifier>,
) -> Result<ExternalRoleBinding> {
    check_original_decision(
        &record.authorization,
        &record.set,
        record.granted.is_some(),
        at,
        earlier,
        record.installed_at,
        record.kt_head_at,
        verifier,
    )?;
    let evidence = &record.evidence;
    let (binding, attestation) = binding_attestation(owner.id, &record.authorization, evidence)?;
    let staleness = rtk_types::defaults::KT_MAX_STALENESS;
    let mut built = match &binding.key {
        KeyMaterial::ExternalEd25519(key) | KeyMaterial::CloudKms { key, .. } => {
            ExternalRoleBinding::new_verified_ed25519(
                owner.id,
                binding.role,
                attestation,
                &record.set,
                earlier,
                &record.authorization,
                key,
                record.installed_at,
                owner.authorized(at),
                record.kt_head_at,
                staleness,
                evidence.external_key_expiry,
                verifier,
            )?
        }
        KeyMaterial::Ssh(_) | KeyMaterial::OpenPgp { .. } | KeyMaterial::X509 { .. } => {
            let certificate = openpgp_certificate(evidence)?;
            let openpgp = match (&certificate, &binding.key) {
                (Some(certificate), KeyMaterial::OpenPgp { fingerprint, .. }) => {
                    Some((certificate, fingerprint.as_slice()))
                }
                _ => None,
            };
            let mut built = ExternalRoleBinding::new_verified_external(
                owner.id,
                binding.role,
                attestation,
                &record.set,
                earlier,
                &record.authorization,
                openpgp,
                record.installed_at,
                owner.authorized(at),
                record.kt_head_at,
                staleness,
                evidence.external_key_expiry,
                verifier,
            )?;
            if let Some(armored) = &evidence.openpgp_certificate {
                built.attach_openpgp_certificate(armored)?;
            }
            built
        }
        KeyMaterial::Passkey { .. } => ExternalRoleBinding::new_verified_passkey(
            attestation,
            &record.set,
            earlier,
            &record.authorization,
            verifier.unwrap_or(&rtk_identity::SecurityKeysOnly),
            record.installed_at,
            owner.authorized(at),
            record.kt_head_at,
            staleness,
        )?,
        // Native keys are controller keys directly and are never bound.
        KeyMaterial::Ed25519(_) => return Err(Outcome::PolicyDenied.into()),
    };
    if let Some(granted) = record.granted {
        built = built.effective_from(granted);
    }
    Ok(built)
}

/// Rechecking a stored authorization can remove authority, but cannot open a window that
/// its original decision never opened (§4.11, §12.9, F1). A single signature identifies the
/// window path even in records written before its end was kept explicitly. A decision that was
/// taken is judged by what counted then, not by a bound the deployment stated since.
#[allow(clippy::too_many_arguments)]
fn check_original_decision(
    statement: &SignedControllerStatement,
    set: &ControllerSet,
    window: bool,
    at: rtk_identity::JournalPoint,
    bindings: &[ExternalRoleBinding],
    now: Timestamp,
    head: Timestamp,
    verifier: Option<&dyn rtk_identity::WebAuthnVerifier>,
) -> Result<()> {
    let signers: std::collections::BTreeSet<_> =
        statement.signatures.iter().map(|(key, _)| key).collect();
    if window || signers.len() == 1 {
        return Ok(());
    }
    let count = rtk_identity::valid_controller_signature_count(
        set,
        statement,
        bindings,
        now,
        at,
        head,
        rtk_types::defaults::KT_MAX_STALENESS,
        verifier,
    )?;
    if count < usize::from(set.change_threshold())
        || !rtk_identity::effective_without_window(set, &statement.statement.body, count)
    {
        return Err(Outcome::PolicyDenied.into());
    }
    Ok(())
}

/// The key a stored record binds.
fn key_of(record: &BindingRecord) -> Result<ControllerKeyId> {
    let ControllerStatementBody::RoleBinding(binding) = &record.authorization.statement.body else {
        return Err(Outcome::Malformed.into());
    };
    Ok(binding.key.id()?)
}

/// The keys `records` bind whose binding a stored revocation declares compromised, each from the
/// earliest `compromised-since` time declared for it (§4.11). The compromise holds from that
/// time wherever the revocation that declares it lies in the journal.
fn compromised(records: &[([u8; 32], BindingRecord)]) -> Vec<(ControllerKeyId, Timestamp)> {
    let mut compromised: Vec<(ControllerKeyId, Timestamp)> = Vec::new();
    for (_, record) in records {
        let Ok(key) = key_of(record) else {
            continue;
        };
        for since in (record.revocations.iter())
            .filter_map(|revocation| revocation.statement.compromised_since)
        {
            match compromised.iter_mut().find(|(id, _)| *id == key) {
                Some((_, earliest)) => *earliest = (*earliest).min(since),
                None => compromised.push((key, since)),
            }
        }
    }
    compromised
}

/// Whether `statement`, which the journal holds at `at` and which `set` was in force for, is
/// suspect (§4.11): a key of the set signed it at or after the key's declared compromise, as
/// the principal's journal replay decides for every controller statement. It has no effect.
fn suspect_statement(
    statement: &SignedControllerStatement,
    set: &ControllerSet,
    at: rtk_identity::JournalPoint,
    compromised: &[(ControllerKeyId, Timestamp)],
) -> bool {
    statement.signatures.iter().any(|(signer, _)| {
        set.keys()
            .iter()
            .any(|key| key.id().ok().as_ref() == Some(signer))
            && compromised
                .iter()
                .any(|(key, since)| key == signer && at.at >= *since)
    })
}

/// `binding` with every revocation `record` holds for it applied, also those the journal holds
/// after the step being decided: a revocation is in force only for what the journal holds after
/// it, but the compromise it declares makes its key's signatures from `compromised-since` on
/// count for nothing wherever the step lies (§4.11). One that does not apply refuses the record
/// at its own step.
fn with_revocations(
    mut binding: ExternalRoleBinding,
    record: &BindingRecord,
    history: &History,
) -> ExternalRoleBinding {
    for (revocation, point) in record.revocations.iter().zip(&history.revocations) {
        let _ = binding.record_journaled_revocation(&revocation.statement, *point);
    }
    binding
}

/// One step of a stored binding's history.
#[derive(Clone, Copy)]
enum Step {
    Grant,
    Renewal(usize),
    Revocation(usize),
}

impl Step {
    /// A record's grant precedes its renewals and revocations.
    fn rank(self) -> u8 {
        match self {
            Step::Grant => 0,
            Step::Renewal(_) => 1,
            Step::Revocation(_) => 2,
        }
    }
}

/// The bindings `records` hold, rebuilt one step at a time in the order the principal's journal
/// holds the steps of all of them (`histories`), each building on the bindings as the steps
/// before it left them (§4.11): a grant is verified against the bindings granted, renewed and
/// revoked before it, so a binding granted later never authorizes an earlier one and bindings
/// that only authorize each other are never granted; a renewal, against the bindings as they
/// stand where the journal holds it, its own included, so a binding's later renewal never holds
/// back its earlier grant; a revocation ends its binding from its point. A compromise a
/// revocation declares reaches back to its `compromised-since` time: a grant or renewal a key
/// signed from then on is suspect and counts for nothing, so the grant is refused rather than
/// put in force after a window the journal never opened, and every binding a step is verified
/// against carries its compromise, as the binding verifier requires. A renewal that does not
/// verify leaves its binding as it stood; a step that cannot be applied refuses its record. With
/// `until`, only the steps the journal holds before that point: the bindings as they stood
/// there. In the order of `records`; `None` where a record's binding is refused, or not granted
/// before `until`.
fn rebuild(
    owner: Owner<'_>,
    records: &[([u8; 32], BindingRecord)],
    histories: &[History],
    until: Option<rtk_identity::JournalPoint>,
    verifier: Option<&dyn rtk_identity::WebAuthnVerifier>,
) -> Vec<Option<ExternalRoleBinding>> {
    let mut steps = Vec::new();
    for (index, history) in histories.iter().enumerate() {
        steps.push((history.grant, index, Step::Grant));
        steps.extend(
            (history.renewals.iter().enumerate()).map(|(n, at)| (*at, index, Step::Renewal(n))),
        );
        steps.extend(
            (history.revocations.iter().enumerate())
                .map(|(n, at)| (*at, index, Step::Revocation(n))),
        );
    }
    steps.sort_by_key(|(at, index, step)| (*at, *index, step.rank()));
    let compromised = compromised(records);
    let mut bindings: Vec<Option<ExternalRoleBinding>> = vec![None; records.len()];
    let mut refused = vec![false; records.len()];
    for (at, index, step) in steps {
        if until.is_some_and(|until| at >= until) {
            break;
        }
        if refused[index] {
            continue;
        }
        let record = &records[index].1;
        let others: Vec<ExternalRoleBinding> = (bindings.iter().enumerate())
            .filter(|(other, _)| *other != index)
            .filter_map(|(other, binding)| {
                Some(with_revocations(
                    binding.clone()?,
                    &records[other].1,
                    &histories[other],
                ))
            })
            .collect();
        let applied = match (step, bindings[index].as_mut()) {
            (Step::Grant, None)
                if suspect_statement(&record.authorization, &record.set, at, &compromised) =>
            {
                Err(SdkError::Outcome(Outcome::PolicyDenied))
            }
            (Step::Grant, None) => grant(owner, record, at, &others, verifier).map(Some),
            (Step::Renewal(n), Some(binding)) => {
                let renewal = &record.renewals[n];
                let mut candidate = binding.clone();
                if let Ok(key) = candidate.key().id()
                    && let Some((_, since)) = compromised.iter().find(|(held, _)| *held == key)
                {
                    candidate.note_compromise(*since);
                }
                let renewed =
                    if suspect_statement(&renewal.authorization, &renewal.set, at, &compromised) {
                        Err(SdkError::Outcome(Outcome::PolicyDenied))
                    } else {
                        renew(&mut candidate, owner, renewal, at, &others, verifier)
                    };
                if let Err(error) = renewed {
                    note!(
                        Refused,
                        log::Step::Admission,
                        "a stored role binding's renewal does not verify; the binding stands as it was",
                        at = at.at,
                        position = at.position,
                        outcome = rtk_types::HasOutcome::outcome(&error)
                    );
                } else {
                    *binding = candidate;
                }
                Ok(None)
            }
            (Step::Revocation(n), Some(binding)) => binding
                .record_journaled_revocation(&record.revocations[n].statement, at)
                .map(|()| None)
                .map_err(SdkError::from),
            // A renewal or revocation before its grant, or a second grant.
            _ => Err(SdkError::Outcome(Outcome::PolicyDenied)),
        };
        match applied {
            Ok(Some(binding)) => bindings[index] = Some(binding),
            Ok(None) => {}
            Err(error) => {
                note!(
                    Refused,
                    log::Step::Admission,
                    "a stored role binding no longer verifies and does not count",
                    at = at.at,
                    position = at.position,
                    outcome = rtk_types::HasOutcome::outcome(&error)
                );
                bindings[index] = None;
                refused[index] = true;
            }
        }
    }
    bindings
}

/// Renew `built` with `renewal`, decided where the journal holds it, `at`.
fn renew(
    built: &mut ExternalRoleBinding,
    owner: Owner<'_>,
    renewal: &Renewal,
    at: rtk_identity::JournalPoint,
    earlier: &[ExternalRoleBinding],
    verifier: Option<&dyn rtk_identity::WebAuthnVerifier>,
) -> Result<()> {
    let authorizing = [earlier, std::slice::from_ref(built)].concat();
    check_original_decision(
        &renewal.authorization,
        &renewal.set,
        renewal.granted.is_some(),
        at,
        &authorizing,
        renewal.at,
        renewal.kt_head_at,
        verifier,
    )?;
    let staleness = rtk_types::defaults::KT_MAX_STALENESS;
    let (next, attestation) =
        binding_attestation(owner.id, &renewal.authorization, &renewal.evidence)?;
    if let KeyMaterial::Passkey { .. } = &next.key {
        built.renew_passkey(
            attestation,
            &renewal.set,
            earlier,
            &renewal.authorization,
            verifier.unwrap_or(&rtk_identity::SecurityKeysOnly),
            renewal.at,
            owner.authorized(at),
            renewal.kt_head_at,
            staleness,
        )?;
        return Ok(());
    }
    let certificate = openpgp_certificate(&renewal.evidence)?;
    let openpgp = match (&certificate, &next.key) {
        (Some(certificate), KeyMaterial::OpenPgp { fingerprint, .. }) => {
            Some((certificate, fingerprint.as_slice()))
        }
        _ => None,
    };
    built.renew(
        next.validity_start,
        next.expiry,
        attestation,
        &renewal.set,
        earlier,
        &renewal.authorization,
        openpgp,
        renewal.at,
        owner.authorized(at),
        renewal.kt_head_at,
        staleness,
        renewal.evidence.external_key_expiry,
        verifier,
    )?;
    Ok(())
}

/// Where the installed bindings of `principal` are kept here, and the key prefix they share:
/// this endpoint's own principal's by binding ID, those of another principal it is the org
/// identity authority of by `principal ‖ binding ID`.
fn store_of(ctx: &Ctx<'_>, principal: PrincipalId) -> Result<(&'static str, Vec<u8>)> {
    Ok(if principal == ctx.principal()? {
        (kind::BINDING, Vec::new())
    } else {
        (kind::PEER_BINDING, principal.as_bytes().to_vec())
    })
}

/// Stored binding records with their IDs.
type Records = Vec<([u8; 32], BindingRecord)>;

/// The binding records of `principal` stored here, in the order they were installed, with
/// where the principal's journal holds each step of their histories: as stored, and for a
/// record stored before journal points were kept, where the journal held here holds it. A
/// record whose steps that journal does not hold is refused as `policy-input-stale`: it is
/// never decided anywhere else, nor dropped.
fn stored(ctx: &Ctx<'_>, principal: PrincipalId) -> Result<(Records, Vec<History>)> {
    let (store, prefix) = store_of(ctx, principal)?;
    let mut records = Vec::new();
    for (key, record) in ctx.tx.scan::<BindingRecord>(store, &prefix)? {
        let id: [u8; 32] = key
            .get(prefix.len()..)
            .and_then(|id| id.try_into().ok())
            .ok_or(SdkError::Invalid("binding id"))?;
        records.push((id, record));
    }
    let journal = if records.iter().all(|(_, record)| record.complete()) {
        Vec::new()
    } else {
        crate::identity_journal::journal_entries(ctx.tx, principal, principal == ctx.principal()?)?
    };
    ordered(records, &journal)
}

/// `records` in the order they were installed, with the history of each (see [`stored`]).
fn ordered(
    mut records: Records,
    journal: &[rtk_identity::JournaledIdentity],
) -> Result<(Records, Vec<History>)> {
    records.sort_by_key(|(id, record)| (record.installed_at, *id));
    let journal = JournalIndex { entries: journal };
    let histories = records
        .iter()
        .map(|(_, record)| History::of(record, &journal))
        .collect::<Result<_>>()?;
    Ok((records, histories))
}

/// The bindings of `principal` stored here that verify, with their IDs and records, in the
/// order they were installed.
fn verified(
    ctx: &Ctx<'_>,
    principal: PrincipalId,
) -> Result<Vec<([u8; 32], BindingRecord, ExternalRoleBinding)>> {
    let (records, histories) = stored(ctx, principal)?;
    Ok(verify_records(
        Owner {
            id: principal,
            windows: &windows(ctx, principal)?,
        },
        records,
        &histories,
        Some(ctx.inner.webauthn()),
    ))
}

/// The binding `records` of `principal` that verify, rebuilt in the order the journal holds
/// their steps ([`rebuild`]), in the order of `records`.
fn verify_records(
    owner: Owner<'_>,
    records: Vec<([u8; 32], BindingRecord)>,
    histories: &[History],
    verifier: Option<&dyn rtk_identity::WebAuthnVerifier>,
) -> Vec<([u8; 32], BindingRecord, ExternalRoleBinding)> {
    let bindings = rebuild(owner, &records, histories, None, verifier);
    records
        .into_iter()
        .zip(bindings)
        .filter_map(|((id, record), binding)| Some((id, record, binding?)))
        .collect()
}

/// One of this principal's stored bindings, for a backup (§7.9): the statements and evidence a
/// restoring endpoint verifies again.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredBinding {
    id: [u8; 32],
    record: BindingRecord,
}

/// This principal's installed bindings that verify.
pub(crate) fn export(ctx: &Ctx<'_>) -> Result<Vec<StoredBinding>> {
    Ok(verified(ctx, ctx.principal()?)?
        .into_iter()
        .map(|(id, record, _)| StoredBinding { id, record })
        .collect())
}

/// Keep the backed-up bindings this endpoint does not hold and can verify itself. Their status
/// since the backup comes from the principal's journal, as for every device.
pub(crate) fn import(ctx: &Ctx<'_>, bindings: Vec<StoredBinding>) -> Result<()> {
    let principal = ctx.principal()?;
    for binding in bindings {
        if ctx.tx.exists(kind::BINDING, &binding.id)? {
            continue;
        }
        ctx.tx.put(kind::BINDING, &binding.id, &binding.record)?;
        let verified = crate::receive::verdict(verified(ctx, principal))?;
        if !verified.is_ok_and(|held| held.iter().any(|(id, _, _)| *id == binding.id)) {
            ctx.tx.delete(kind::BINDING, &binding.id)?;
        }
    }
    Ok(())
}

/// The role bindings of `principal` this endpoint can verify: its own principal's installed
/// bindings, and those of a principal it is the org identity authority of, installed from that
/// principal's journal. Any other principal's external controller keys verify only through
/// bindings this endpoint holds, so without them its statements by external keys fail closed.
pub(crate) fn live(ctx: &Ctx<'_>, principal: PrincipalId) -> Result<Vec<ExternalRoleBinding>> {
    live_with(ctx, principal, Some(ctx.inner.webauthn()))
}

/// [`live`], with passkeys checked by `verifier`.
pub(crate) fn live_with(
    ctx: &Ctx<'_>,
    principal: PrincipalId,
    verifier: Option<&dyn rtk_identity::WebAuthnVerifier>,
) -> Result<Vec<ExternalRoleBinding>> {
    let (records, histories) = stored(ctx, principal)?;
    let windows = windows(ctx, principal)?;
    let owner = Owner {
        id: principal,
        windows: &windows,
    };
    Ok(rebuild(owner, &records, &histories, None, verifier)
        .into_iter()
        .flatten()
        .collect())
}

/// Every stored binding of `principal`, also one that does not verify: a compromise it declares
/// counts against the others.
pub(crate) fn held(ctx: &Ctx<'_>, principal: PrincipalId) -> Result<Vec<StoredBinding>> {
    Ok(stored(ctx, principal)?
        .0
        .into_iter()
        .map(|(id, record)| StoredBinding { id, record })
        .collect())
}

/// What [`live_with`] says of the bindings that [`held`] gave.
pub(crate) fn of_stored(
    facts: &crate::PrincipalFacts,
    held: Vec<StoredBinding>,
    journal: &[rtk_identity::JournaledIdentity],
    verifier: Option<&dyn rtk_identity::WebAuthnVerifier>,
) -> Result<Vec<ExternalRoleBinding>> {
    let records = held.into_iter().map(|held| (held.id, held.record));
    let (records, histories) = ordered(records.collect(), journal)?;
    let owner = Owner {
        id: facts.principal(),
        windows: &facts.credential.statement.objection_windows,
    };
    Ok(rebuild(owner, &records, &histories, None, verifier)
        .into_iter()
        .flatten()
        .collect())
}

/// The journal positions of `principal`'s binding revocations recorded here: each was decided
/// against the journal it followed when it was recorded, and stays in force where the journal
/// holds it without being decided again.
pub(crate) fn recorded_revocations(
    ctx: &Ctx<'_>,
    principal: PrincipalId,
    entries: &[rtk_identity::JournaledIdentity],
) -> Result<Vec<u64>> {
    let (store, prefix) = store_of(ctx, principal)?;
    let mut recorded = Vec::new();
    for entry in entries {
        let rtk_identity::IdentityEvent::Record(rtk_identity::IdentityRecord::BindingRevocation {
            proof,
            revocation,
        }) = &entry.event
        else {
            continue;
        };
        let key = [prefix.as_slice(), &revocation.binding].concat();
        if ctx
            .tx
            .get::<BindingRecord>(store, &key)?
            .is_some_and(|installed| {
                installed
                    .revocations
                    .iter()
                    .any(|old| old.proof == *proof && old.statement == *revocation)
            })
        {
            recorded.push(entry.position);
        }
    }
    Ok(recorded)
}

/// The identity of one KT role attribute (PRD §4.11).
type KeyRole = (ControllerKeyId, rtk_proto::BindingRole);

/// The key and role of `principal` whose complete stored grant no longer verifies (§4.11), including
/// its authorization dependencies and the controller direction of its two-way attestation.
/// These are known-invalid evidence, unlike bindings another device has not delivered yet.
pub(crate) fn publication(
    ctx: &Ctx<'_>,
    principal: PrincipalId,
) -> Result<(Vec<ExternalRoleBinding>, Vec<KeyRole>)> {
    let (records, histories) = stored(ctx, principal)?;
    let bindings = rebuild(
        Owner {
            id: principal,
            windows: &windows(ctx, principal)?,
        },
        &records,
        &histories,
        None,
        Some(ctx.inner.webauthn()),
    );
    let mut installed = Vec::new();
    let mut voided = Vec::new();
    for ((_, record), binding) in records.iter().zip(bindings) {
        match binding {
            Some(binding) => installed.push(binding),
            None => {
                let ControllerStatementBody::RoleBinding(binding) =
                    &record.authorization.statement.body
                else {
                    return Err(Outcome::Malformed.into());
                };
                voided.push((binding.key.id()?, binding.role));
            }
        }
    }
    Ok((installed, voided))
}

/// Controller keys of `principal` whose binding declares a `compromised-since` time.
pub(crate) fn suspect(
    ctx: &Ctx<'_>,
    principal: PrincipalId,
) -> Result<Vec<(ControllerKeyId, Timestamp)>> {
    suspects(&live(ctx, principal)?)
}

/// The compromised keys among `bindings`, each with the time from which on it counts for nothing.
pub(crate) fn suspects(
    bindings: &[ExternalRoleBinding],
) -> Result<Vec<(ControllerKeyId, Timestamp)>> {
    let mut suspect = Vec::new();
    for binding in bindings {
        if let Some(since) = binding.compromised_since() {
            suspect.push((binding.key().id()?, since));
        }
    }
    Ok(suspect)
}

/// The statements of this principal a compromised key signed inside its suspect range
/// (§4.11), optionally only those of `key`: a set change is reverted, a loosening narrowed back,
/// anything already acted on is listed for quarantine.
pub(crate) fn suspect_actions(
    ctx: &Ctx<'_>,
    state: &IdentityState,
    key: Option<ControllerKeyId>,
) -> Result<Vec<rtk_explain::explain::SuspectAction>> {
    use rtk_explain::explain::{SuspectAction, SuspectRemedy};
    let suspect: Vec<_> = suspect(ctx, ctx.principal()?)?
        .into_iter()
        .filter(|(id, _)| key.is_none_or(|key| *id == key))
        .collect();
    Ok(state
        .statements
        .iter()
        .filter(|record| record.state == StatementState::Suspect)
        .filter_map(|record| {
            let compromised_since = record
                .statement
                .signatures
                .iter()
                .filter_map(|(signer, _)| {
                    suspect
                        .iter()
                        .find(|(id, since)| id == signer && *since <= record.sequenced_at)
                        .map(|(_, since)| *since)
                })
                .min()?;
            Some(SuspectAction {
                proposal: crate::identity_journal::proposal_id(&record.digest),
                sequenced_at: record.sequenced_at,
                compromised_since,
                remedy: match record.statement.statement.body.opened() {
                    ControllerStatementBody::ControllerChange { .. } => {
                        SuspectRemedy::RevertControllerSet
                    }
                    ControllerStatementBody::DerivativeRelax { .. }
                    | ControllerStatementBody::DerivativeLoosen { .. }
                    | ControllerStatementBody::LiftThread { .. } => SuspectRemedy::Quarantine,
                    body if body.is_consent_change() => SuspectRemedy::NarrowAuthority,
                    _ => SuspectRemedy::Quarantine,
                },
            })
        })
        .collect())
}

/// Keep a consent manifest that is about to be replaced: a suspect range can return to the
/// version in force before it (§4.11), and an allowance's age counts from the version that
/// introduced it (§12.9).
pub(crate) fn retain_manifest(ctx: &Ctx<'_>, manifest: &ConsentManifest) -> Result<()> {
    let key = [
        ctx.now.as_millis().to_be_bytes().as_slice(),
        &manifest.version.to_be_bytes(),
    ]
    .concat();
    ctx.tx.put(
        kind::CONSENT_HISTORY,
        &key,
        &ConsentVersion {
            replaced_at: ctx.now,
            manifest: manifest.clone(),
        },
    )
}

/// The consent manifests this principal replaced here, oldest first.
pub(crate) fn replaced_manifests(ctx: &Ctx<'_>) -> Result<Vec<ConsentManifest>> {
    let principal = ctx.principal()?;
    let mut replaced: Vec<ConsentManifest> = ctx
        .tx
        .scan::<ConsentVersion>(kind::CONSENT_HISTORY, &[])?
        .into_iter()
        .map(|(_, version)| version.manifest)
        .filter(|manifest| manifest.principal == principal)
        .collect();
    replaced.sort_by_key(|manifest| manifest.version);
    replaced.dedup_by_key(|manifest| manifest.version);
    Ok(replaced)
}

/// Revert the consent manifest to the version in force when a compromised key's suspect range
/// began, if a statement in that range loosened or replaced it (§4.11): a loosening in the
/// range has no effect, the manifest only narrows (P11), so every restriction made since stands,
/// and its version advances, so no earlier version becomes current again.
pub(crate) fn revert_suspect(ctx: &Ctx<'_>, state: &IdentityState) -> Result<()> {
    let mut since: Option<Timestamp> = None;
    for record in &state.statements {
        let body = record.statement.statement.body.opened();
        if record.state == StatementState::Suspect
            && body.is_consent_change()
            && !matches!(
                body,
                ControllerStatementBody::DerivativeRelax { .. }
                    | ControllerStatementBody::DerivativeLoosen { .. }
                    | ControllerStatementBody::LiftThread { .. }
            )
            && crate::identity_journal::applied_here(ctx, record)?
            && !ctx.tx.exists(kind::SUSPECT_REVERTED, &record.digest)?
        {
            since = Some(since.map_or(record.sequenced_at, |at| at.min(record.sequenced_at)));
            ctx.tx.put(kind::SUSPECT_REVERTED, &record.digest, &())?;
        }
    }
    let Some(since) = since else {
        return Ok(());
    };
    // The manifest in force at `since` is the one the first replacement at or after it
    // replaced.
    let first = ctx
        .tx
        .scan::<ConsentVersion>(kind::CONSENT_HISTORY, &[])?
        .into_iter()
        .map(|(_, version)| version)
        .filter(|version| version.replaced_at >= since)
        .min_by_key(|version| version.replaced_at);
    if let Some(version) = first {
        note!(
            Warn,
            log::Step::Consent,
            "consent manifest returned to its version before a suspect range",
            since,
            replaced_at = version.replaced_at
        );
        crate::consent::changing(ctx)?;
        let reverted = match ctx
            .tx
            .get::<ConsentManifest>(kind::SINGLETON, b"consent-manifest")?
        {
            Some(current) => {
                retain_manifest(ctx, &current)?;
                rtk_policy::revert_consent_to_floor(&current, &version.manifest, ctx.now)?
            }
            None => version.manifest,
        };
        ctx.tx
            .put(kind::SINGLETON, b"consent-manifest", &reverted)?;
        crate::consent_review::forget(ctx)?;
    }
    Ok(())
}

/// The binding record a `RoleBinding` statement installs, or the renewed record of the key's
/// installed binding in the same role, when it takes effect at `at` under `set`: verified
/// through the identity crate's constructors (both attestation directions, and the controller
/// set's signatures, which put it in force at once at its change threshold or after its
/// objection window from one key) or its renewal rules (re-signed before expiry, keeping the
/// binding's ID, history and revocations), against the bindings as they stood where the
/// journal holds the statement. `authorized` is where the principal's journal holds the
/// statement and `granted` where it put the binding in force, when it took effect from the
/// journal; without them the statement is decided at `at`. A statement already installed
/// returns its record unchanged.
#[allow(clippy::too_many_arguments)]
fn binding_record(
    ctx: &Ctx<'_>,
    principal: PrincipalId,
    statement: &SignedControllerStatement,
    evidence: BindingEvidence,
    set: ControllerSet,
    at: Timestamp,
    authorized: Option<rtk_identity::JournalPoint>,
    granted: Option<rtk_identity::JournalPoint>,
) -> Result<([u8; 32], BindingRecord)> {
    // A binding is live only at a fresh KT head; without one it is not installed (§4.11).
    let kt_head_at = crate::facts::marks(ctx.tx)?
        .kt_at
        .ok_or(SdkError::Outcome(Outcome::PolicyInputStale))?;
    let (records, histories) = stored(ctx, principal)?;
    if recovers(statement) {
        let (enrolled, root) = enrolled(ctx, principal)?;
        rtk_identity::RecoveryRoleUse::require_usable(
            statement,
            &evidence,
            &set,
            &enrolled,
            Some(&root),
        )?;
    }
    checked_record(
        Owner {
            id: principal,
            windows: &windows(ctx, principal)?,
        },
        statement,
        evidence,
        set,
        at,
        authorized,
        granted,
        kt_head_at,
        &records,
        &histories,
        Some(ctx.inner.webauthn()),
    )
}

fn recovers(statement: &SignedControllerStatement) -> bool {
    matches!(&statement.statement.body, ControllerStatementBody::RoleBinding(role)
        if role.role == rtk_proto::BindingRole::RecoverySigner)
}

/// The controllers that `principal` enrolled with, and the root of their org.
fn enrolled(
    ctx: &Ctx<'_>,
    principal: PrincipalId,
) -> Result<(ControllerSet, rtk_identity::OrgRoot)> {
    let credential = if principal == ctx.principal()? {
        ctx.identity()?.credential.statement
    } else {
        crate::facts::load(ctx.tx, principal)?
            .ok_or(Outcome::NotAdmitted)?
            .credential
            .statement
    };
    let root = crate::trust::root(ctx, credential.org)?;
    let set = credential.controller_set.ok_or(Outcome::NotAdmitted)?;
    Ok((set, root))
}

#[allow(clippy::too_many_arguments)]
fn checked_record(
    owner: Owner<'_>,
    statement: &SignedControllerStatement,
    evidence: BindingEvidence,
    set: ControllerSet,
    at: Timestamp,
    authorized: Option<rtk_identity::JournalPoint>,
    granted: Option<rtk_identity::JournalPoint>,
    kt_head_at: Timestamp,
    records: &[([u8; 32], BindingRecord)],
    histories: &[History],
    verifier: Option<&dyn rtk_identity::WebAuthnVerifier>,
) -> Result<([u8; 32], BindingRecord)> {
    let ControllerStatementBody::RoleBinding(requested) = &statement.statement.body else {
        return Err(Outcome::Malformed.into());
    };
    // Decided where the journal holds the statement, against the bindings as the journal's
    // earlier steps left them there.
    let point = authorized.unwrap_or(at.into());
    if let Some((id, record)) = records.iter().find(|(_, record)| {
        record.authorization == *statement
            || (record.renewals.iter()).any(|renewal| renewal.authorization == *statement)
    }) {
        return Ok((*id, record.clone()));
    }
    let state = rebuild(owner, records, histories, Some(point), verifier);
    // The key's latest binding there, renewed when it holds the role the statement names.
    let current = (records.iter().zip(&state).enumerate())
        .filter_map(|(index, ((id, record), binding))| Some((index, id, record, binding.as_ref()?)))
        .rfind(|(.., binding)| binding.key() == &requested.key);
    if let Some((index, id, existing, current)) = current
        && current.role() == requested.role
    {
        let renewal = Renewal {
            authorization: statement.clone(),
            evidence,
            set,
            at,
            kt_head_at,
            authorized,
            granted: granted.filter(|granted| Some(*granted) != authorized),
        };
        let others: Vec<_> = (state.iter().enumerate())
            .filter(|(other, _)| *other != index)
            .filter_map(|(_, binding)| binding.clone())
            .collect();
        renew(
            &mut current.clone(),
            owner,
            &renewal,
            point,
            &others,
            verifier,
        )?;
        let mut existing = existing.clone();
        existing.renewals.push(renewal);
        return Ok((*id, existing));
    }
    let record = BindingRecord {
        authorization: statement.clone(),
        evidence,
        set,
        installed_at: at,
        kt_head_at,
        renewals: Vec::new(),
        revocations: Vec::new(),
        authorized,
        granted: granted.filter(|granted| Some(*granted) != authorized),
    };
    let earlier: Vec<_> = state.into_iter().flatten().collect();
    let binding = grant(owner, &record, point, &earlier, verifier)?;
    Ok((binding.binding_id()?, record))
}

fn binding_decision(
    state: &IdentityState,
    digest: [u8; 32],
) -> Result<(
    ControllerSet,
    Timestamp,
    rtk_identity::JournalPoint,
    rtk_identity::JournalPoint,
)> {
    let (authorized, applied_at) = state
        .statements
        .iter()
        .find_map(|record| match record.state {
            StatementState::Applied { at } if record.digest == digest => Some((
                rtk_identity::JournalPoint {
                    at: record.sequenced_at,
                    position: record.position,
                },
                at,
            )),
            _ => None,
        })
        .ok_or(SdkError::Outcome(Outcome::PolicyDenied))?;
    // Applied at once, the binding is decided and in force where the journal holds the
    // statement; after an objection window, from the window's end (§12.9).
    let decided = if applied_at > authorized.at {
        rtk_identity::JournalPoint::first_at(applied_at)
    } else {
        authorized
    };
    // Verify against the set in force there, ties of time decided by journal position.
    let set = state
        .history
        .iter()
        .filter(|version| version.point <= decided)
        .max_by_key(|version| version.point)
        .map(|version| version.set.clone())
        .or_else(|| state.controller_set.clone())
        .ok_or(SdkError::Outcome(Outcome::NotFound))?;
    Ok((set, applied_at, authorized, decided))
}

/// Replay the complete journal at the service holding the current log (§4.11, §12.9).
/// Grants require the same evidence and effective controller set as at an endpoint.
/// Replaying after each accepted grant lets that key decide the next statement.
/// Keep verified revocations across replays, including their compromise ranges.
pub fn replay_authority(
    entries: &[rtk_identity::JournaledIdentity],
    context: &rtk_identity::IdentityContext<'_>,
    now: Timestamp,
) -> Result<IdentityState> {
    let owner = Owner {
        id: context.owner,
        windows: context.windows,
    };
    let mut records = Records::new();
    let mut installed = std::collections::BTreeSet::new();
    let mut recorded = Vec::new();
    loop {
        let (ordered_records, histories) = ordered(records, entries)?;
        records = ordered_records;
        let bindings: Vec<_> = rebuild(owner, &records, &histories, None, context.verifier)
            .into_iter()
            .flatten()
            .collect();
        let suspect = compromised(&records);
        let state = rtk_identity::replay_identity(
            entries,
            &rtk_identity::IdentityContext {
                bindings: &bindings,
                suspect: &suspect,
                recorded: &recorded,
                ..*context
            },
            now,
        )?;
        let mut changed = false;
        for revocation in &state.revocations {
            if !matches!(revocation.state, RevocationState::Authorized)
                || recorded.contains(&revocation.position)
            {
                continue;
            }
            if let Some((_, held)) = records
                .iter_mut()
                .find(|(id, _)| *id == revocation.revocation.binding)
            {
                held.revocations.push(RevocationRecord {
                    proof: revocation.proof.clone(),
                    statement: revocation.revocation.clone(),
                    at: revocation.sequenced_at,
                    position: Some(revocation.position),
                });
                recorded.push(revocation.position);
                changed = true;
            }
        }
        if changed {
            continue;
        }
        for grant in &state.statements {
            if !matches!(
                grant.statement.statement.body,
                ControllerStatementBody::RoleBinding(_)
            ) || !matches!(grant.state, StatementState::Applied { .. })
                || !installed.insert(grant.digest)
            {
                continue;
            }
            let evidence = entries.iter().find_map(|entry| match &entry.event {
                rtk_identity::IdentityEvent::Record(
                    rtk_identity::IdentityRecord::BindingEvidence {
                        principal,
                        statement,
                        evidence,
                    },
                ) if *principal == context.owner
                    && *statement == grant.digest
                    && entry.position < grant.position =>
                {
                    Some(evidence.clone())
                }
                _ => None,
            });
            let Some(evidence) = evidence else { continue };
            let (set, _, authorized, decided) = binding_decision(&state, grant.digest)?;
            if let Err(error) = rtk_identity::RecoveryRoleUse::require_usable(
                &grant.statement,
                &evidence,
                &set,
                context.initial_set,
                context.root,
            ) {
                rtk_env::log::note!(
                    Refused,
                    rtk_env::log::Step::Admission,
                    "recovery role without the authority's word on the controllers that granted it",
                    principal = context.owner,
                    outcome = rtk_types::HasOutcome::outcome(&error)
                );
                continue;
            }
            let Ok((id, record)) = checked_record(
                owner,
                &grant.statement,
                evidence,
                set,
                now,
                Some(authorized),
                Some(decided),
                context.kt_head_at,
                &records,
                &histories,
                context.verifier,
            ) else {
                continue;
            };
            records.retain(|(key, _)| *key != id);
            records.push((id, record));
            changed = true;
            break;
        }
        if !changed {
            return Ok(state);
        }
    }
}

/// Install (or renew) the binding a `RoleBinding` statement authorized, once it took effect,
/// from the evidence held for it: for this endpoint's own principal, or for a principal it is
/// the org identity authority of, from that principal's journal.
pub(crate) fn install_authorized(
    ctx: &Ctx<'_>,
    statement: &SignedControllerStatement,
) -> Result<()> {
    let digest = statement.digest()?;
    let principal = statement.statement.principal;
    let own = principal == ctx.principal()?;
    // The device that bound the key holds the evidence; every other device of the principal,
    // and its identity authority, reads it from the journal, where it precedes the statement.
    let held = if own {
        ctx.tx
            .get::<BindingEvidence>(kind::BINDING_EVIDENCE, &digest)?
    } else {
        None
    };
    let evidence = match held {
        Some(evidence) => evidence,
        None => crate::identity_journal::journal_records(ctx.tx, principal, own)?
            .into_iter()
            .find_map(|(_, record)| match record {
                rtk_identity::IdentityRecord::BindingEvidence {
                    statement,
                    evidence,
                    ..
                } if statement == digest => Some(evidence),
                _ => None,
            })
            .ok_or(SdkError::Outcome(Outcome::NotFound))?,
    };
    let state = crate::identity_journal::state_of(ctx, principal)?;
    let (set, applied_at, authorized, decided) = binding_decision(&state, digest)?;
    let (id, record) = binding_record(
        ctx,
        principal,
        statement,
        evidence,
        set,
        ctx.now.max(applied_at),
        Some(authorized),
        Some(decided),
    )?;
    let (store, prefix) = store_of(ctx, principal)?;
    ctx.tx
        .put(store, &[prefix.as_slice(), &id].concat(), &record)?;
    if own {
        ctx.tx.delete(kind::BINDING_EVIDENCE, &digest)?;
    }
    note!(
        Info,
        log::Step::Admission,
        "external-key role binding installed",
        principal,
        own
    );
    Ok(())
}

/// Record the binding revocations of `principal` (this endpoint's own principal, or one it is
/// the org identity authority of) that the replay of its journal, `state`, authorized at their
/// journal positions, against the installed bindings they revoke, from their sequencing time,
/// whichever device of the principal journaled them; `true` when one was new here. A journal
/// receipt grants no authority: a revocation whose proof does not authorize it is never
/// recorded, and one of a binding not installed here yet waits. So does one this endpoint holds
/// beyond the position it read the journal through: an earlier entry it does not hold yet (a
/// revocation of a key that signs it, say) could still decide it.
pub(crate) fn apply_journaled_revocations(
    ctx: &Ctx<'_>,
    principal: PrincipalId,
    state: &IdentityState,
) -> Result<bool> {
    let (store, prefix) = store_of(ctx, principal)?;
    let through = crate::identity_journal::read_through(ctx, principal)?;
    let mut changed = false;
    for record in &state.revocations {
        if record.position > through {
            continue;
        }
        match &record.state {
            RevocationState::Authorized => {}
            RevocationState::Unbound => continue,
            RevocationState::Refused(error) => {
                note!(
                    Refused,
                    log::Step::Admission,
                    "a journaled binding revocation is not authorized",
                    principal,
                    position = record.position,
                    outcome = rtk_types::HasOutcome::outcome(error)
                );
                continue;
            }
        }
        let revocation = &record.revocation;
        let key = [prefix.as_slice(), &revocation.binding].concat();
        let Some(mut installed) = ctx.tx.get::<BindingRecord>(store, &key)? else {
            continue;
        };
        if installed
            .revocations
            .iter()
            .any(|old| old.proof == record.proof)
        {
            continue;
        }
        // The binding as it stands takes the revocation where the journal holds it.
        let point = rtk_identity::JournalPoint {
            at: record.sequenced_at,
            position: record.position,
        };
        let applies = verified(ctx, principal)?
            .into_iter()
            .find(|(id, ..)| *id == revocation.binding)
            .map(|(.., mut binding)| binding.record_journaled_revocation(revocation, point));
        if let Some(Err(error)) = &applies {
            note!(
                Refused,
                log::Step::Admission,
                "a journaled binding revocation does not apply",
                principal,
                position = record.position,
                outcome = rtk_types::HasOutcome::outcome(error)
            );
        }
        if !matches!(applies, Some(Ok(()))) {
            continue;
        }
        installed.revocations.push(RevocationRecord {
            proof: record.proof.clone(),
            statement: revocation.clone(),
            at: record.sequenced_at,
            position: Some(record.position),
        });
        ctx.tx.put(store, &key, &installed)?;
        changed = true;
    }
    Ok(changed)
}

/// Whether `key` holds an installed role binding of this principal.
pub(crate) fn is_bound(ctx: &Ctx<'_>, key: ControllerKeyId) -> Result<bool> {
    Ok(find(ctx, ctx.principal()?, key)?.is_some())
}

/// The latest installed binding of `principal`'s `key` that still verifies, with its stored
/// record.
fn find(
    ctx: &Ctx<'_>,
    principal: PrincipalId,
    key: ControllerKeyId,
) -> Result<Option<([u8; 32], BindingRecord, ExternalRoleBinding)>> {
    for (id, record, binding) in verified(ctx, principal)?.into_iter().rev() {
        if binding.key().id()? == key {
            return Ok(Some((id, record, binding)));
        }
    }
    Ok(None)
}

impl Endpoint {
    /// Add the authority's word on the controllers in force to the evidence of a recovery role that
    /// later controllers than the enrolled ones granted. Nobody can use the role without it.
    pub async fn with_controller_status(
        &self,
        statement: SignedControllerStatement,
        mut evidence: BindingEvidence,
    ) -> Result<BindingEvidence> {
        self.run(move |ctx| {
            let principal = ctx.principal()?;
            if !recovers(&statement) || evidence.status.is_some() {
                return Ok(evidence);
            }
            let state = crate::identity_journal::state_of(ctx, principal)?;
            let set = state.controller_set.ok_or(Outcome::NotAdmitted)?;
            if set != enrolled(ctx, principal)?.0 {
                evidence.status = Some(state.controller_status.ok_or(SdkError::RecoveryStep {
                    outcome: Outcome::PolicyInputStale,
                    reason: "Your controllers changed, and the identity authority has not confirmed the present ones yet. A recovery role that they grant could not be used. Connect this device, wait a few minutes and repeat this step.",
                })?);
            }
            Ok(evidence)
        })
        .await
    }

    /// The live recovery roles of this principal, each with what `--signer` needs of it: the grant
    /// and its evidence.
    pub async fn recovery_grants(
        &self,
    ) -> Result<Vec<(ControllerKeyId, SignedControllerStatement, BindingEvidence)>> {
        self.run(|ctx| {
            let mut grants = Vec::new();
            for (_, mut record, binding) in verified(ctx, ctx.principal()?)? {
                if binding.revoked_at().is_some() || ctx.now >= binding.expiry() {
                    continue;
                }
                let (grant, evidence) = match record.renewals.pop() {
                    Some(latest) => (latest.authorization, latest.evidence),
                    None => (record.authorization, record.evidence),
                };
                if recovers(&grant) {
                    grants.push((binding.key().id()?, grant, evidence));
                }
            }
            Ok(grants)
        })
        .await
    }

    /// Bind an external key to a controller or recovery role (§4.11): the controller set signs
    /// the `RoleBinding` statement and both directions of the identity attestation are supplied.
    /// The statement is an authority event of the principal's journal; the binding is installed
    /// when it takes effect and is published in KT by the identity authority.
    pub async fn bind_external_key(
        &self,
        client: &crate::BrokerClient,
        authorization: SignedControllerStatement,
        evidence: BindingEvidence,
    ) -> Result<crate::ControllerWrite> {
        let digest = authorization.digest()?;
        let held = authorization.clone();
        let record = self
            .run(move |ctx| {
                let ControllerStatementBody::RoleBinding(binding) = &held.statement.body else {
                    return Err(SdkError::Outcome(Outcome::Malformed));
                };
                if held.statement.principal != ctx.principal()?
                    || matches!(binding.key, KeyMaterial::Ed25519(_))
                {
                    return Err(Outcome::PolicyDenied.into());
                }
                // §3.9: the longer it lasts, the longer a revocation nobody saw keeps authority.
                if binding.expiry.saturating_since(binding.validity_start)
                    > ctx.bounds()?.longest_role_binding()
                {
                    return Err(Outcome::BoundViolated {
                        parameter: rtk_types::Param::ExternalKeyRoleBindingLifetime,
                    }
                    .into());
                }
                // Both directions and the controller set's signatures must verify now: a
                // binding signed in one direction is never journaled, so never shown as bound.
                // The journal then puts it in force, at once under the set's change threshold or
                // after its objection window when one key of the set signed it (F1).
                let set = crate::identity_journal::current_controller_set(ctx)?;
                binding_record(
                    ctx,
                    ctx.principal()?,
                    &held,
                    evidence.clone(),
                    set,
                    crate::identity_journal::own_present(ctx)?,
                    None,
                    None,
                )?;
                ctx.tx.put(kind::BINDING_EVIDENCE, &digest, &evidence)?;
                Ok(rtk_identity::IdentityRecord::BindingEvidence {
                    principal: held.statement.principal,
                    statement: digest,
                    evidence,
                })
            })
            .await?;
        // The evidence is journaled ahead of the statement, so every device of the principal
        // that holds the statement holds what it installs the binding from.
        self.submit_identity_record(client, record).await?;
        self.submit_controller_statement(client, authorization)
            .await
    }

    /// Revoke an installed external-key role binding (§4.7, §4.11). The revocation is an
    /// authority event: it is journaled at the principal's sequencer first, then recorded here
    /// with the journal's time, and statements the key signs after it are rejected; a declared
    /// `compromised-since` time also makes its earlier statements in that range suspect.
    pub async fn revoke_external_key(
        &self,
        client: &crate::BrokerClient,
        key: ControllerKeyId,
        proof: BindingRevocationProof,
    ) -> Result<()> {
        let requested_at = self.now();
        let (principal, statement, id) = self
            .run({
                let proof = proof.clone();
                move |ctx| {
                    let (id, _record, mut binding) = find(ctx, ctx.principal()?, key)?
                        .ok_or(SdkError::Outcome(Outcome::NotFound))?;
                    let set = crate::identity_journal::current_controller_set(ctx)?;
                    let facts = crate::facts::load(ctx.tx, ctx.principal()?)?
                        .ok_or(SdkError::Outcome(Outcome::NotAdmitted))?;
                    let earlier = live(ctx, ctx.principal()?)?;
                    let statement = match &proof {
                        BindingRevocationProof::Controllers {
                            statement,
                            signatures,
                        } => {
                            binding.revoke_by_controllers(
                                statement,
                                signatures,
                                &set,
                                &earlier,
                                requested_at,
                                ctx.now.max(requested_at),
                                requested_at,
                                ctx.bounds()?.kt_max_staleness(),
                                Some(ctx.inner.webauthn()),
                            )?;
                            statement.clone()
                        }
                        BindingRevocationProof::DeviceAndRecovery {
                            statement,
                            device_signature,
                            recovery_signature,
                        } => {
                            binding.revoke_by_device_and_recovery(
                                statement,
                                &facts.device_set_with_trust(ctx.tx, ctx.now, &ctx.inner.trust)?,
                                device_signature,
                                recovery_signature,
                                requested_at.into(),
                                ctx.now.max(requested_at),
                            )?;
                            statement.clone()
                        }
                        BindingRevocationProof::OpenPgp {
                            certificate,
                            revocation,
                        } => {
                            binding.revoke_by_openpgp(
                                certificate,
                                revocation,
                                requested_at,
                                ctx.now.max(requested_at),
                            )?;
                            // The compromise time its own evidence shows (§4.11).
                            binding.revocation_statement(
                                rtk_identity::verify_openpgp_revocation(
                                    binding.key(),
                                    certificate,
                                    revocation,
                                    requested_at,
                                )?,
                            )?
                        }
                    };
                    // Nothing is revoked at the authority that the principal's journal would
                    // not honor.
                    crate::identity_journal::require_authorized_revocation(
                        ctx, &proof, &statement,
                    )?;
                    Ok((ctx.principal()?, statement, id))
                }
            })
            .await?;
        let mut revocation_id = [0; 16];
        revocation_id.copy_from_slice(&id[..16]);
        let _: rtk_broker::wire::AuthorityAck = client
            .request(
                &rtk_broker::wire::RevokeSubmit {
                    id: rtk_proto::RevocationId::from_bytes(revocation_id),
                    target: rtk_proto::RevocationTarget::ExternalBinding { principal, key },
                    compromised_since: statement.compromised_since,
                    requested_at,
                },
                std::time::Duration::from_secs(20),
            )
            .await?;
        // The revocation is journaled for the principal too: every device of the principal
        // records it from its sequencing time, and so does this one as it settles.
        self.submit_identity_record(
            client,
            rtk_identity::IdentityRecord::BindingRevocation {
                proof,
                revocation: statement,
            },
        )
        .await?;
        Ok(())
    }

    /// This principal's controller keys with a declared `compromised-since` time (§4.11).
    pub async fn controller_suspect_ranges(&self) -> Result<Vec<(ControllerKeyId, Timestamp)>> {
        self.run(|ctx| suspect(ctx, ctx.principal()?)).await
    }

    /// What `key`'s compromise left behind (§4.7, §4.11): each statement it signed inside its
    /// suspect range and how it is handled.
    pub async fn suspect_actions_of(
        &self,
        key: ControllerKeyId,
    ) -> Result<Vec<rtk_explain::explain::SuspectAction>> {
        self.run(move |ctx| {
            let state = crate::identity_journal::settle(ctx)?;
            suspect_actions(ctx, &state, Some(key))
        })
        .await
    }

    /// Claimed third-party issuers on a local identity binding. An issuer hint is advisory.
    #[cfg(feature = "openpgp")]
    pub async fn certification_claims(&self) -> Result<Vec<(ControllerKeyId, Vec<Vec<u8>>)>> {
        self.run(|ctx| {
            let mut claims = Vec::new();
            for (_, record, binding) in verified(ctx, ctx.principal()?)? {
                if let Some(armored) = public_certificate(&record) {
                    let cert = rtk_crypto::OpenPgpCert::from_armored(armored)?;
                    claims.push((binding.key().id()?, cert.certification_issuers()));
                }
            }
            Ok(claims)
        })
        .await
    }

    /// A live two-way controller grant to carry with a code replacement (§4.11).
    pub async fn handover_grant(
        &self,
        key: ControllerKeyId,
        source: Option<&crate::KtSource>,
    ) -> Result<rtk_identity::ControllerGrant> {
        let principal = self.identity().await?.credential.statement.principal_id;
        let entry = self.proven_kt_entry(principal, source).await?;
        self.run(move |ctx| {
            let (_, mut record, binding) =
                find(ctx, principal, key)?.ok_or(Outcome::NotAdmitted)?;
            let (authorization, evidence, set) = if let Some(latest) = record.renewals.pop() {
                (latest.authorization, latest.evidence, latest.set)
            } else {
                (record.authorization, record.evidence, record.set)
            };
            let initial = ctx
                .identity()?
                .credential
                .statement
                .controller_set
                .ok_or(Outcome::NotAdmitted)?;
            let status = if set == initial {
                None
            } else {
                let root = crate::trust::root(ctx, ctx.identity()?.credential.statement.org)?;
                let entries = crate::identity_journal::journal_entries(ctx.tx, principal, true)?;
                let status = entries.into_iter().rev().find_map(|item| {
                    let rtk_identity::IdentityEvent::Record(
                        rtk_identity::IdentityRecord::Posture {
                            status: Some(status),
                            ..
                        },
                    ) = item.event
                    else {
                        return None;
                    };
                    (status.statement.set == set
                        && rtk_identity::ControllerStatus::verify(
                            &status,
                            principal,
                            &root,
                            item.sequenced_at,
                        )
                        .is_ok())
                    .then_some(status)
                });
                Some(status.ok_or(Outcome::PolicyInputStale)?)
            };
            let grant = rtk_identity::ControllerGrant {
                authorization,
                evidence,
                status,
            };
            if !entry.holds_role(&grant.role()?)
                || binding.revoked_at().is_some()
                || ctx.now < binding.validity_start()
                || ctx.now >= binding.expiry()
            {
                rtk_env::log::note!(
                    Refused,
                    rtk_env::log::Step::Admission,
                    "controller grant is not current in the home log",
                    principal
                );
                return Err(Outcome::PolicyDenied.into());
            }
            Ok(grant)
        })
        .await
    }

    /// This principal's installed external-key role bindings, rebuilt from their evidence.
    pub async fn external_bindings(&self) -> Result<Vec<ExternalRoleBinding>> {
        self.run(|ctx| live(ctx, ctx.principal()?)).await
    }
}

#[cfg(feature = "openpgp")]
fn public_certificate(record: &BindingRecord) -> Option<&str> {
    record
        .renewals
        .last()
        .map_or(&record.evidence, |r| &r.evidence)
        .openpgp_certificate
        .as_deref()
}

#[cfg(feature = "openpgp")]
fn certification_time(at: Timestamp) -> Result<std::time::SystemTime> {
    std::time::UNIX_EPOCH
        .checked_add(std::time::Duration::from_millis(at.as_millis()))
        .ok_or_else(|| Outcome::Malformed.into())
}

/// The public identity certificate accompanies only offers to a space that names its certifier.
pub(crate) fn certification(
    ctx: &Ctx<'_>,
    policy: &rtk_policy::TemplatePolicy,
) -> Result<Option<String>> {
    let Some(named) = policy.admission_certifier.as_deref() else {
        return Ok(None);
    };
    #[cfg(not(feature = "openpgp"))]
    {
        let _ = (ctx, named);
        Err(Outcome::CapabilityAbsent.into())
    }
    #[cfg(feature = "openpgp")]
    {
        if named.len() > 32768 {
            return Err(Outcome::Malformed.into());
        }
        let issuer = rtk_crypto::OpenPgpCert::from_armored(named)?;
        let at = certification_time(ctx.now)?;
        for (_, record, binding) in verified(ctx, ctx.principal()?)? {
            if binding.role() != rtk_proto::BindingRole::IdentityAttestation
                || binding.revoked_at().is_some()
                || ctx.now < binding.validity_start()
                || ctx.now >= binding.expiry()
            {
                continue;
            }
            if let Some(text) = public_certificate(&record)
                && text.len() <= 32768
                && rtk_crypto::OpenPgpCert::from_armored(text)?.certified_by(&issuer, at)
            {
                return Ok(Some(text.to_owned()));
            }
        }
        Err(Outcome::NotAdmitted.into())
    }
}

/// Check the candidate's certificate against the exact witnessed lookup used for this Add.
pub(crate) fn require_certification(
    policy: &rtk_policy::TemplatePolicy,
    certificate: Option<&str>,
    entry: &rtk_kt::KtEntry,
    at: Timestamp,
) -> Result<()> {
    let Some(named) = policy.admission_certifier.as_deref() else {
        return Ok(());
    };
    #[cfg(not(feature = "openpgp"))]
    {
        let _ = (named, certificate, entry, at);
        Err(Outcome::CapabilityAbsent.into())
    }
    #[cfg(feature = "openpgp")]
    {
        let Some(text) = certificate.filter(|s| s.len() <= 32768 && named.len() <= 32768) else {
            return Err(Outcome::NotAdmitted.into());
        };
        let issuer = rtk_crypto::OpenPgpCert::from_armored(named)?;
        let subject = rtk_crypto::OpenPgpCert::from_armored(text)?;
        let time = certification_time(at)?;
        if subject.certified_by(&issuer, time) {
            for attr in &entry.attributes {
                let rtk_kt::KtAttribute::AttestedKey {
                    key,
                    purpose: rtk_proto::BindingRole::IdentityAttestation,
                    ..
                } = attr
                else {
                    continue;
                };
                let KeyMaterial::OpenPgp {
                    primary,
                    fingerprint,
                } = key
                else {
                    continue;
                };
                if *primary != subject.fingerprint()
                    || subject
                        .signing_key_expiry(fingerprint)?
                        .is_some_and(|end| time >= end)
                {
                    continue;
                }
                let id = key.id()?;
                if entry.attributes.iter().any(|a|matches!(a,rtk_kt::KtAttribute::ExternalKeyRole(b) if b.key_fingerprint==id.0 && b.role==rtk_proto::BindingRole::IdentityAttestation.kt_name()
                    && b.valid_from<=at && b.expires_at.is_some_and(|end|at<end) && b.revoked_at.is_none() && b.compromised_since.is_none())){
                    rtk_env::log::note!(Info,rtk_env::log::Step::Admission,"named certifier signed the witnessed identity key",principal=entry.principal);
                    return Ok(());
                }
            }
        }
        rtk_env::log::note!(
            Refused,
            rtk_env::log::Step::Admission,
            "no current certification by the key named in space policy",
            principal = entry.principal
        );
        Err(Outcome::NotAdmitted.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rtk_crypto::{KeyClass, SeededRng, SigningKey};
    use rtk_identity::JournalPoint;

    const PRINCIPAL: PrincipalId = PrincipalId::from_bytes([7; 16]);

    fn owner() -> Owner<'static> {
        static SHIPPED: std::sync::LazyLock<rtk_proto::ObjectionWindows> =
            std::sync::LazyLock::new(Default::default);
        Owner {
            id: PRINCIPAL,
            windows: &SHIPPED,
        }
    }
    const HOUR: u64 = 3_600_000;

    fn at(ms: u64) -> Timestamp {
        Timestamp::from_millis(1_000_000 + ms)
    }

    fn point(ms: u64, position: u64) -> JournalPoint {
        JournalPoint {
            at: at(ms),
            position,
        }
    }

    fn controller(seed: u64) -> SigningKey {
        SigningKey::generate(&mut SeededRng::from_u64(seed), KeyClass::Controller)
    }

    fn set(version: u64, keys: &[&SigningKey]) -> ControllerSet {
        ControllerSet::new(
            version,
            keys.iter()
                .map(|key| KeyMaterial::Ed25519(key.verifying_key()))
                .collect(),
            1,
            keys.len().min(2) as u8,
        )
        .unwrap()
    }

    /// The stored record of `external`'s controller binding, valid for hours 0 to 48, authorized by
    /// `signers` under `set` where the journal holds it at `authorized`, with the controller
    /// direction of its attestation signed by `attester`; installed when it took effect.
    fn record(
        external: &SigningKey,
        set: &ControllerSet,
        signers: &[&SigningKey],
        attester: &SigningKey,
        authorized: JournalPoint,
    ) -> BindingRecord {
        record_until(external, set, signers, attester, authorized, 48 * HOUR)
    }

    /// As [`record`], valid until hour `until`.
    fn record_until(
        external: &SigningKey,
        set: &ControllerSet,
        signers: &[&SigningKey],
        attester: &SigningKey,
        authorized: JournalPoint,
        until: u64,
    ) -> BindingRecord {
        let key = KeyMaterial::ExternalEd25519(external.verifying_key());
        let authorization = SignedControllerStatement::sign_ed25519(
            rtk_proto::ControllerStatement {
                principal: PRINCIPAL,
                signed_at: at(0),
                body: ControllerStatementBody::RoleBinding(rtk_proto::RoleBinding {
                    role: rtk_proto::BindingRole::Controller,
                    key: key.clone(),
                    validity_start: at(0),
                    expiry: at(until),
                    status_sources: vec![],
                }),
            },
            signers,
        )
        .unwrap();
        let evidence = IdentityAttestation::sign_ed25519(
            PRINCIPAL,
            key,
            at(0),
            at(until),
            attester,
            external,
            None,
        )
        .unwrap()
        .evidence(None, None);
        BindingRecord {
            authorization,
            evidence,
            set: set.clone(),
            installed_at: authorized.at,
            kt_head_at: authorized.at,
            renewals: Vec::new(),
            revocations: Vec::new(),
            authorized: Some(authorized),
            granted: None,
        }
    }

    /// The bindings `records` hold that verify together, with the principal's journal held
    /// here (`journal`), in installation order.
    fn bindings(
        records: &[&BindingRecord],
        journal: &[rtk_identity::JournaledIdentity],
    ) -> Result<Vec<ExternalRoleBinding>> {
        let (records, histories) = ordered(
            (records.iter().enumerate())
                .map(|(index, record)| ([index as u8; 32], (*record).clone()))
                .collect(),
            journal,
        )?;
        Ok(verify_records(owner(), records, &histories, None)
            .into_iter()
            .map(|(_, _, binding)| binding)
            .collect())
    }

    /// The keys of the bindings `records` hold that verify together.
    fn verifying(records: &[&BindingRecord]) -> Vec<KeyMaterial> {
        bindings(records, &[])
            .unwrap()
            .iter()
            .map(|binding| binding.key().clone())
            .collect()
    }

    /// `record` with a revocation the journal holds at `revoked`.
    fn revoked(record: &BindingRecord, revoked: JournalPoint) -> BindingRecord {
        compromised_since(record, revoked, None)
    }

    /// `record` with a revocation the journal holds at `revoked`, declaring its key compromised
    /// since `since`.
    fn compromised_since(
        record: &BindingRecord,
        revoked: JournalPoint,
        since: Option<Timestamp>,
    ) -> BindingRecord {
        let binding = grant(owner(), record, record.authorized.unwrap(), &[], None).unwrap();
        let statement = binding.revocation_statement(since).unwrap();
        let mut record = record.clone();
        record.revocations.push(RevocationRecord {
            proof: BindingRevocationProof::Controllers {
                statement: statement.clone(),
                signatures: Vec::new(),
            },
            statement,
            at: revoked.at,
            position: Some(revoked.position),
        });
        record
    }

    #[test]
    fn a_binding_granted_later_authorizes_no_earlier_record() {
        let (working, offline) = (controller(1), controller(2));
        let (external, target) = (controller(3), controller(4));
        let natives = set(1, &[&working, &offline]);
        let with_external = ControllerSet::new(
            2,
            vec![
                KeyMaterial::Ed25519(working.verifying_key()),
                KeyMaterial::Ed25519(offline.verifying_key()),
                KeyMaterial::ExternalEd25519(external.verifying_key()),
            ],
            1,
            2,
        )
        .unwrap();
        let external_key = KeyMaterial::ExternalEd25519(external.verifying_key());
        let target_key = KeyMaterial::ExternalEd25519(target.verifying_key());
        // The native keys grant the external key its binding at hour 20, though its signed
        // validity starts at hour 0; a record says the working key and the external key
        // authorized the target's binding at hour 10, before that grant.
        let grant = record(
            &external,
            &natives,
            &[&working, &offline],
            &working,
            point(20 * HOUR, 3),
        );
        let early = record(
            &target,
            &with_external,
            &[&working, &external],
            &working,
            point(10 * HOUR, 2),
        );
        assert_eq!(verifying(&[&early]), Vec::<KeyMaterial>::new());
        assert_eq!(verifying(&[&early, &grant]), vec![external_key.clone()]);
        assert_eq!(verifying(&[&grant, &early]), vec![external_key.clone()]);
        // Authorized after the grant, in either order of the records, both stand.
        let late = record(
            &target,
            &with_external,
            &[&working, &external],
            &working,
            point(30 * HOUR, 4),
        );
        for records in [[&late, &grant], [&grant, &late]] {
            assert_eq!(
                verifying(&records),
                vec![external_key.clone(), target_key.clone()]
            );
        }
        // Nor does a grant reach the statement that makes it.
        let same = record(
            &target,
            &with_external,
            &[&working, &external],
            &working,
            point(20 * HOUR, 3),
        );
        assert_eq!(verifying(&[&same, &grant]), vec![external_key]);
    }

    #[test]
    fn a_controller_revoked_in_the_same_instant_keeps_what_it_authorized_before() {
        let (working, offline) = (controller(1), controller(2));
        let (external, target) = (controller(3), controller(4));
        let natives = set(1, &[&working, &offline]);
        let with_external = ControllerSet::new(
            2,
            vec![
                KeyMaterial::Ed25519(working.verifying_key()),
                KeyMaterial::Ed25519(offline.verifying_key()),
                KeyMaterial::ExternalEd25519(external.verifying_key()),
            ],
            1,
            2,
        )
        .unwrap();
        let external_key = KeyMaterial::ExternalEd25519(external.verifying_key());
        let target_key = KeyMaterial::ExternalEd25519(target.verifying_key());
        let grant = record(
            &external,
            &natives,
            &[&working, &offline],
            &working,
            point(10, 1),
        );
        // The working key and the external key authorize the target's binding at position 5,
        // all in one millisecond with the external key's revocation.
        let target_record = record(
            &target,
            &with_external,
            &[&working, &external],
            &working,
            point(20, 5),
        );
        let after = revoked(&grant, point(20, 6));
        assert_eq!(
            verifying(&[&after, &target_record]),
            vec![external_key.clone(), target_key]
        );
        let before = revoked(&grant, point(20, 4));
        assert_eq!(verifying(&[&before, &target_record]), vec![external_key]);
    }

    /// A renewal of `external`'s binding to hour `until`, authorized by `signers` under `set` where
    /// the journal holds it at `authorized`, with the controller direction of its attestation
    /// signed by `attester`.
    fn renewal(
        external: &SigningKey,
        set: &ControllerSet,
        signers: &[&SigningKey],
        attester: &SigningKey,
        authorized: JournalPoint,
        until: u64,
    ) -> Renewal {
        let key = KeyMaterial::ExternalEd25519(external.verifying_key());
        let authorization = SignedControllerStatement::sign_ed25519(
            rtk_proto::ControllerStatement {
                principal: PRINCIPAL,
                signed_at: authorized.at,
                body: ControllerStatementBody::RoleBinding(rtk_proto::RoleBinding {
                    role: rtk_proto::BindingRole::Controller,
                    key: key.clone(),
                    validity_start: at(0),
                    expiry: at(until),
                    status_sources: vec![],
                }),
            },
            signers,
        )
        .unwrap();
        let evidence = IdentityAttestation::sign_ed25519(
            PRINCIPAL,
            key,
            at(0),
            at(until),
            attester,
            external,
            None,
        )
        .unwrap()
        .evidence(None, None);
        Renewal {
            authorization,
            evidence,
            set: set.clone(),
            at: authorized.at,
            kt_head_at: authorized.at,
            authorized: Some(authorized),
            granted: None,
        }
    }

    /// The native keys `working` and `offline` and the external keys `external` in one set
    /// whose change threshold is two.
    fn with_external(
        version: u64,
        working: &SigningKey,
        offline: &SigningKey,
        external: &[&SigningKey],
    ) -> ControllerSet {
        ControllerSet::new(
            version,
            [working, offline]
                .iter()
                .map(|key| KeyMaterial::Ed25519(key.verifying_key()))
                .chain(
                    external
                        .iter()
                        .map(|key| KeyMaterial::ExternalEd25519(key.verifying_key())),
                )
                .collect(),
            1,
            2,
        )
        .unwrap()
    }

    #[test]
    fn a_renewal_never_holds_back_the_grant_it_renews() {
        let (working, offline) = (controller(1), controller(2));
        let (first, second) = (controller(3), controller(4));
        let natives = set(1, &[&working, &offline]);
        // The native keys grant the first key at hour 1; the working key and the first grant
        // the second at hour 2; the working key and the second renew the first at hour 3, to
        // hour 96. The first's grant authorizes the second before its renewal needs it.
        let first_grant = record(
            &first,
            &natives,
            &[&working, &offline],
            &working,
            point(HOUR, 1),
        );
        let second_grant = record(
            &second,
            &with_external(2, &working, &offline, &[&first]),
            &[&working, &first],
            &working,
            point(2 * HOUR, 2),
        );
        let mut renewed = first_grant.clone();
        renewed.renewals.push(renewal(
            &first,
            &with_external(3, &working, &offline, &[&first, &second]),
            &[&working, &second],
            &working,
            point(3 * HOUR, 3),
            96 * HOUR,
        ));
        for records in [[&renewed, &second_grant], [&second_grant, &renewed]] {
            let held = bindings(&records, &[]).unwrap();
            let expiry = |key: &SigningKey| {
                held.iter()
                    .find(|binding| {
                        binding.key() == &KeyMaterial::ExternalEd25519(key.verifying_key())
                    })
                    .map(|binding| binding.expiry())
            };
            assert_eq!(expiry(&first), Some(at(96 * HOUR)));
            assert_eq!(expiry(&second), Some(at(48 * HOUR)));
        }
        // Two keys that only authorize each other's binding are never granted, in either order.
        let both = with_external(2, &working, &offline, &[&first, &second]);
        let one = record(&first, &both, &[&second], &working, point(HOUR, 1));
        let other = record(&second, &both, &[&first], &working, point(2 * HOUR, 2));
        for records in [[&one, &other], [&other, &one]] {
            assert_eq!(bindings(&records, &[]).unwrap(), Vec::new());
        }
    }

    #[test]
    fn a_record_stored_before_journal_points_were_kept_is_decided_where_the_journal_holds_it() {
        use rtk_identity::{IdentityEvent, IdentityRecord, JournaledIdentity};
        let (working, offline) = (controller(1), controller(2));
        let (external, target) = (controller(3), controller(4));
        let natives = set(1, &[&working, &offline]);
        let grant = record(
            &external,
            &natives,
            &[&working, &offline],
            &working,
            point(10, 1),
        );
        // The working key and the external key authorize the target's binding at position 5,
        // in the millisecond the external key's binding is revoked.
        let target_record = record(
            &target,
            &with_external(2, &working, &offline, &[&external]),
            &[&working, &external],
            &working,
            point(20, 5),
        );
        // Stored without its journal points, as before they were kept.
        let legacy = |record: &BindingRecord| {
            let mut record = record.clone();
            record.authorized = None;
            record.granted = None;
            for revocation in &mut record.revocations {
                revocation.position = None;
            }
            record
        };
        let entry = |position, ms, event| JournaledIdentity {
            position,
            sequenced_at: at(ms),
            event,
        };
        for (revoked_at, kept) in [(6, true), (4, false)] {
            let revoked_grant = revoked(&grant, point(20, revoked_at));
            let revocation = &revoked_grant.revocations[0];
            let journal = [
                entry(1, 10, IdentityEvent::Statement(grant.authorization.clone())),
                entry(
                    revoked_at,
                    20,
                    IdentityEvent::Record(IdentityRecord::BindingRevocation {
                        proof: revocation.proof.clone(),
                        revocation: revocation.statement.clone(),
                    }),
                ),
                entry(
                    5,
                    20,
                    IdentityEvent::Statement(target_record.authorization.clone()),
                ),
            ];
            let records = [&legacy(&revoked_grant), &legacy(&target_record)];
            let held: Vec<_> = (bindings(&records, &journal).unwrap().iter())
                .map(|binding| (binding.key().clone(), binding.revocation()))
                .collect();
            let mut expected = vec![(
                KeyMaterial::ExternalEd25519(external.verifying_key()),
                Some(point(20, revoked_at)),
            )];
            if kept {
                expected.push((KeyMaterial::ExternalEd25519(target.verifying_key()), None));
            }
            assert_eq!(held, expected);
            // Without the journal entries, its steps cannot be ordered: refused, never decided
            // anywhere else.
            for held in [&journal[..1], &journal[..2]] {
                assert_eq!(
                    rtk_types::HasOutcome::outcome(&bindings(&records, held).unwrap_err()),
                    Outcome::PolicyInputStale
                );
            }
        }
        // It reads back unchanged.
        let older = legacy(&revoked(&grant, point(20, 6)));
        let stored = crate::store::encode(&older).unwrap();
        assert_eq!(
            crate::store::decode::<BindingRecord>(&stored).unwrap(),
            older
        );
        assert_ne!(
            crate::store::encode(&revoked(&grant, point(20, 6))).unwrap(),
            stored
        );
    }

    #[test]
    fn a_step_a_compromised_key_signed_counts_for_nothing() {
        let (working, offline) = (controller(1), controller(2));
        let (external, target, renewed) = (controller(3), controller(4), controller(5));
        let natives = set(1, &[&working, &offline]);
        let with_e = with_external(2, &working, &offline, &[&external]);
        let key = |key: &SigningKey| KeyMaterial::ExternalEd25519(key.verifying_key());
        // The native keys grant E at hour 1, and R to hour 100. At hour 2 the working key and E
        // grant T; the native keys grant T2, whose attestation's controller direction E signs;
        // the working key and E renew R to hour 200. Each outlives a one-key window from hour 2.
        // At hour 3 the native keys revoke E's binding.
        let e = record(
            &external,
            &natives,
            &[&working, &offline],
            &working,
            point(HOUR, 1),
        );
        let t = record_until(
            &target,
            &with_e,
            &[&working, &external],
            &working,
            point(2 * HOUR, 3),
            30 * 24 * HOUR,
        );
        let t2 = record_until(
            &controller(6),
            &with_e,
            &[&working, &offline],
            &external,
            point(2 * HOUR, 4),
            30 * 24 * HOUR,
        );
        let mut r = record_until(
            &renewed,
            &natives,
            &[&working, &offline],
            &working,
            point(HOUR, 2),
            100 * HOUR,
        );
        r.renewals.push(renewal(
            &renewed,
            &with_e,
            &[&working, &external],
            &working,
            point(2 * HOUR, 5),
            200 * HOUR,
        ));
        let expiry_of = |held: &[ExternalRoleBinding], bound: &SigningKey| {
            (held.iter())
                .find(|binding| binding.key() == &key(bound))
                .map(ExternalRoleBinding::expiry)
        };
        // Revoked as compromised since hour 1.5, every one of those steps is suspect: T and T2
        // are never granted, now or after a window, and R keeps its expiry. Revoked as
        // compromised since hour 2.5, or with no compromise, they all stand.
        for (since, stands) in [
            (Some(at(HOUR + HOUR / 2)), false),
            (Some(at(2 * HOUR + HOUR / 2)), true),
            (None, true),
        ] {
            let e = compromised_since(&e, point(3 * HOUR, 6), since);
            for records in [[&e, &t, &t2, &r], [&r, &t2, &t, &e]] {
                let held = bindings(&records, &[]).unwrap();
                let granted = |bound| expiry_of(&held, bound).is_some();
                assert!(granted(&external));
                assert_eq!(
                    (granted(&target), granted(&controller(6))),
                    (stands, stands)
                );
                let renewed_to = if stands { 200 * HOUR } else { 100 * HOUR };
                assert_eq!(expiry_of(&held, &renewed), Some(at(renewed_to)));
            }
        }
    }
}
