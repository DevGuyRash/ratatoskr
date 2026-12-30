//! Retire the old log and open exactly one destination (PRD §§7.7, 18.4, 19).
//! The irreversible boundary is the existing E1 transfer of the old writer.
//! Everything required after it is in the same primary commit.
use super::*;
use crate::wire::RosterEntry;
use rtk_store::PrimaryStore;

pub(crate) fn cut_key() -> DedupKey {
    state_key("succession.cut", &[])
}

pub(crate) fn origin_key() -> DedupKey {
    state_key("succession.source", &[])
}

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Cut {
    pub(super) selection: rtk_delivery::VoterSelection,
    opening: Signed<fresh::Opening>,
    inspection: [u8; 32],
    evidence: JournalHead,
    pub plan: fresh::Plan,
    pub devices: Devices,
    pub first: RosterEntry,
    header: SpacePolicy,
}

impl Cut {
    pub(super) async fn retire<T: SequencedTxn>(
        &self,
        tx: &mut T,
        home: &VerifyingKey,
        at: Timestamp,
    ) -> BrokerResult<()> {
        self.opening.statement.check_home(home, at)?;
        let mut saved = self.clone();
        for (name, slice) in &mut saved.header.budgets {
            *slice = crate::budget::remaining(tx, name, slice).await?;
        }
        tx.put(StateTable::Registers, cut_key(), encode(&saved)?)
            .await?;
        Ok(())
    }

    pub(super) fn matches(
        &self,
        proposal: &Proposal,
        source: &Source,
        decision: &Appointment,
    ) -> BrokerResult<()> {
        if self.plan.statement != decision.statement
            || self.inspection
                != proposal
                    .statement(&source.policy, &source.devices)?
                    .anchor
                    .hash
            || self.opening.statement.agreement != self.plan.agreement_id()?
        {
            return Err(fenced());
        }
        Ok(())
    }
}

pub(super) async fn held<P: PrimaryStore>(
    primary: &P,
    space: SpaceId,
) -> BrokerResult<Option<Cut>> {
    primary
        .read_register(space, cut_key())
        .await?
        .map(|b| decode(&b))
        .transpose()
}

pub(crate) async fn open<P, J>(
    journals: &Journals<P, J>,
    keys: &crate::BrokerKeys,
    clock: &dyn rtk_env::Clock,
    audit: &mut crate::audit::AuditStore,
    blobs: &crate::blob::BlobStore,
    path: &std::path::Path,
    opening: Signed<fresh::Opening>,
) -> BrokerResult<Signed<fresh::Receipt>>
where
    P: JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let source = opening.statement.source;
    let key = keys.verifying_key();
    let leases = crate::Leases::single(keys.broker_id());
    let cut = if let Some(saved) = held(&journals.primary, source).await? {
        if saved.opening != opening {
            return Err(BrokerError::refused(Outcome::CasConflict));
        }
        saved
    } else {
        let accepted = fresh::accepted(path, &key, source)?.ok_or_else(denied)?;
        let certificate = &accepted.assembly.certificate;
        let (offer, policy, roster, signers) = inspect(
            journals,
            source,
            keys,
            clock.now(),
            audit,
            blobs,
            Some(certificate),
        )
        .await?;
        if offer.proposal != certificate.offer.statement.proposal
            || offer.epoch != certificate.offer.statement.epoch
        {
            return Err(fenced());
        }
        let inspection = offer.proposal.statement(&policy, &roster)?.anchor.hash;
        let (plan, decision, devices, header, opening) = journals
            .compute()
            .submit(move || -> BrokerResult<_> {
                let plan = accepted
                    .assembly
                    .certificate
                    .verify(&policy, &roster, &signers)?;
                if plan != accepted.plan || plan.agreement_id()? != opening.statement.agreement {
                    return Err(denied());
                }
                plan.verify_agreements(&roster, &accepted.assembly.agreements, accepted.at)?;
                let mut devices = Devices::new();
                for agreement in accepted.assembly.agreements {
                    let id = agreement.statement.device;
                    devices.insert(id, *roster.get(&id).ok_or_else(denied)?);
                }
                let (organizer, signer) =
                    devices.get(&opening.statement.device).ok_or_else(denied)?;
                opening.verify(signer)?;
                if *organizer != plan.organizer {
                    return Err(denied());
                }
                let decision = Appointment {
                    statement: plan.statement.clone(),
                    votes: accepted
                        .assembly
                        .certificate
                        .ballots
                        .into_iter()
                        .map(|b| b.vote)
                        .collect(),
                    continuity: None,
                };
                let header = plan.initial_header(&policy, &policy.budgets)?;
                Ok((plan, decision, devices, header, opening))
            })?
            .await??;
        let destination = plan.destination;
        let scope = Scope::Space(destination);
        if journals.authority.head(scope).await?.position != 0
            || journals.evidence.head(scope).await?.position != 0
            || journals
                .primary
                .read_register(destination, space_state_key())
                .await?
                .is_some()
            || journals
                .primary
                .read_register(destination, origin_key())
                .await?
                .is_some()
        {
            return Err(BrokerError::refused(Outcome::CasConflict));
        }
        let mut members: Roster = decode(
            &journals
                .primary
                .read_register(source, crate::space::roster_key())
                .await?
                .ok_or_else(fenced)?,
        )?;
        let mut first = members
            .members
            .remove(&opening.statement.device)
            .ok_or_else(denied)?;
        first.joined_at = Seq(0);
        first.consent = None;
        first.journal_admission = None;
        let cut = Cut {
            selection: offer.proposal.selection.clone(),
            opening,
            inspection,
            evidence: offer.proposal.evidence,
            plan,
            devices,
            first,
            header,
        };
        // No writer can slip between the final comparison and retirement.
        // install checks the exact inspected state again under the fence.
        install(
            journals,
            &leases,
            key,
            &decision,
            false,
            audit,
            blobs,
            clock,
            Some(&cut),
        )
        .await?;
        held(&journals.primary, source).await?.ok_or_else(fenced)?
    };
    let (destination, archive) = start(journals, &leases, keys, None, clock, audit, blobs).await?;
    if destination != Some(cut.plan.destination)
        || archive.is_none_or(|a| a.space != source || a.through != cut.plan.statement.anchor.seq)
    {
        return Err(fenced());
    }
    let at = files(journals, source)
        .await?
        .decided_at
        .ok_or_else(fenced)?;
    let signing = keys.signing().clone();
    Ok(journals
        .compute()
        .submit(move || {
            let receipt = fresh::Receipt {
                remaining: cut.header.budgets,
                opening: cut.opening,
                destination: cut.plan.destination,
                generation: cut.plan.statement.generation,
                at,
                installed: Signed::sign(
                    Installed(cut.plan.statement, at, signing.verifying_key()),
                    &signing,
                )?,
            };
            Signed::sign(receipt, &signing)
        })?
        .await??)
}

/// Replay only missing steps. A completed destination may have advanced its
/// lease, changed its policy, admitted other members or removed the organizer.
pub(super) async fn finish<P, J>(
    journals: &Journals<P, J>,
    keys: &crate::BrokerKeys,
    cut: &Cut,
) -> BrokerResult<()>
where
    P: JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let plan = &cut.plan;
    let source = plan.statement.space;
    let dest = plan.destination;
    let scope = Scope::Space(dest);
    let current: Appointment = decode(
        &journals
            .authority_state(Scope::Space(source), current_key())
            .await?
            .ok_or_else(fenced)?,
    )?;
    let lease = current.lease();
    if current.statement != plan.statement
        || lease.holder != keys.broker_id()
        || journals
            .primary
            .read_register(source, pending_transfer())
            .await?
            .is_some()
    {
        return Err(fenced());
    }
    let id = encode(&plan.agreement_id()?)?;
    if let Some(existing) = journals.primary.read_register(dest, origin_key()).await? {
        if existing != id
            || files(journals, dest).await?.devices != cut.devices
            || journals
                .authority_state(scope, policy_key())
                .await?
                .is_none()
            || journals
                .primary
                .read_register(dest, crate::space::roster_key())
                .await?
                .is_none()
        {
            return Err(fenced());
        }
        return check_projection(&journals.primary, dest, keys).await;
    }
    journals.primary.ensure_space(dest).await?;
    journals
        .primary
        .advance_generation(dest, lease.generation, lease.holder)
        .await?;
    journals
        .authority
        .advance_generation(scope, lease.generation, lease.holder)
        .await?;
    journals
        .evidence
        .advance_generation(scope, lease.generation, lease.holder)
        .await?;
    rtk_env::failpoint!("succession.fresh_fence").map_err(|_| fenced())?;
    let policy = encode(&cut.header)?;
    match journals.authority_state(scope, policy_key()).await? {
        Some(saved) if saved != policy => return Err(fenced()),
        Some(_) => {}
        None => {
            let event = AuthorityEvent::PolicyGeneration {
                space: dest,
                generation: Generation(1),
                policy,
            };
            // The old policy is frozen. Publish its retention envelope in
            // generation one, including on a restart during the switch.
            let retention = journals
                .authority_state(Scope::Space(source), crate::retention_policy::key())
                .await?
                .map(|bytes| decode::<(Generation, rtk_types::RetentionClass)>(&bytes))
                .transpose()?
                .map(|(_, class)| class);
            journals
                .commit_authority_data(
                    lease,
                    &event,
                    event.dedup_key()?,
                    crate::journal::AuthorityData {
                        retention,
                        ..Default::default()
                    },
                    |tx| {
                        Box::pin(async move {
                            tx.require_e1().await?;
                            if tx.head().position != 0 {
                                return Err(rtk_store::StoreError::Fenced);
                            }
                            Ok(())
                        })
                    },
                )
                .await?;
        }
    }
    rtk_env::failpoint!("succession.fresh_policy").map_err(|_| fenced())?;
    let mut tx = journals.primary.sequenced(dest, lease).await?;
    tx.require_e1().await?;
    if tx
        .get(StateTable::Registers, crate::space::roster_key())
        .await?
        .is_some()
    {
        return Err(fenced());
    }
    let state = SpaceState {
        roster_version: 1,
        policy_generation: Generation(1),
        ..Default::default()
    };
    let roster = Roster {
        epoch: 0,
        members: BTreeMap::from([(cut.opening.statement.device, cut.first.clone())]),
        departed: BTreeMap::new(),
    };
    let history = History {
        current: Some(keys.verifying_key()),
        devices: cut.devices.clone(),
        ..Default::default()
    };
    let issuer = cut.opening.statement.device;
    let mut remaining = cut.devices.clone();
    remaining.remove(&issuer);
    for (key, bytes) in [
        (admissions_key(), encode(&Admissions { issuer, remaining })?),
        (origin_key(), id),
        (history_key(), encode(&history)?),
        (projection_key(), encode(&keys.projection_id(dest)?)?),
        (
            rtk_store::designated_broker(),
            lease.holder.as_bytes().to_vec(),
        ),
        (
            crate::blob::inventory_key(),
            encode(&crate::blob::Inventory::new())?,
        ),
        (crate::space::roster_key(), encode(&roster)?),
        (space_state_key(), encode(&state)?),
        (
            crate::retention_policy::deadline_key(),
            encode(&Option::<Timestamp>::None)?,
        ),
    ] {
        tx.put(StateTable::Registers, key, bytes).await?;
    }
    tx.commit().await?;
    rtk_env::failpoint!("succession.fresh_roster").map_err(|_| fenced())?;
    Ok(())
}

/// One-use authority for the approved Add operations. Removal never
/// replenishes this register. Its updates commit with the epoch and roster.
#[derive(Serialize, Deserialize)]
struct Admissions {
    issuer: DeviceId,
    remaining: Devices,
}

fn admissions_key() -> DedupKey {
    state_key("succession.admissions", &[])
}

pub(crate) async fn admit<T: SequencedTxn>(
    tx: &mut T,
    device: DeviceId,
    commit: &crate::wire::MembershipCommit,
) -> BrokerResult<bool> {
    let Some(bytes) = tx.get(StateTable::Registers, admissions_key()).await? else {
        return Ok(false);
    };
    let mut waiting: Admissions = decode(&bytes)?;
    let [cert] = commit.adds.as_slice() else {
        return Err(denied());
    };
    let candidate = &cert.statement;
    if !commit.removes.is_empty()
        || commit.rotation.is_some()
        || device != waiting.issuer
        || commit.consents.len() != 1
        || commit.permissions.len() != 1
        || waiting.remaining.remove(&candidate.device)
            != Some((candidate.principal, candidate.device_key))
    {
        return Err(BrokerError::refused(Outcome::NotAdmitted));
    }
    // The ordinary commit path verifies the consent, KeyPackage reference,
    // journal permission, membership lock, removals and MLS epoch before
    // this transaction can commit.
    tx.put(StateTable::Registers, admissions_key(), encode(&waiting)?)
        .await?;
    Ok(true)
}

/// PRD §§10.2–10.3, 18.4. The archive actor cannot settle work.
/// Only a positive observation by its original executor
/// with continuing reconciliation rights can append a resolution here.
pub(crate) async fn settle<P, J>(
    shared: &std::sync::Arc<crate::context::Shared<P, J>>,
    caller: &crate::context::Caller,
    signed: Signed<fresh::Settlement>,
) -> BrokerResult<Signed<rtk_proto::ReconciliationCommit>>
where
    P: JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let request = signed.verify(&caller.key)?;
    let space = request.source;
    let dest = request.destination;
    let record = request.record.verify(&caller.key)?;
    let journals = &shared.journals;
    if shared.appointed != Some(dest)
        || journals.mode() != ServingMode::Serving
        || record.reconciler != caller.device
        || record.resolution != rtk_proto::Resolution::ConfirmedDone
        || record.next_attempt_epoch.is_some()
        || record.ceremony.is_some()
    {
        return Err(denied());
    }
    crate::session::member_of(shared, caller, dest).await?;
    check_removal(journals, caller.principal, caller.device).await?;
    let cut = held(&journals.primary, space).await?.ok_or_else(fenced)?;
    if cut.plan.destination != dest
        || cut.plan.statement.new_broker != shared.broker_id()
        || request.agreement != cut.plan.agreement_id()?
        || cut.devices.get(&caller.device) != Some(&(caller.principal, caller.key))
        || journals.is_revoked(caller.principal, caller.device).await?
    {
        return Err(denied());
    }
    for id in [space, dest] {
        let bytes = journals
            .authority_state(Scope::Space(id), policy_key())
            .await?
            .ok_or_else(fenced)?;
        let policy: SpacePolicy = decode(&bytes)?;
        if !crate::policy::holds(
            &policy.rights_at(caller.principal, shared.now()),
            crate::policy::rights::RECONCILE,
        ) {
            return Err(denied());
        }
    }
    let original = fresh::original_work(&journals.evidence, cut.evidence, &cut.plan).await?;
    let attempt = original
        .attempts
        .iter()
        .rev()
        .find(|a| a.request == record.request_id)
        .ok_or_else(denied)?;
    if attempt.digest != request.attempt_digest
        || attempt.effect != record.effect_id
        || attempt.attempt != record.attempt_id
        || attempt.executor != caller.device
        || attempt.class != rtk_types::EffectClass::E2
        || attempt.resolution.is_some()
        || attempt
            .recorded
            .is_some_and(|s| s != rtk_proto::OutcomeStatus::Unknown)
    {
        return Err(denied());
    }
    let lease = SequencerLease::new(cut.plan.statement.generation, shared.broker_id());
    let event = rtk_proto::EvidenceEvent::Reconciliation(request.record.clone());
    let decision = record.clone();
    let clock = shared.clock.clone();
    journals
        .admit_reconciler(space, lease, caller.device, caller.key)
        .await?;
    let outcome = journals
        .commit_evidence(space, lease, &event, move |tx| {
            Box::pin(async move {
                tx.require_e1().await?;
                if tx
                    .get_sequenced(StateTable::Registers, cut_key())
                    .await?
                    .is_none()
                {
                    return Err(rtk_store::StoreError::Fenced);
                }
                crate::journal::check_reconciliation(tx, &decision, clock.now()).await
            })
        })
        .await?;
    if let rtk_store::AppendOutcome::Deduplicated(entry) = outcome
        && entry.body() != event.to_body()?.as_slice()
    {
        return Err(fenced());
    }
    rtk_env::failpoint!("succession.settlement_applied").map_err(|_| fenced())?;
    let commit = rtk_proto::ReconciliationCommit {
        space,
        event: event.dedup_key()?,
    };
    let keys = shared.keys.clone();
    Ok(journals
        .compute()
        .submit(move || Signed::sign(commit, keys.signing()))?
        .await??)
}

/// Earlier resolutions can also be replayed after retirement.
pub(crate) fn is_settlement(bytes: &[u8], generation: Generation) -> rtk_store::StoreResult<bool> {
    let cut: Cut = rtk_codec::from_slice(bytes).map_err(crate::journal::store_invalid)?;
    Ok(cut.plan.statement.generation == generation)
}
