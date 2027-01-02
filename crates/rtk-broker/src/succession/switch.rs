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
    /// The lease, where it isn't the one that the plan names: the server had changed its key
    /// before it opened the group, or the live group moved on since. The
    /// original retirement, checkpoint, electorate and agreement never change.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    maintenance: Option<SequencerLease>,
    pub(super) selection: rtk_delivery::VoterSelection,
    opening: Signed<fresh::Opening>,
    inspection: [u8; 32],
    evidence: JournalHead,
    pub plan: fresh::Plan,
    pub devices: Devices,
    pub first: RosterEntry,
    header: SpacePolicy,
    /// The key of the partner's home that vouches for an organizer of another org. It counts while
    /// the old log is retired. The cut then stands by itself.
    #[serde(skip)]
    vouching: Option<VerifyingKey>,
}

impl Cut {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn rebuilt(
        selection: rtk_delivery::VoterSelection,
        opening: Signed<fresh::Opening>,
        inspection: [u8; 32],
        evidence: JournalHead,
        plan: fresh::Plan,
        devices: Devices,
        first: RosterEntry,
        header: SpacePolicy,
        maintenance: Option<SequencerLease>,
    ) -> Self {
        Self {
            maintenance,
            selection,
            opening,
            inspection,
            evidence,
            plan,
            devices,
            first,
            header,
            vouching: None,
        }
    }

    pub(super) fn opened_by(&self, opening: &Signed<fresh::Opening>) -> bool {
        self.opening == *opening
    }

    pub(super) fn lease(&self) -> SequencerLease {
        self.maintenance.unwrap_or_else(|| {
            SequencerLease::new(
                self.plan.statement.generation,
                self.plan.statement.new_broker,
            )
        })
    }

    /// What the server tells the members of the group that they opened with the appointment.
    pub(super) fn receipt(
        self,
        installed: Installed,
        signing: &rtk_crypto::SigningKey,
    ) -> BrokerResult<Signed<fresh::Receipt>> {
        let receipt = fresh::Receipt {
            remaining: self.header.budgets,
            opening: self.opening,
            destination: self.plan.destination,
            generation: self.plan.statement.generation,
            at: installed.1,
            installed: Signed::sign(installed, signing)?,
        };
        Ok(Signed::sign(receipt, signing)?)
    }

    /// Whether the group that goes on from the archive has its first records.
    pub(super) async fn opened<P: PrimaryStore>(&self, primary: &P) -> BrokerResult<bool> {
        Ok(primary
            .read_register(self.plan.destination, origin_key())
            .await?
            .is_some())
    }

    /// Hold the archive under the present key of `keys`' server. Whether that changed anything.
    pub(super) async fn renew<T: ApplyTxn>(
        &mut self,
        tx: &mut T,
        keys: &crate::BrokerKeys,
    ) -> BrokerResult<bool> {
        let lease = self.lease();
        if lease.holder == keys.broker_id() {
            return Ok(false);
        }
        if !keys.is_own_id(&lease.holder) {
            return Err(fenced());
        }
        self.maintenance = Some(SequencerLease::new(
            lease.generation.next().ok_or_else(fenced)?,
            keys.broker_id(),
        ));
        tx.put_sequenced(StateTable::Registers, cut_key(), encode(self)?)
            .await?;
        Ok(true)
    }

    pub(super) async fn verify_origin<P: PrimaryStore>(
        &self,
        primary: &P,
        dest: SpaceId,
    ) -> BrokerResult<()> {
        if dest != self.plan.destination
            || primary.read_register(dest, origin_key()).await?
                != Some(encode(&self.plan.agreement_id()?)?)
        {
            return Err(fenced());
        }
        Ok(())
    }

    pub(super) async fn retire<T: SequencedTxn>(
        &self,
        tx: &mut T,
        home: &VerifyingKey,
        at: Timestamp,
    ) -> BrokerResult<()> {
        self.opening
            .statement
            .check_home(self.vouching.as_ref().unwrap_or(home), at)?;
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

/// A partner's home server, by its present key, and the orgs whose people it vouches for.
pub(crate) type PartnerHome = (VerifyingKey, BTreeSet<rtk_types::OrgId>);

/// The partner whose home signed for the organizer in `opening`, and lists the device under an org
/// that this partner speaks for. The members check the same against their own lists.
pub(super) fn vouching(opening: &fresh::Opening, partners: &[PartnerHome]) -> Option<VerifyingKey> {
    let listed = opening.home.statement.directory.as_ref()?;
    partners
        .iter()
        .find(|(key, orgs)| {
            orgs.contains(&listed.org)
                && listed.certificate.device == opening.device
                && opening.home.verify(key).is_ok()
        })
        .map(|(key, _)| *key)
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn open<P, J>(
    journals: &Journals<P, J>,
    keys: &crate::BrokerKeys,
    clock: &dyn rtk_env::Clock,
    audit: &mut crate::audit::AuditStore,
    files: &Files<'_>,
    path: &std::path::Path,
    partners: &[PartnerHome],
    opening: Signed<fresh::Opening>,
) -> BrokerResult<Signed<fresh::Receipt>>
where
    P: JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let source = opening.statement.source;
    let leases = crate::Leases::single(keys.broker_id());
    let cut = if let Some(saved) = held(&journals.primary, source).await? {
        if saved.opening != opening {
            return Err(BrokerError::refused(Outcome::CasConflict));
        }
        saved
    } else {
        let accepted = fresh::accepted(path, keys, source)?.ok_or_else(denied)?;
        let certificate = &accepted.assembly.certificate;
        let (offer, policy, roster, signers) = inspect(
            journals,
            source,
            keys,
            clock.now(),
            audit,
            files,
            Some(certificate),
        )
        .await?;
        if offer.proposal != certificate.offer.statement.proposal
            || offer.epoch != certificate.offer.statement.epoch
        {
            return Err(fenced());
        }
        let inspection = offer.proposal.statement(&policy, &roster)?.anchor.hash;
        let changes = keys.as_named(&accepted.plan.statement.new_broker)?.since;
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
                let devices = plan.participants(&roster, &accepted.assembly.agreements)?;
                let signer =
                    bound(&devices, plan.organizer, opening.statement.device).ok_or_else(denied)?;
                opening.verify(signer)?;
                let decision = Appointment {
                    changes,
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
        let place = members.slot(plan.organizer, opening.statement.device);
        let mut first = members.members.remove(&place).ok_or_else(denied)?;
        first.joined_at = Seq(0);
        first.consent = None;
        first.journal_admission = None;
        let vouching = vouching(&opening.statement, partners);
        let cut = Cut {
            maintenance: decision.own_lease(),
            selection: offer.proposal.selection.clone(),
            opening,
            inspection,
            evidence: offer.proposal.evidence,
            plan,
            devices,
            first,
            header,
            vouching,
        };
        // No writer can slip between the final comparison and retirement.
        // install checks the exact inspected state again under the fence.
        install(
            journals,
            &leases,
            keys,
            &decision,
            false,
            audit,
            files,
            clock,
            Some(&cut),
        )
        .await?;
        held(&journals.primary, source).await?.ok_or_else(fenced)?
    };
    let (appointed, archive) = start(journals, &leases, keys, None, clock, audit, files).await?;
    if !appointed.contains(&cut.plan.destination)
        || !archive
            .iter()
            .any(|a| a.space == source && a.through == cut.plan.statement.anchor.seq)
    {
        return Err(fenced());
    }
    // The members hold it against the key they voted for, which this server may have replaced.
    if let Some(kept) = own_keys::receipt(&journals.primary, source).await? {
        return Ok(kept);
    }
    let at = tenures(journals, source)
        .await?
        .decided_at
        .ok_or_else(fenced)?;
    let signing = keys.signing().clone();
    let installed = Installed::by(cut.plan.statement.clone(), at, keys)?;
    journals
        .compute()
        .submit(move || cut.receipt(installed, &signing))?
        .await?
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
        || !keys.is_own_id(&lease.holder)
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
            || !tenures(journals, dest)
                .await?
                .current
                .is_some_and(|key| keys.is_own(&key))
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
    let past = tenures(journals, source).await?.past;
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
        ..Roster::default()
    };
    let history = History {
        current: Some(keys.verifying_key()),
        // The audit database belongs to the deployment. Earlier signers
        // count in it, never as message signers of this new group.
        past,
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
    let waiting: Admissions = decode(&bytes)?;
    if waiting.remaining.is_empty() {
        return Ok(false);
    }
    let listed = |cert: &Signed<rtk_proto::DeviceCertificate>| {
        let named = &cert.statement;
        bound(&waiting.remaining, named.principal, named.device) == Some(&named.device_key)
    };
    // Somebody whom an administrator invited since then comes in as into any other group. An agreed
    // member who never enters holds up nobody else.
    if !commit.adds.iter().any(listed) {
        return Ok(false);
    }
    let [cert] = commit.adds.as_slice() else {
        return Err(denied());
    };
    if !commit.removes.is_empty()
        || commit.rotation.is_some()
        || device != waiting.issuer
        || commit.consents.len() != 1
        || commit.permissions.len() != 1
        || !listed(cert)
    {
        return Err(BrokerError::refused(Outcome::NotAdmitted));
    }
    // The ordinary commit path verifies the consent, KeyPackage reference,
    // journal permission, membership lock, removals and MLS epoch before
    // this transaction can commit.
    Ok(true)
}

/// Consume the opening permission and change the session keys in the same
/// transaction that applies the membership journal, including on replay.
/// The staging transaction is discarded before the journal is written.
pub(crate) async fn membership(
    tx: &mut impl ApplyTxn,
    change: &crate::membership::Change,
) -> rtk_store::StoreResult<()> {
    use crate::journal::{store_encode, store_invalid};
    use StateTable::Registers;
    let Some(bytes) = tx.get_sequenced(Registers, history_key()).await? else {
        return Ok(());
    };
    let mut history: History = rtk_codec::from_slice(&bytes).map_err(store_invalid)?;
    if history.current.is_none() {
        return Ok(());
    }
    let mut waiting: Option<Admissions> = tx
        .get_sequenced(Registers, admissions_key())
        .await?
        .map(|bytes| rtk_codec::from_slice(&bytes))
        .transpose()
        .map_err(store_invalid)?;
    for device in change.departed.keys() {
        history.devices.remove(device);
    }
    for (&slot, entry) in &change.members {
        let number = entry.certificate.statement.device;
        for held in waiting
            .iter_mut()
            .map(|waiting| &mut waiting.remaining)
            .chain([&mut history.devices])
        {
            if let Some(place) = place(held, entry.principal, number) {
                held.remove(&place);
            }
        }
        history.devices.insert(slot, (entry.principal, entry.key()));
    }
    if let Some(waiting) = waiting {
        tx.put_sequenced(Registers, admissions_key(), store_encode(&waiting)?)
            .await?;
    }
    tx.put_sequenced(Registers, history_key(), store_encode(&history)?)
        .await
}

/// The original home signs only the caller's directory entry. An appointment
/// never turns the replacement's local copy of that directory into a home.
pub(crate) fn listed<'a, P, J>(
    shared: &crate::context::Shared<P, J>,
    proof: Option<&'a Signed<fresh::HomeCheck>>,
    now: Timestamp,
) -> Option<&'a rtk_proto::endpoint_feeds::DirectoryDevice> {
    from_home(shared, proof?, now)?.listed(now)
}

/// What the home of somebody here said of their device, whenever that was: a home that signed it
/// is the one this server was appointed after, or a partner's for its own people.
fn from_home<'a, P, J>(
    shared: &crate::context::Shared<P, J>,
    proof: &'a Signed<fresh::HomeCheck>,
    now: Timestamp,
) -> Option<&'a fresh::HomeCheck> {
    if let Some(federation) = &shared.federation
        && let Some(entry) = &proof.statement.directory
        && federation.homes(entry.org).any(|peer| {
            federation
                .peer_key(peer)
                .is_some_and(|key| proof.verify(&key).is_ok())
        })
    {
        // A partner's home, for one of its own people.
        return Some(&proof.statement);
    }
    // By the last key that this server's stores show for it, or that it followed the home to since.
    let stored = shared
        .journals
        .former
        .newest(shared.audit.past.first()?.key);
    let known = |key| shared.partner_keys.with(|known| known.newest(key));
    let mut origin = known(stored);
    if proof.verify(&origin).is_err() && !proof.statement.key_changes.is_empty() {
        let news = crate::KeyNews::decode(&proof.statement.key_changes).ok()?;
        shared
            .partner_keys
            .follow_home(
                &news,
                &origin,
                &shared.home_log,
                now,
                shared.bounds.kt_max_staleness(),
            )
            .ok()?;
        origin = known(origin);
    }
    proof.verify(&origin).ok()
}

/// At an appointed server: take what the home of `certificate`'s device says of its principal's
/// probation (§13.3). However old it is, it counts: a probation begins with the enrollment and only
/// ever ends. What doesn't check out is left aside, and the strict limits stay.
pub(crate) fn hear_probation<P, J>(
    shared: &crate::context::Shared<P, J>,
    proof: &Signed<fresh::HomeCheck>,
    certificate: &rtk_proto::DeviceCertificate,
    org: rtk_types::OrgId,
    now: Timestamp,
) {
    let heard = from_home(shared, proof, now).and_then(|said| {
        let listed = said.directory.as_ref()?;
        let theirs = listed.org == org
            && listed.certificate.principal == certificate.principal
            && listed.certificate.device == certificate.device
            && said.device == certificate.device;
        said.probationary
            .filter(|_| theirs)
            .map(|word| (said.at, word))
    });
    let Some((at, probationary)) = heard else {
        rtk_env::log::note!(
            Refused,
            rtk_env::log::Step::Session,
            "a device showed no word of its home about its probation that counts here",
            principal = certificate.principal,
            device = certificate.device
        );
        return;
    };
    let mut words = shared
        .home_words
        .lock()
        .unwrap_or_else(|held| held.into_inner());
    let held = words
        .entry((org, certificate.principal))
        .or_insert((at, probationary));
    if held.0 < at {
        *held = (at, probationary);
    }
}

/// PRD §§10.2–10.3, 18.4. The archive actor cannot settle work.
/// Require an executor’s positive E2 observation or a separate signed decision.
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
    if !shared.appointed.contains(&dest)
        || journals.mode() != ServingMode::Serving
        || record.reconciler != caller.device
    {
        return Err(denied());
    }
    crate::session::member_of(shared, caller, dest).await?;
    check_removal(journals, caller.principal, caller.device).await?;
    let cut = held(&journals.primary, space).await?.ok_or_else(fenced)?;
    if shared
        .archive_for(space)
        .is_none_or(|a| a.lease != cut.lease())
        || cut.lease().holder != shared.broker_id()
        || request.agreement != cut.plan.agreement_id()?
        || super::bound(&cut.devices, caller.principal, caller.device) != Some(&caller.key)
        || journals.is_revoked(caller.principal, caller.device).await?
    {
        return Err(denied());
    }
    // The agreement stays on the original cut. The recipient of this
    // decision is the current group. Require rights all the way to it.
    let mut id = space;
    let mut seen = BTreeSet::new();
    loop {
        if !seen.insert(id) {
            return Err(fenced());
        }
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
        if id == dest {
            break;
        }
        if shared.archive_for(id).is_none() {
            return Err(fenced());
        }
        id = held(&journals.primary, id)
            .await?
            .ok_or_else(fenced)?
            .plan
            .destination;
    }
    let original = fresh::original_work(&journals.evidence, cut.evidence, &cut.plan).await?;
    let attempt = original
        .attempts
        .iter()
        .find(|a| {
            a.request == record.request_id
                && a.effect == record.effect_id
                && a.attempt == record.attempt_id
                && a.digest == request.attempt_digest
        })
        .ok_or_else(denied)?;
    if let Some(proof) = &record.ceremony {
        let device = proof.confirmation.statement.device;
        // The person who asks also confirms. A number alone could name somebody else's device.
        let person = &caller.principal;
        let key = super::bound(&cut.devices, *person, device).ok_or_else(denied)?;
        if attempt.class != rtk_types::EffectClass::E3
            || proof.destination != Some(dest)
            || proof.previous != attempt.resolution
            || journals.is_revoked(*person, device).await?
            || record.next_attempt_epoch
                != (record.resolution == rtk_proto::Resolution::ConfirmedNotDone)
                    .then(|| attempt.epoch.checked_add(1).ok_or_else(fenced))
                    .transpose()?
        {
            return Err(denied());
        }
        check_removal(journals, *person, device).await?;
        record.verify_ceremony(space, key).map_err(|_| denied())?;
    } else if record.resolution != rtk_proto::Resolution::ConfirmedDone
        || record.next_attempt_epoch.is_some()
        || attempt.executor != caller.device
        || attempt.class != rtk_types::EffectClass::E2
        || attempt.resolution.is_some()
        || attempt
            .recorded
            .is_some_and(|s| s != rtk_proto::OutcomeStatus::Unknown)
        || original
            .attempts
            .iter()
            .rev()
            .find(|a| a.request == record.request_id)
            .is_none_or(|last| last.digest != attempt.digest)
    {
        return Err(denied());
    }
    let lease = cut.lease();
    let event = rtk_proto::EvidenceEvent::Reconciliation(request.record.clone());
    let decision = record.clone();
    let clock = shared.clock.clone();
    journals
        .admit_evidence_signer(space, lease, caller.device, caller.key)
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
    rtk_env::log::note!(
        Info,
        rtk_env::log::Step::Broker,
        "recorded a decision for one retired attempt without authorizing another call",
        space = space,
        request = record.request_id
    );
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
    Ok((cut.plan.statement.generation..=cut.lease().generation).contains(&generation))
}

/// Complete the archive half of an intact appointment, before listening.
/// Only a decision already installed on the agreed destination can move
/// maintenance. Repeating the same move finishes its pending fences.
pub(super) async fn carry<P, J>(
    journals: &Journals<P, J>,
    keys: &crate::BrokerKeys,
    mut cut: Cut,
    installed: SpaceId,
    files: &Files<'_>,
    now: Timestamp,
) -> BrokerResult<Archive>
where
    P: JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let primary = &journals.primary;
    let dest = cut.plan.destination;
    let space = cut.plan.statement.space;
    let scope = Scope::Space(space);
    let table = StateTable::Registers;
    cut.verify_origin(primary, dest).await?;
    check_projection(primary, space, keys).await?;
    let retirement: Appointment = decode(
        &journals
            .authority_state(scope, current_key())
            .await?
            .ok_or_else(fenced)?,
    )?;
    let group: Appointment = decode(
        &journals
            .authority_state(Scope::Space(installed), current_key())
            .await?
            .ok_or_else(fenced)?,
    )?;
    if retirement.statement != cut.plan.statement
        || group.statement.space != installed
        || !keys.is_own_id(&group.statement.new_broker)
        || primary
            .read_register(installed, pending_transfer())
            .await?
            .is_some()
    {
        return Err(fenced());
    }
    if keys.is_own_id(&cut.lease().holder) {
        own_keys::follow(journals, keys, space, Some(&mut cut)).await?;
    }
    let former = cut.lease();
    let through = cut.plan.statement.anchor.seq;
    let decision = encode(&group)?;
    if former.holder != keys.broker_id() {
        let history = tenures(journals, installed).await?;
        if history.past.last().is_none_or(|term| {
            let stopped = BrokerId::from_key(&term.key);
            !journals.former.names(stopped).contains(&former.holder)
        }) {
            return Err(fenced());
        }
        let successor = SequencerLease::new(
            former.generation.next().ok_or_else(fenced)?,
            keys.broker_id(),
        );
        let mut tx = primary.sequenced(space, former).await?;
        tx.require_e1().await?;
        if tx.get(table, cut_key()).await? != Some(encode(&cut)?) {
            return Err(fenced());
        }
        let state: SpaceState =
            decode(&tx.get(table, space_state_key()).await?.ok_or_else(fenced)?)?;
        files
            .hand_over(
                &mut tx,
                crate::blob::succession::Appointment {
                    space,
                    former,
                    successor,
                    through,
                    anchor: group.statement.anchor.hash,
                },
                now,
            )
            .await?;
        crate::projection::hand_over(
            &mut tx,
            files.predecessor(former.holder)?.as_ref(),
            space,
            keys.verifying_key(),
            successor.generation,
        )
        .await?;
        cut.maintenance = Some(successor);
        tx.put(table, cut_key(), encode(&cut)?).await?;
        tx.transfer_space(successor.holder, state.next_seq, decision.clone())
            .await?;
        rtk_env::failpoint!("succession.archive_primary").map_err(|_| fenced())?;
    }
    let lease = cut.lease();
    if let Some(pending) = primary.read_register(space, pending_transfer()).await? {
        if pending != decision {
            return Err(fenced());
        }
        primary
            .confirm_transfer(space, lease, decision.clone())
            .await?;
        journals
            .authority
            .advance_generation(scope, lease.generation, lease.holder)
            .await?;
        journals
            .evidence
            .advance_generation(scope, lease.generation, lease.holder)
            .await?;
        let mut tx = primary
            .begin_apply(JournalKind::Authority, scope, Some(lease))
            .await?;
        tx.require_e1().await?;
        if tx.get_sequenced(table, pending_transfer()).await? != Some(decision) {
            return Err(fenced());
        }
        tx.delete_sequenced(table, pending_transfer()).await?;
        tx.commit().await?;
        rtk_env::log::note!(
            Info,
            rtk_env::log::Step::Broker,
            "archive fences advanced with the appointed group",
            space,
            through
        );
    }
    if journals.authority.head(scope).await?.generation != lease.generation
        || journals.evidence.head(scope).await?.generation != lease.generation
    {
        return Err(fenced());
    }
    files.settle(journals, space, now).await?;
    Ok(Archive {
        space,
        group: installed,
        through,
        lease,
    })
}
