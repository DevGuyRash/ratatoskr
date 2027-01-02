//! A space whose server left no stores goes on from what its members hold (PRD §§7.7, 18.4).
//!
//! One member's device rebuilds the inspection that the stores would have given. The operator who
//! takes over agrees to it and signs it, and everybody checks it against the own copy. What the
//! server alone knew is gone: nothing here completes it, and [`LostSpace`] says what was read.
use super::*;
use crate::wire::RosterEntry;
use rtk_proto::{BurnNotice, DeviceCertificate, RevocationTarget};

/// What the members' rules and devices were, as one of them holds them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LostSpace {
    /// The last position at which `policy` and the sealed rules were the ones described here.
    pub rules_at: Seq,
    /// The sealed rules, which the operator does not see.
    pub rules: [u8; 32],
    pub policy: SpacePolicy,
    pub roster: BTreeMap<DeviceId, Signed<DeviceCertificate>>,
    pub keys: LostKeys,
    /// What the lost server's own authority journal still said. Absent where nobody could read it,
    /// so restrictions from after the last common position may be unknown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub journal: Option<JournalFindings>,
}

/// The servers that signed the space's history, as the member knows them. The operator only checks
/// with them that the files fit together. Every member uses the keys that the own device accepted.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LostKeys {
    pub current: VerifyingKey,
    pub previous: Vec<(Seq, VerifyingKey)>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub changes: Vec<crate::KeyChange>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub vouched: Vec<(VerifyingKey, crate::cut::CutItem)>,
}

impl From<&fresh::Signers> for LostKeys {
    fn from(signers: &fresh::Signers) -> Self {
        let replaced = &signers.replaced;
        Self {
            current: signers.current,
            previous: signers.previous.clone(),
            changes: replaced.changes.clone(),
            vouched: replaced
                .vouched
                .iter()
                .filter_map(|((key, _), item)| Some((VerifyingKey::from_bytes(key).ok()?, *item)))
                .collect(),
        }
    }
}

impl LostKeys {
    fn signers(&self) -> fresh::Signers {
        fresh::Signers {
            current: self.current,
            previous: self.previous.clone(),
            replaced: crate::cut::Replaced {
                changes: self.changes.clone(),
                vouched: self
                    .vouched
                    .iter()
                    .map(|(key, item)| ((key.to_bytes(), item.seq), *item))
                    .collect(),
            },
        }
    }
}

/// Restrictions that the lost server had recorded. They count whatever the anchor is.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalFindings {
    pub head: JournalHead,
    /// Nobody of these goes on: they, or a device that they had in the space, were revoked.
    pub revoked: BTreeSet<PrincipalId>,
    pub burned: Vec<BurnNotice>,
}

/// One member's account of the space, for the operator who is asked to take over.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LostReport {
    pub device: DeviceId,
    pub at: Timestamp,
    pub epoch: u64,
    pub proposal: Proposal,
    pub space: LostSpace,
}

impl Statement for LostReport {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.succession.lost/1", KeyClass::Device)
    }
}

impl LostSpace {
    pub fn devices(&self) -> Devices {
        self.roster
            .iter()
            .map(|(slot, cert)| {
                let cert = &cert.statement;
                (*slot, (cert.principal, cert.device_key))
            })
            .collect()
    }

    /// The policy with its electorate at `at`, and the devices. Everybody derives the same from the
    /// operator's signed offer, whoever has left or lost a role in the own copy since.
    pub fn electorate(&self, at: Timestamp) -> BrokerResult<(SpacePolicy, Devices)> {
        let devices = self.devices();
        let mut policy = self.policy.clone();
        let administrators = devices
            .values()
            .map(|(person, _)| *person)
            .filter(|person| {
                crate::policy::holds(&policy.rights_at(*person, at), crate::policy::rights::ADMIN)
            })
            .collect();
        let plan = policy.succession.as_mut().ok_or_else(denied)?;
        if plan.pair.is_some() {
            // The bridge's own records are what its members would have to trust.
            return Err(HistoryGap::Bridge.into());
        }
        if plan.group.is_some() {
            plan.electorate(administrators)?;
        }
        Ok((policy, devices))
    }

    fn revoked(&self) -> BTreeSet<PrincipalId> {
        self.journal
            .as_ref()
            .map(|found| found.revoked.clone())
            .unwrap_or_default()
    }
}

/// The rules, the devices, and who of them may not go on.
pub type Rebuilt = (SpacePolicy, Devices, BTreeSet<PrincipalId>);

impl Offer {
    /// For a server that left no stores: whether its own journal was read.
    pub fn losses(&self) -> Option<bool> {
        self.lost.as_ref().map(|lost| lost.journal.is_some())
    }

    /// The rules and devices that a rebuilt inspection stands on, and who may not go on.
    pub fn rebuilt(&self) -> BrokerResult<Option<Rebuilt>> {
        let Some(lost) = &self.lost else {
            return match self.proposal.rebuilt {
                None => Ok(None),
                Some(_) => Err(denied()),
            };
        };
        if self.proposal.rebuilt.is_none() {
            return Err(denied());
        }
        let (policy, devices) = lost.electorate(self.checked_at)?;
        Ok(Some((policy, devices, lost.revoked())))
    }
}

/// What the operator agreed to take over, and the home that still answers for the organizer.
#[derive(Serialize, Deserialize)]
pub(crate) struct Kept {
    pub offer: Signed<Offer>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub home: Option<VerifyingKey>,
}

fn path(config: &crate::BrokerConfig, space: SpaceId) -> std::path::PathBuf {
    config.signing_directory().join(format!("lost-{space}.rce"))
}

/// The space that the operator of `config` agreed to take over without its stores.
pub(crate) fn kept(
    config: &crate::BrokerConfig,
    keys: &crate::BrokerKeys,
    space: SpaceId,
) -> BrokerResult<Option<Kept>> {
    let bytes = match std::fs::read(path(config, space)) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(BrokerError::Config(e.to_string())),
    };
    let kept: Kept = decode(&bytes)?;
    keys.own_signer(&kept.offer)?;
    if kept.offer.statement.proposal.space != space {
        return Err(fenced());
    }
    Ok(Some(kept))
}

/// Whether any space was taken over without its stores, which then have no earlier audit log.
pub(crate) fn any_kept(config: &crate::BrokerConfig) -> bool {
    std::fs::read_dir(config.signing_directory()).is_ok_and(|entries| {
        entries.flatten().any(|entry| {
            entry
                .file_name()
                .to_str()
                .is_some_and(|name| name.starts_with("lost-") && name.ends_with(".rce"))
        })
    })
}

/// Read what a lost server's authority journal still says against anybody or anything of `report`.
/// Nothing is appended to the journal. A damaged one is refused instead of counted as silent.
pub(crate) async fn read_journal<J: JournalStore>(
    journal: &J,
    report: &LostReport,
) -> BrokerResult<JournalFindings> {
    use rtk_proto::AuthorityEvent;
    let space = report.proposal.space;
    let scope = Scope::Space(space);
    let head = journal.head(scope).await?;
    if head.position == 0 {
        return Err(BrokerError::refused(Outcome::NotFound));
    }
    let mut found = JournalFindings {
        head,
        revoked: BTreeSet::new(),
        burned: Vec::new(),
    };
    for event in events(journal, scope).await? {
        if let AuthorityEvent::Burn(notice) = event
            && notice.space == space
            && notice.seq <= report.proposal.tip()
        {
            check_capacity("recorded deletions", found.burned.len() + 1, 65_536)?;
            found.burned.push(notice);
        }
    }
    let devices: BTreeSet<_> = report
        .space
        .roster
        .values()
        .map(|cert| (cert.statement.principal, cert.statement.device))
        .collect();
    let people: BTreeSet<_> = devices.iter().map(|(person, _)| *person).collect();
    for person in people {
        for event in events(journal, Scope::Principal(person)).await? {
            let gone = match &event {
                AuthorityEvent::Revocation { target, .. } => match target {
                    RevocationTarget::Principal(principal) => *principal == person,
                    RevocationTarget::Device { principal, device } => {
                        *principal == person && devices.contains(&(person, *device))
                    }
                    _ => false,
                },
                _ => crate::journal::removal_in(&event)
                    .is_some_and(|removal| devices.contains(&(person, removal.statement.device))),
            };
            if gone {
                found.revoked.insert(person);
            }
        }
    }
    Ok(found)
}

async fn events<J: JournalStore>(
    journal: &J,
    scope: Scope,
) -> BrokerResult<Vec<rtk_proto::AuthorityEvent>> {
    let head = journal.head(scope).await?;
    let mut at = JournalHead::genesis(scope);
    let mut events = Vec::new();
    while at.position < head.position {
        let page = journal.read_from(scope, at.position + 1, 256).await?;
        if page.is_empty() {
            return Err(BrokerError::refused(Outcome::JournalUnavailable));
        }
        for entry in page {
            if entry.position() != at.position + 1 || entry.prev_hash() != at.hash {
                return Err(BrokerError::refused(Outcome::JournalUnavailable));
            }
            at = entry.head();
            events.push(decode(entry.body())?);
        }
    }
    if at.hash != head.hash {
        return Err(BrokerError::refused(Outcome::JournalUnavailable));
    }
    Ok(events)
}

/// The operator agrees to take over the space in `report`. Nothing opens by that: the members still
/// have to compare, appoint and agree.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn take<P, J>(
    journals: &Journals<P, J>,
    keys: &crate::BrokerKeys,
    config: &crate::BrokerConfig,
    report: Signed<LostReport>,
    journal: Option<JournalFindings>,
    home: Option<VerifyingKey>,
    now: Timestamp,
) -> BrokerResult<Signed<Offer>>
where
    P: JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let space = report.statement.proposal.space;
    let scope = Scope::Space(space);
    let record = journals.authority.head(scope).await?;
    if record.position != 0 || switch::held(&journals.primary, space).await?.is_some() {
        // Its records are here, so the ordinary inspection is the only honest one.
        return Err(BrokerError::refused(Outcome::CasConflict));
    }
    let agreed = config
        .signing_directory()
        .join(format!("members-{space}.rce"));
    if let Some(agreed) = fresh::accepted(&agreed, keys, space)?
        && !was_retired(&journals.primary, &agreed.plan.statement).await?
    {
        // Everybody agreed to what the earlier offer led to. Another one would only undo that.
        return kept(config, keys, space)?
            .map(|kept| kept.offer)
            .ok_or_else(|| BrokerError::refused(Outcome::CasConflict));
    }
    let signer = report
        .statement
        .space
        .roster
        .get(&report.statement.device)
        .ok_or_else(denied)?
        .statement
        .device_key;
    let read = report.verify(&signer)?;
    if read.proposal.successor != keys.verifying_key() || !read.at.is_fresh(now, CONTINUITY_WINDOW)
    {
        return Err(BrokerError::refused(Outcome::PolicyStaleSyncRequired));
    }
    for (person, device) in read.space.roster.values().map(|cert| {
        let cert = &cert.statement;
        (cert.principal, cert.device)
    }) {
        check_removal(journals, person, device).await?;
    }
    let offer = Offer {
        checked_at: now,
        epoch: read.epoch,
        generations: BTreeMap::new(),
        proposal: read.proposal.clone(),
        files: None,
        vouched: Vec::new(),
        unaudited: 0,
        lost: Some(Box::new(LostSpace {
            journal,
            ..read.space.clone()
        })),
    };
    let (policy, devices, _) = offer.rebuilt()?.ok_or_else(denied)?;
    policy.validate(space)?;
    offer.proposal.statement(&policy, &devices)?;
    let signed = Signed::sign(offer, keys.signing())?;
    let kept = Kept {
        offer: signed.clone(),
        home,
    };
    crate::witnessing::persist(&path(config, space), &encode(&kept)?)?;
    Ok(signed)
}

/// The appointment that `assembly` carries, checked against the offer that this operator signed.
pub(crate) fn verify(
    kept: &Kept,
    assembly: &fresh::Assembly,
) -> BrokerResult<(fresh::Plan, Devices)> {
    let certificate = &assembly.certificate;
    let offer = &kept.offer.statement;
    if certificate.offer != kept.offer {
        return Err(fenced());
    }
    let (policy, devices, revoked) = offer.rebuilt()?.ok_or_else(denied)?;
    let signers = offer.lost.as_ref().ok_or_else(denied)?.keys.signers();
    let plan = certificate.verify(&policy, &devices, &signers)?;
    if !plan.members.is_disjoint(&revoked) {
        return Err(HistoryGap::RevokedMember.into());
    }
    Ok((plan, devices))
}

/// Every attempt is unrecorded here, so each stays unknown until its executor settles it.
///
/// With every agreement at hand it also carries the check of the organizer's device, for an
/// organizer whose home was the lost server.
pub(crate) fn work(
    offer: &Offer,
    plan: &fresh::Plan,
    agreements: &[Signed<fresh::RecoveryAgreement>],
    keys: &crate::BrokerKeys,
    now: Timestamp,
) -> BrokerResult<fresh::Work> {
    let organizer = agreements
        .iter()
        .find(|agreement| agreement.statement.principal == plan.organizer);
    let home = match organizer {
        Some(agreed) => Some(Signed::sign(
            fresh::HomeCheck {
                directory: None,
                agreement: plan.agreement_id()?,
                device: agreed.statement.device,
                at: now,
                key_changes: Vec::new(),
                lost: Some(*offer.proposal.previous.as_bytes()),
                probationary: None,
            },
            keys.signing(),
        )?),
        None => None,
    };
    Ok(fresh::Work {
        home,
        page: None,
        part: None,
        unrecorded: true,
        appointment: tagged_digest("ratatoskr.succession.statement", &plan.statement)?,
        head: offer.proposal.evidence,
        attempts: Vec::new(),
        changes: keys.as_named(&plan.statement.new_broker)?.since,
    })
}

/// Exclude `decision` about a space whose stores are lost. Nothing else of the space is here, so
/// its empty scope holds the mark. [`seal`] and every later offer look there.
pub(super) async fn retire<P, J>(
    journals: &Journals<P, J>,
    decision: &SuccessionStatement,
) -> BrokerResult<()>
where
    P: JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let space = decision.space;
    journals.primary.ensure_space(space).await?;
    let mut tx = journals
        .primary
        .begin_apply(JournalKind::Authority, Scope::Space(space), None)
        .await?;
    tx.require_e1().await?;
    let table = StateTable::Registers;
    if tx.get_sequenced(table, switch::cut_key()).await?.is_some() {
        return Err(fenced());
    }
    tx.put_sequenced(table, retirement_key(decision)?, encode(decision)?)
        .await?;
    tx.commit().await?;
    Ok(())
}

/// Close the source as it is known and open its one destination. The source scope stays empty: it
/// answers for no file and no record, and nobody can write to it.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn open<P, J>(
    journals: &Journals<P, J>,
    keys: &crate::BrokerKeys,
    kept: &Kept,
    accepted: Option<fresh::Accepted>,
    partners: &[switch::PartnerHome],
    opening: Signed<fresh::Opening>,
    now: Timestamp,
) -> BrokerResult<()>
where
    P: JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let source = opening.statement.source;
    let offer = &kept.offer.statement;
    let cut = match switch::held(&journals.primary, source).await? {
        Some(saved) => saved,
        None => {
            let accepted = accepted.ok_or_else(denied)?;
            let (plan, roster) = verify(kept, &accepted.assembly)?;
            if plan != accepted.plan || plan.agreement_id()? != opening.statement.agreement {
                return Err(denied());
            }
            plan.verify_agreements(&roster, &accepted.assembly.agreements, accepted.at)?;
            let devices = plan.participants(&roster, &accepted.assembly.agreements)?;
            let (organizer, device) = (plan.organizer, opening.statement.device);
            opening.verify(bound(&devices, organizer, device).ok_or_else(denied)?)?;
            let lost = offer.lost.as_ref().ok_or_else(denied)?;
            let (policy, _, _) = offer.rebuilt()?.ok_or_else(denied)?;
            // Nobody can show what was spent, so nothing counts as left. An administrator of the new
            // group sets a limit again.
            let spent = policy
                .budgets
                .iter()
                .map(|(name, slice)| {
                    let mut slice = slice.clone();
                    slice.ceiling = Default::default();
                    (name.clone(), slice)
                })
                .collect();
            let header = plan.initial_header(&policy, &spent)?;
            let certificate = lost
                .roster
                .get(&place(&roster, organizer, device).ok_or_else(denied)?)
                .ok_or_else(denied)?
                .clone();
            let first = RosterEntry {
                principal: certificate.statement.principal,
                certificate,
                joined_at: Seq(0),
                rotated_from: None,
                consent: None,
                journal_admission: None,
                guest: None,
            };
            let home = switch::vouching(&opening.statement, partners).or(kept.home);
            let home = match home {
                Some(home) => home,
                // No home of the organizer's answers any more. This operator looked at the device
                // when the agreements came, and says so with the own key.
                None if offer.proposal.previous == home_of(&opening)? => {
                    keys.own_signer(&opening.statement.home)?
                }
                None => return Err(BrokerError::refused(Outcome::PolicyInputStale)),
            };
            opening.statement.check_home(&home, now)?;
            let decision = Appointment {
                changes: keys.as_named(&plan.statement.new_broker)?.since,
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
            let inspection = offer.proposal.statement(&policy, &roster)?.anchor.hash;
            let past = last_tenure(lost, &plan);
            let cut = switch::Cut::rebuilt(
                offer.proposal.selection.clone(),
                opening.clone(),
                inspection,
                offer.proposal.evidence,
                plan,
                devices,
                first,
                header,
                decision.own_lease(),
            );
            seal(journals, keys, &cut, &decision, lost, &roster, past, now).await?;
            cut
        }
    };
    if !cut.opened_by(&opening) {
        return Err(BrokerError::refused(Outcome::CasConflict));
    }
    record(journals, &cut, source).await
}

fn home_of(opening: &Signed<fresh::Opening>) -> BrokerResult<BrokerId> {
    // The check that this operator signed names the lost home in place of a directory entry.
    opening
        .statement
        .home
        .statement
        .lost
        .map(BrokerId::from_bytes)
        .ok_or_else(|| BrokerError::refused(Outcome::PolicyInputStale))
}

fn last_tenure(lost: &LostSpace, plan: &fresh::Plan) -> crate::audit::Tenure {
    crate::audit::Tenure {
        authority: None,
        through: plan.statement.anchor.seq,
        key: lost.keys.current,
        heads: Vec::new(),
    }
}

/// Everything about the source in one commit. The journals follow from it, also after a stop.
#[allow(clippy::too_many_arguments)]
async fn seal<P, J>(
    journals: &Journals<P, J>,
    keys: &crate::BrokerKeys,
    cut: &switch::Cut,
    decision: &Appointment,
    lost: &LostSpace,
    roster: &Devices,
    past: crate::audit::Tenure,
    now: Timestamp,
) -> BrokerResult<()>
where
    P: JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let space = decision.statement.space;
    let lease = decision.lease();
    journals.primary.ensure_space(space).await?;
    journals
        .primary
        .advance_generation(space, lease.generation, lease.holder)
        .await?;
    let history = History {
        current: Some(keys.verifying_key()),
        past: vec![past],
        devices: roster.clone(),
        decided_at: Some(now),
    };
    let mut tx = journals.primary.sequenced(space, lease).await?;
    tx.require_e1().await?;
    for taken in [switch::cut_key(), retirement_key(&decision.statement)?] {
        if tx.get(StateTable::Registers, taken).await?.is_some() {
            return Err(fenced());
        }
    }
    for (key, bytes) in [
        (switch::cut_key(), encode(cut)?),
        (rebuilt_key(), encode(&(decision, &lost.policy))?),
        (history_key(), encode(&history)?),
        (projection_key(), encode(&keys.projection_id(space)?)?),
        (
            rtk_store::designated_broker(),
            lease.holder.as_bytes().to_vec(),
        ),
        (
            crate::blob::inventory_key(),
            encode(&crate::blob::Inventory::new())?,
        ),
        (crate::space::roster_key(), encode(&Roster::default())?),
        (
            space_state_key(),
            encode(&SpaceState {
                policy_generation: lost.policy.generation,
                ..Default::default()
            })?,
        ),
        (
            crate::retention_policy::deadline_key(),
            encode(&Option::<Timestamp>::None)?,
        ),
    ] {
        tx.put(StateTable::Registers, key, bytes).await?;
    }
    tx.commit().await?;
    rtk_env::failpoint!("succession.lost_sealed").map_err(|_| fenced())?;
    Ok(())
}

fn rebuilt_key() -> DedupKey {
    state_key("succession.rebuilt", &[])
}

/// What [`seal`] decided, where the primary of this space has it. Nobody transferred the space from
/// the lost stores, so this is what the journal's entry is held against.
pub(crate) async fn sealed<T: ApplyTxn>(tx: &mut T) -> rtk_store::StoreResult<Option<Appointment>> {
    let Some(bytes) = tx
        .get_sequenced(StateTable::Registers, rebuilt_key())
        .await?
    else {
        return Ok(None);
    };
    decode::<(Appointment, SpacePolicy)>(&bytes)
        .map(|(decision, _)| Some(decision))
        .map_err(|_| rtk_store::StoreError::Refused(Outcome::Malformed))
}

/// Put the sealed decision into the journals, from which every start reads who serves.
async fn record<P, J>(
    journals: &Journals<P, J>,
    cut: &switch::Cut,
    space: SpaceId,
) -> BrokerResult<()>
where
    P: JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let scope = Scope::Space(space);
    let bytes = journals
        .primary
        .read_register(space, rebuilt_key())
        .await?
        .ok_or_else(fenced)?;
    let (decision, policy): (Appointment, SpacePolicy) = decode(&bytes)?;
    if decision.statement != cut.plan.statement {
        return Err(fenced());
    }
    let lease = decision.lease();
    journals
        .authority
        .advance_generation(scope, lease.generation, lease.holder)
        .await?;
    journals
        .evidence
        .advance_generation(scope, lease.generation, lease.holder)
        .await?;
    if journals
        .authority_state(scope, policy_key())
        .await?
        .is_none()
    {
        let event = AuthorityEvent::PolicyGeneration {
            space,
            generation: policy.generation,
            policy: encode(&policy)?,
        };
        commit(journals, lease, &event, AuthorityData::default()).await?;
        rtk_env::failpoint!("succession.lost_policy").map_err(|_| fenced())?;
    }
    if journals
        .authority_state(scope, current_key())
        .await?
        .is_none()
    {
        let data = AuthorityData {
            appointment: Some(Box::new(decision.clone())),
            ..Default::default()
        };
        commit(journals, lease, &decision.event()?, data).await?;
    }
    Ok(())
}

async fn commit<P, J>(
    journals: &Journals<P, J>,
    lease: SequencerLease,
    event: &AuthorityEvent,
    data: AuthorityData,
) -> BrokerResult<()>
where
    P: JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    journals
        .commit_authority_data(lease, event, event.dedup_key()?, data, |tx| {
            Box::pin(async move { tx.require_e1().await })
        })
        .await?;
    Ok(())
}
