//! Fresh appointments after loss or equivocation (PRD §§7.7, 18.4, 19).
//! A history is evidence, never a vote. The serving policy and devices
//! must come from the original stores or the member's own MLS state.

use super::{Appointment, Devices, PageCheck, Proposal, denied, fenced};
use crate::{BrokerResult, SpacePolicy, keys::KeyLine};
use rtk_crypto::{KeyClass, StatementClass, VerifyingKey};
use rtk_delivery::{SuccessionStatement, SuccessionVote};
use rtk_proto::{BrokerId, Signed, SignedAnnotation, Statement, tagged_digest};
use rtk_types::{DeviceId, Outcome, PrincipalId, Seq, SpaceId, Timestamp};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// The checked Welcome checkpoint and the committer's original signed
/// header. The latter binds the checkpoint signer to the admission.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Admission {
    pub checkpoint: Signed<rtk_proto::Checkpoint>,
    pub header: rtk_proto::SignedHeader,
}

/// Independently held succession history, reconstructed locally on each
/// participant and at the operator. Never taken from a handover.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Signers {
    pub current: VerifyingKey,
    pub previous: Vec<(Seq, VerifyingKey)>,
    /// What this participant knows of the keys that these servers replaced. It says who may have
    /// signed a position and is not part of what the participants agree on.
    #[serde(skip)]
    pub replaced: crate::cut::Replaced,
}

impl Signers {
    fn key(&self, seq: Seq) -> VerifyingKey {
        rtk_retention::integrity::annotation_key(seq, self.current, self.previous.iter().copied())
    }

    fn verify<'a>(
        &self,
        annotation: &'a SignedAnnotation,
    ) -> BrokerResult<&'a rtk_proto::DeliveryAnnotation> {
        self.replaced
            .verify(&self.key(annotation.statement.seq), annotation)
    }

    /// Whether the first of these servers is the one that `key` once named.
    fn began_with(&self, key: VerifyingKey) -> bool {
        let first = self
            .previous
            .first()
            .map_or(self.current, |(_, first)| *first);
        self.replaced
            .changes
            .iter()
            .fold(key, |key, change| match change.previous == key {
                true => change.broker,
                false => key,
            })
            == first
    }
}

/// Everything the signer has checked since admission. Only metadata travels.
/// A separately observed signed conflict can predate the end of this copy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct History {
    pub device: DeviceId,
    pub inspection: [u8; 32],
    pub settings: [u8; 32],
    /// After the signed admission, the signer independently verified every
    /// complete page through this boundary in the named inspection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_through: Option<Seq>,
    pub records: Vec<SignedAnnotation>,
    pub admission: Option<Admission>,
    pub conflict: Option<(SignedAnnotation, SignedAnnotation)>,
}

impl Statement for History {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.succession.history/1", KeyClass::Device)
    }
}

/// What one member's device knows of rule changes, after a loss. Only members read `changes`. The
/// operator gets none of it, because the names of roles and the rules stay sealed (§11.3). The
/// agreed rules commit to all of it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaterChanges {
    pub device: DeviceId,
    pub inspection: [u8; 32],
    #[serde(with = "serde_bytes")]
    pub changes: Vec<u8>,
    /// The sequenced messages that made some of them, opened, as in a report to a moderator. Only
    /// somebody who comes after the agreement brings them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub proofs: Vec<serde_bytes::ByteBuf>,
}

impl Statement for LaterChanges {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.succession.later/1", KeyClass::Device)
    }
}

/// One change after the agreed position, as the members are shown it before they agree.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaterChange {
    pub position: Seq,
    /// It takes something away, so it stays in force. Any other one has to be made again.
    pub applied: bool,
    pub text: String,
    /// Whose devices know of it.
    pub known_to: BTreeSet<PrincipalId>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Comparison {
    pub reports: BTreeMap<DeviceId, Signed<History>>,
    pub intervals: [u8; 32],
    pub through: Seq,
    pub end: Seq,
    pub fork: Option<Seq>,
    pub members: BTreeSet<PrincipalId>,
    pub settings: [u8; 32],
}

/// The same plan on every device, independent of the order of file import.
/// The MLS checkpoint is calculated independently by each voter at through.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Plan {
    pub eligible: BTreeSet<PrincipalId>,
    pub organizer: PrincipalId,
    pub previous: BrokerId,
    pub destination: SpaceId,
    /// What `destination` is named by. With it anybody who can check the votes can tell where they
    /// lead ([`rtk_delivery::opened_space`]), without the histories.
    #[serde(default)]
    pub opening: [u8; 32],
    pub statement: SuccessionStatement,
    pub members: BTreeSet<PrincipalId>,
    pub left_out: BTreeSet<PrincipalId>,
    pub settings: [u8; 32],
    pub rules: [u8; 32],
    pub checkpoint: [u8; 32],
    pub end: Seq,
    pub fork: Option<Seq>,
    /// The former server left no stores. Whether its own record of removals could still be read, so
    /// that everybody agrees to what is missing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lost: Option<bool>,
    /// What changed after the agreed position, for a space that goes on without its stores. Only
    /// members know it, and [`Plan::rules`] commits to it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub later: Vec<LaterChange>,
    /// Who was in the space and did not say which later changes they know of. Nobody waits for
    /// them. Members only, like `later`.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub unheard: BTreeSet<PrincipalId>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Ballot {
    /// What the members' devices know of later changes. Never handed to the operator.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub later: Vec<Signed<LaterChanges>>,
    pub organizer: PrincipalId,
    pub members: BTreeSet<PrincipalId>,
    pub report: Signed<History>,
    pub vote: SuccessionVote,
    pub rules: [u8; 32],
    pub checkpoint: [u8; 32],
}

fn earlier(first: &mut Option<Seq>, seq: Seq) {
    *first = Some(first.map_or(seq, |known| known.min(seq)));
}

impl Proposal {
    /// Compare all of exactly the people who will sign. An operator may
    /// supply neither a cutoff nor an electorate. In particular the server's
    /// own shorter history cannot lower the common end.
    pub fn compare_histories(
        &self,
        policy: &SpacePolicy,
        devices: &Devices,
        signers: &Signers,
        reports: Vec<Signed<History>>,
    ) -> BrokerResult<Comparison> {
        let inspected = self.statement(policy, devices)?;
        let rule = policy.succession.as_ref().ok_or_else(denied)?;
        let (eligible, required) = rule.quorum(&policy.lock)?.required()?;
        if reports.len() != required {
            return Err(denied());
        }
        if BrokerId::from_key(&signers.current) != self.previous
            || !signers.began_with(rule.origin)
            || signers
                .previous
                .iter()
                .any(|(_, key)| *key == self.successor)
            || !signers
                .previous
                .windows(2)
                .all(|pair| pair[0].0 <= pair[1].0)
        {
            return Err(fenced());
        }
        let mut voters = BTreeSet::new();
        let mut ordered = BTreeMap::new();
        let mut records = BTreeMap::new();
        let mut admissions = BTreeMap::new();
        let mut settings = None;
        let mut through = Seq(u64::MAX);
        let mut end = inspected.anchor.seq;
        let mut start = signers.previous.last().map_or(Seq(1), |(end, _)| *end);
        let mut fork = None;
        let mut different = None;
        for signed in reports {
            let device = signed.statement.device;
            let (principal, key) = devices.get(&device).ok_or_else(denied)?;
            let history = signed.verify(key)?;
            if !eligible.contains(principal)
                || super::voting_device(devices, *principal)? != device
                || !voters.insert(*principal)
                || history.inspection != inspected.anchor.hash
                || settings
                    .replace(history.settings)
                    .is_some_and(|old| old != history.settings)
            {
                return Err(denied());
            }
            let first = &history.records.first().ok_or_else(fenced)?.statement;
            let mut expected = first.seq;
            start = start.max(expected);
            if let Some(admission) = &history.admission {
                let invalid = || {
                    crate::BrokerError::from(super::HistoryGap::Admission {
                        position: expected.0,
                    })
                };
                let (_, issuer) = devices
                    .get(&admission.checkpoint.statement.signer)
                    .ok_or_else(invalid)?;
                let state = admission.checkpoint.verify(issuer).map_err(|_| invalid())?;
                let header = admission.header.verify(issuer).map_err(|_| invalid())?;
                if state.space != self.space
                    || header.space != self.space
                    || header.sender_device != state.signer
                    || header.op_class != rtk_types::OpClass::Membership
                    || admission.header.digest()? != first.header_digest
                    || state.position != expected
                    || Some(state.epoch) != first.epoch.checked_add(1)
                    || !state
                        .chain_heads
                        .windows(2)
                        .all(|p| p[0].sender < p[1].sender)
                {
                    return Err(invalid());
                }
                let digest = checkpoint_digest(state)?;
                if admissions
                    .insert(expected, digest)
                    .is_some_and(|other| other != digest)
                {
                    return Err(invalid());
                }
            }
            let mut page = PageCheck::default();
            if let Some(end) = history.verified_through
                && (end <= expected
                    || !self.pages.contains_key(&end)
                    || !self.pages.contains_key(&expected))
            {
                return Err(fenced());
            }
            for annotation in &history.records {
                let at = signers.verify(annotation)?;
                if at.space != self.space
                    || at.seq != expected
                    || at.seq.0 == 0
                    || at.seq.0 == u64::MAX
                    || at.generation > self.authority.generation
                {
                    return Err(fenced());
                }
                expected = Seq(at.seq.0 + 1);
                if at.seq == first.seq
                    && let Some(end) = history.verified_through
                {
                    expected = Seq(end.0 + 1);
                }
                if at.seq <= inspected.anchor.seq
                    && let Some((start, false)) = page.observe(self, at)?
                {
                    earlier(&mut different, start);
                }
                if let Some(old) = records.insert(at.seq, at.clone())
                    && !old.same_item(at)
                {
                    earlier(&mut fork, at.seq);
                }
            }
            let last = Seq(expected.0 - 1);
            through = through.min(last);
            end = end.max(last);
            if let Some((first, second)) = &history.conflict {
                let a = signers.verify(first)?;
                let b = signers.verify(second)?;
                if a.space != self.space
                    || b.space != self.space
                    || a.seq.0 == 0
                    || a.seq > b.seq
                    || b.seq.0 == u64::MAX
                    || a.generation > self.authority.generation
                    || b.generation > self.authority.generation
                {
                    return Err(fenced());
                }
                if a.seq == b.seq && !a.same_item(b) {
                    earlier(&mut fork, a.seq);
                } else if a.seq.0 + 1 == b.seq.0 && a.delivered_at > b.delivered_at {
                    earlier(&mut fork, b.seq);
                } else {
                    return Err(denied());
                }
                end = end.max(b.seq);
            }
            ordered.insert(device, signed);
        }
        if let Some(position) = fork {
            through = through.min(Seq(position.0 - 1));
        }
        // A partial page is not a checkpoint. Never silently certify
        // its unchecked positions, including after a signed fork.
        if through < self.paged_through() {
            through = self
                .pages
                .range(..=through)
                .next_back()
                .map_or(Seq(0), |(end, _)| *end);
        }
        // The first voter present vouches for the earlier stretch by
        // its verified Welcome. Later Welcome states are compared by
        // everyone present at that admission before casting their votes.
        if !records.contains_key(&Seq(1)) {
            for signed in ordered.values() {
                let history = &signed.statement;
                if history.admission.is_none() {
                    return Err(super::HistoryGap::Admission {
                        position: history.records.first().ok_or_else(fenced)?.statement.seq.0,
                    }
                    .into());
                }
            }
        }
        if through < start || different.is_some_and(|seq| seq <= through) {
            return Err(fenced());
        }
        if self.rebuilt.is_none()
            && fork.is_none()
            && through == end
            && through == inspected.anchor.seq
        {
            // Nothing was lost. Use the ordinary same-space appointment.
            return Err(crate::BrokerError::refused(Outcome::CasConflict));
        }
        Ok(Comparison {
            intervals: tagged_digest("ratatoskr.succession.intervals/1", signers)?,
            reports: ordered,
            through,
            end,
            fork,
            members: devices.values().map(|(p, _)| *p).collect(),
            settings: settings.ok_or_else(denied)?,
        })
    }

    /// A custodian has the signed choice of checkpoint and destination, not the
    /// members' full histories. Check the same appointment, with the electorate
    /// selected by the fresh ballots and their commitment in place of the old tip.
    pub fn verify_opening(
        &self,
        policy: &SpacePolicy,
        devices: &Devices,
        decision: &Appointment,
        binding: &[u8; 32],
    ) -> BrokerResult<()> {
        let mut statement = self.statement(policy, devices)?;
        let (destination, hash) = rtk_delivery::opened_space(binding)?;
        if destination == self.space || policy.succession.as_ref().is_some_and(|p| p.pair.is_some())
        {
            return Err(denied());
        }
        statement.selection.as_mut().ok_or_else(denied)?.voters = decision
            .votes
            .iter()
            .map(|vote| {
                devices
                    .get(&vote.statement.device)
                    .map(|(p, _)| *p)
                    .ok_or_else(denied)
            })
            .collect::<BrokerResult<_>>()?;
        statement.anchor.seq = decision.statement.anchor.seq;
        statement.anchor.hash = hash;
        self.verify_decision(policy, devices, decision, statement)
    }

    /// Reconstruct the signed decision, also on a nonvoting member or the
    /// candidate. Never accept the description of the group from the courier.
    pub fn verify_fresh(
        &self,
        policy: &SpacePolicy,
        devices: &Devices,
        signers: &Signers,
        ballots: &[Ballot],
    ) -> BrokerResult<Plan> {
        let first = ballots.first().ok_or_else(denied)?;
        let checkpoint = first.checkpoint;
        if ballots.iter().any(|b| {
            b.vote.statement.device != b.report.statement.device
                || b.checkpoint != checkpoint
                || b.organizer != first.organizer
                || b.rules != first.rules
                || b.members != first.members
        }) {
            return Err(denied());
        }
        let reports = ballots.iter().map(|b| b.report.clone()).collect();
        let comparison = self.compare_histories(policy, devices, signers, reports)?;
        let plan = comparison.plan(
            self,
            policy,
            devices,
            checkpoint,
            Some(first.members.clone()),
            (first.rules, first.organizer),
        )?;
        let decision = Appointment {
            changes: KeyLine::default(),
            continuity: None,
            statement: plan.statement.clone(),
            votes: ballots.iter().map(|b| b.vote.clone()).collect(),
        };
        self.verify_decision(policy, devices, &decision, plan.statement.clone())?;
        Ok(plan)
    }
}

impl Comparison {
    pub fn plan(
        &self,
        proposal: &Proposal,
        policy: &SpacePolicy,
        devices: &Devices,
        checkpoint: [u8; 32],
        members: Option<BTreeSet<PrincipalId>>,
        terms: ([u8; 32], PrincipalId),
    ) -> BrokerResult<Plan> {
        let (rules, organizer) = terms;
        let members = members.unwrap_or_else(|| self.members.clone());
        if !members.contains(&organizer)
            || !members.is_subset(&self.members)
            || (policy.lock != rtk_identity::MembershipLock::None && members != self.members)
        {
            return Err(denied());
        }
        let mut statement = proposal.statement(policy, devices)?;
        let rule = policy.succession.as_ref().ok_or_else(denied)?;
        let (eligible, _) = rule.quorum(&policy.lock)?.required()?;
        statement.selection.as_mut().ok_or_else(denied)?.voters = self
            .reports
            .keys()
            .map(|device| devices.get(device).map(|(p, _)| *p).ok_or_else(denied))
            .collect::<BrokerResult<_>>()?;
        let binding = tagged_digest(
            "ratatoskr.succession.fresh/1",
            &(&statement, self, checkpoint, &members, terms),
        )?;
        let (destination, hash) = rtk_delivery::opened_space(&binding)?;
        if destination == statement.space {
            return Err(fenced());
        }
        statement.anchor.seq = self.through;
        statement.anchor.hash = hash;
        Ok(Plan {
            eligible,
            organizer,
            previous: proposal.previous,
            destination,
            opening: binding,
            statement,
            left_out: self.members.difference(&members).copied().collect(),
            members,
            settings: self.settings,
            rules,
            checkpoint,
            end: self.end,
            fork: self.fork,
            lost: None,
            later: Vec::new(),
            unheard: BTreeSet::new(),
        })
    }
}

/// The original, signed inspection and the quorum. Always verify against
/// independently known devices and policy, including on restart.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Certificate {
    pub offer: Signed<super::Offer>,
    pub ballots: Vec<Ballot>,
}

impl Certificate {
    pub fn verify(
        &self,
        policy: &SpacePolicy,
        devices: &Devices,
        signers: &Signers,
    ) -> BrokerResult<Plan> {
        let offer = self
            .offer
            .verify(&self.offer.statement.proposal.successor)?;
        let mut plan = offer
            .proposal
            .verify_fresh(policy, devices, signers, &self.ballots)?;
        plan.lost = offer.losses();
        Ok(plan)
    }
}

/// Only the signer varies between two independently checked copies.
pub fn checkpoint_digest(at: &rtk_proto::Checkpoint) -> BrokerResult<[u8; 32]> {
    Ok(tagged_digest(
        "ratatoskr.succession.mls/1",
        &(
            at.space,
            at.position,
            at.epoch,
            at.epoch_authenticator,
            &at.chain_heads,
        ),
    )?)
}

/// The replacement's reading of the original execution journal. Its head is
/// already covered by the quorum. No arguments, approval material or keys
/// travel with this report. A message position cannot date an attempt.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Work {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub page: Option<(u64, u64)>,
    /// A request split across pages occupies consecutive pages on its own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub part: Option<(u64, u64)>,
    /// The lost server left no journal. An attempt missing here was not ruled out by anybody.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unrecorded: bool,
    /// The check of the organizer's device by the operator who takes over, for an organizer whose
    /// home was the lost server too.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub home: Option<Signed<HomeCheck>>,
    pub appointment: [u8; 32],
    pub head: rtk_proto::JournalHead,
    pub attempts: Vec<OriginalAttempt>,
    /// The changes from the key that the appointment names to the one that signs this.
    #[serde(default, skip_serializing_if = "KeyLine::is_empty")]
    pub changes: KeyLine,
}

impl Work {
    /// The key that `signed` counts under, for members who appointed `successor`.
    pub fn signer(signed: &Signed<Self>, successor: VerifyingKey) -> BrokerResult<VerifyingKey> {
        let line = &signed.statement.changes;
        let key = line.last().unwrap_or(successor);
        super::signs_for(&BrokerId::from_key(&successor), line, key)?;
        signed.verify(&key)?;
        Ok(key)
    }

    /// Keep all attempts of a normal request together. Bound each signed
    /// handover even when there are more attempts than fit in a frame.
    pub fn pages(self) -> Vec<Work> {
        const LIMIT: usize = 128;
        if self.attempts.len() <= LIMIT {
            return vec![self];
        }
        let mut by_request = BTreeMap::new();
        for item in self.attempts {
            by_request
                .entry(item.request)
                .or_insert_with(Vec::new)
                .push(item);
        }
        let mut pages = Vec::new();
        let mut attempts = Vec::new();
        for group in by_request.into_values() {
            if !attempts.is_empty() && attempts.len() + group.len() > LIMIT {
                pages.push((std::mem::take(&mut attempts), None));
            }
            if group.len() <= LIMIT {
                attempts.extend(group);
            } else {
                let chunks = group.chunks(LIMIT);
                let count = chunks.len() as u64;
                for (i, chunk) in chunks.enumerate() {
                    pages.push((chunk.to_vec(), Some((i as u64 + 1, count))));
                }
            }
        }
        if !attempts.is_empty() {
            pages.push((attempts, None));
        }
        let count = pages.len() as u64;
        pages
            .into_iter()
            .enumerate()
            .map(|(i, (attempts, part))| Work {
                page: Some((i as u64 + 1, count)),
                part,
                unrecorded: self.unrecorded,
                home: self.home.clone(),
                head: self.head,
                appointment: self.appointment,
                attempts,
                changes: self.changes.clone(),
            })
            .collect()
    }
}

/// Saved only after the executor verifies the page signature, appointment
/// and exact journal head. It contains no outcome or permission to retry.
#[derive(Default, Serialize, Deserialize)]
pub struct WorkProgress {
    next: u64,
    total: u64,
    seen: BTreeSet<rtk_types::AttemptId>,
}

impl WorkProgress {
    /// Repeat from the first page to restart, or replay the last page
    /// after a lost answer. Require every attempt known to this executor.
    pub fn include(
        &mut self,
        work: &Work,
        request: rtk_types::RequestId,
        effect: rtk_types::EffectId,
        required: &[rtk_types::AttemptId],
    ) -> BrokerResult<bool> {
        let (part, total) = work.part.unwrap_or((1, 1));
        if part == 0 || part > total || total > 512 || work.attempts.len() > 128 {
            return Err(fenced());
        }
        if part == 1 {
            *self = Self {
                next: 1,
                total,
                seen: BTreeSet::new(),
            };
        }
        if self.total != total || (part != self.next && part + 1 != self.next) {
            return Err(fenced());
        }
        for item in &work.attempts {
            if item.request == request && item.effect == effect {
                self.seen.insert(item.attempt);
            }
        }
        super::check_capacity("execution attempts", self.seen.len(), MAX_ATTEMPTS)?;
        self.next = part + 1;
        if part != total {
            return Ok(false);
        }
        if !work.unrecorded && !required.iter().all(|id| self.seen.contains(id)) {
            return Err(fenced());
        }
        Ok(true)
    }
}

const MAX_ATTEMPTS: usize = 65_536;

impl Statement for Work {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.succession.work/1", KeyClass::Broker)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OriginalAttempt {
    pub request: rtk_types::RequestId,
    pub effect: rtk_types::EffectId,
    pub attempt: rtk_types::AttemptId,
    pub class: rtk_types::EffectClass,
    pub executor: DeviceId,
    pub claim_generation: rtk_types::Generation,
    pub digest: [u8; 32],
    pub epoch: u64,
    pub recorded: Option<rtk_proto::OutcomeStatus>,
    pub resolution: Option<rtk_proto::Resolution>,
}

impl OriginalAttempt {
    pub fn matches(&self, record: &Signed<rtk_proto::AttemptRecord>) -> BrokerResult<bool> {
        let r = &record.statement;
        Ok(self.request == r.request_id
            && self.effect == r.effect_id
            && self.attempt == r.attempt_id
            && self.class == r.effect_class
            && self.executor == r.executor
            && self.claim_generation == r.claim_generation
            && self.digest == attempt_digest(record)?)
    }
}

fn attempt_digest(record: &Signed<rtk_proto::AttemptRecord>) -> BrokerResult<[u8; 32]> {
    Ok(tagged_digest("ratatoskr.succession.attempt/1", record)?)
}

pub(crate) async fn original_work(
    evidence: &impl rtk_store::JournalStore,
    head: rtk_proto::JournalHead,
    plan: &Plan,
) -> BrokerResult<Work> {
    use rtk_proto::EvidenceEvent;
    let mut at = rtk_proto::JournalHead::genesis(rtk_proto::Scope::Space(plan.statement.space));
    let mut positions = BTreeMap::new();
    let mut epochs = BTreeMap::new();
    let mut attempts = Vec::new();
    while at.position < head.position {
        // Never read a later resolution into a report of the appointment prefix.
        let count = (head.position - at.position).min(128);
        let entries = evidence
            .read_from(at.scope, at.position + 1, count as _)
            .await?;
        if entries.is_empty() {
            return Err(fenced());
        }
        at = rtk_proto::verify_chain(&at, &entries)?;
        for entry in entries {
            match crate::endpoint_evidence::evidence_event(&entry)? {
                Some(EvidenceEvent::Attempt(event)) => {
                    let record = event.record();
                    let r = &record.statement;
                    if positions
                        .insert((r.effect_id, r.attempt_id), attempts.len())
                        .is_some()
                    {
                        return Err(fenced());
                    }
                    super::check_capacity("execution attempts", attempts.len() + 1, MAX_ATTEMPTS)?;
                    attempts.push(OriginalAttempt {
                        request: r.request_id,
                        effect: r.effect_id,
                        attempt: r.attempt_id,
                        class: r.effect_class,
                        executor: r.executor,
                        claim_generation: r.claim_generation,
                        digest: attempt_digest(record)?,
                        epoch: *epochs.get(&r.effect_id).unwrap_or(&0),
                        recorded: None,
                        resolution: None,
                    });
                }
                Some(EvidenceEvent::Outcome(outcome)) => {
                    let r = outcome.statement;
                    let index = positions
                        .get(&(r.effect_id, r.attempt_id))
                        .ok_or_else(fenced)?;
                    let item = &mut attempts[*index];
                    if item.request != r.request_id
                        || !r.matches_holder(item.executor, item.claim_generation, item.class)
                        || item.recorded.replace(r.status).is_some()
                    {
                        return Err(fenced());
                    }
                }
                Some(EvidenceEvent::Reconciliation(result)) => {
                    let r = result.statement;
                    if let Some(epoch) = r.next_attempt_epoch {
                        epochs.insert(r.effect_id, epoch);
                        super::check_capacity("execution epochs", epochs.len(), MAX_ATTEMPTS)?;
                    }
                    // A decision about a journal gap may name no existing attempt.
                    if let Some(index) = positions.get(&(r.effect_id, r.attempt_id)) {
                        let item = &mut attempts[*index];
                        if item.request != r.request_id {
                            return Err(fenced());
                        }
                        item.resolution = Some(r.resolution);
                    }
                }
                Some(EvidenceEvent::ApprovalConsumption(_)) | None => {}
            }
        }
    }
    if !super::agrees(at, head) {
        return Err(fenced());
    }
    Ok(Work {
        unrecorded: false,
        home: None,
        page: None,
        part: None,
        appointment: plan.statement.anchor.hash,
        head,
        attempts,
        changes: KeyLine::default(),
    })
}

pub type Inspection = (Plan, Vec<Signed<Work>>);

/// One device speaks only for its own principal. This is also the
/// existing member-recovery agreement, with a distinct plan digest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryAgreement {
    pub plan: [u8; 32],
    pub principal: PrincipalId,
    pub device: DeviceId,
    pub expires: Timestamp,
    /// After a loss of the stores: the deletions that this device can prove, each signed by the lost
    /// server, for members whom it had not told yet.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deletions: Vec<Signed<rtk_proto::Tombstone>>,
}
impl Statement for RecoveryAgreement {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.sdk.reinitialization", KeyClass::Device)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Assembly {
    pub certificate: Certificate,
    pub agreements: Vec<Signed<RecoveryAgreement>>,
}

impl Plan {
    pub fn agreement_id(&self) -> BrokerResult<[u8; 32]> {
        // The operator checks agreements without ever seeing the changes, to which `rules` commits.
        let mut plan = self.clone();
        plan.later.clear();
        plan.unheard.clear();
        Ok(tagged_digest("ratatoskr.succession.participants/1", &plan)?)
    }

    pub fn verify_agreements(
        &self,
        devices: &Devices,
        agreements: &[Signed<RecoveryAgreement>],
        now: Timestamp,
    ) -> BrokerResult<()> {
        if agreements.len() != self.members.len() {
            return Err(denied());
        }
        let expected = self.agreement_id()?;
        let mut seen = BTreeSet::new();
        for signed in agreements {
            let claim = &signed.statement;
            let key = super::bound(devices, claim.principal, claim.device).ok_or_else(denied)?;
            signed.verify(key)?;
            if claim.plan != expected
                || !self.members.contains(&claim.principal)
                || claim.expires <= now
                || !seen.insert(claim.principal)
            {
                return Err(denied());
            }
        }
        Ok(())
    }

    /// The agreed devices as the new group starts with them. Its organizer comes first and has the
    /// plain device number. Nobody knows yet who comes first of two others that share one.
    pub(crate) fn participants(
        &self,
        devices: &Devices,
        agreements: &[Signed<RecoveryAgreement>],
    ) -> BrokerResult<Devices> {
        let people: Vec<_> = agreements
            .iter()
            .map(|signed| (signed.statement.principal, signed.statement.device))
            .collect();
        starting(devices, self.organizer, &people).ok_or_else(denied)
    }
}

fn starting(
    devices: &Devices,
    organizer: PrincipalId,
    people: &[(PrincipalId, DeviceId)],
) -> Option<Devices> {
    people
        .iter()
        .map(|&(person, device)| {
            let key = super::bound(devices, person, device)?;
            let shared = people.iter().any(|&(p, d)| d == device && p != person);
            let place = if shared && person != organizer {
                crate::wire::qualified_device(person, device)
            } else {
                device
            };
            Some((place, (person, *key)))
        })
        .collect()
}

/// A checked roster held by the proposed operator. It confers no lease.
/// The signed date records when the agreements were still current.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct Accepted {
    pub plan: Plan,
    pub assembly: Assembly,
    pub at: Timestamp,
}

impl Statement for Accepted {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.succession.accepted/1", KeyClass::Broker)
    }
}

pub(crate) fn accepted(
    path: &std::path::Path,
    keys: &crate::BrokerKeys,
    space: SpaceId,
) -> BrokerResult<Option<Accepted>> {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(crate::BrokerError::Config(e.to_string())),
    };
    let signed: Signed<Accepted> = crate::wire::decode(&bytes)?;
    keys.own_signer(&signed)?;
    let record = &signed.statement;
    if record.plan.statement.space != space || !keys.is_own_id(&record.plan.statement.new_broker) {
        return Err(fenced());
    }
    Ok(Some(signed.statement))
}

pub use rtk_proto::endpoint_feeds::HomeCheck;

/// Only the consenting organizer can bind the agreed destination to the
/// new public policy commitment and main thread. No MLS secret is exported.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Opening {
    pub source: SpaceId,
    pub agreement: [u8; 32],
    pub device: DeviceId,
    pub binding: [u8; 32],
    pub home: Signed<HomeCheck>,
}

impl Opening {
    /// Check at the old writer's retirement, even on a later Welcome.
    pub fn check_home(&self, key: &VerifyingKey, at: Timestamp) -> BrokerResult<()> {
        if !self
            .home
            .verify(key)?
            .current(self.agreement, self.device, at)
        {
            return Err(crate::BrokerError::refused(Outcome::PolicyInputStale));
        }
        Ok(())
    }
}

impl Statement for Opening {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.succession.opening/1", KeyClass::Device)
    }
}

/// Returned only after the old scope is fenced and the new roster committed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Receipt {
    pub installed: Signed<super::Installed>,
    pub remaining: BTreeMap<String, crate::budget::BudgetSlice>,
    pub opening: Signed<Opening>,
    pub destination: SpaceId,
    pub generation: rtk_types::Generation,
    pub at: Timestamp,
}
impl Statement for Receipt {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.succession.opened/1", KeyClass::Broker)
    }
}

impl Plan {
    /// Keep the old header ceilings without giving the organizer the
    /// broker's ordinary space-creation privileges. Only the balance
    /// certified at retirement may be spent in this namespace.
    pub fn initial_header(
        &self,
        old: &SpacePolicy,
        remaining: &BTreeMap<String, crate::budget::BudgetSlice>,
    ) -> BrokerResult<SpacePolicy> {
        let mut header = old.clone();
        header.generation = rtk_types::Generation(1);
        header.succession = None;
        header.card = None;
        header.awaiting_card = false;
        header.visibility = rtk_types::Discoverability::Private;
        header.join_mode = rtk_proto::JoinMode::InviteOnly;
        if remaining.len() != old.budgets.len()
            || remaining.iter().any(|(name, slice)| {
                old.budgets.get(name).is_none_or(|limit| {
                    slice.ceiling > limit.ceiling || slice.concurrency > limit.concurrency
                })
            })
        {
            return Err(denied());
        }
        header.budgets.clone_from(remaining);
        for p in &self.left_out {
            header.assignments.insert(*p, BTreeSet::new());
        }
        header.validate(self.destination)?;
        Ok(header)
    }
}

/// Resolve an E2 call in its original journal. This operation carries no
/// request body, new claim, spending authority or instruction to execute.
pub const SETTLE: &str = "succession.settle";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Settlement {
    pub source: SpaceId,
    pub destination: SpaceId,
    pub agreement: [u8; 32],
    pub attempt_digest: [u8; 32],
    pub record: Signed<rtk_proto::ReconciliationRecord>,
}

impl Statement for Settlement {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.succession.settlement/1", KeyClass::Device)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_second_holder_of_a_device_number_can_open_the_new_group() {
        let number = DeviceId::from_bytes([7; 16]);
        let key = |seed| {
            let mut rng = rtk_crypto::SeededRng::from_seed([seed; 32]);
            rtk_crypto::SigningKey::generate(&mut rng, KeyClass::Device).verifying_key()
        };
        let [first, second, third] = [1, 2, 3].map(|n| PrincipalId::from_bytes([n; 16]));
        let old = |person| crate::wire::qualified_device(person, number);
        // In the old group the first person had the plain number.
        let held = Devices::from([
            (number, (first, key(1))),
            (old(second), (second, key(2))),
            (old(third), (third, key(3))),
        ]);
        let people = [first, second, third].map(|person| (person, number));
        let new = starting(&held, second, &people).unwrap();
        // In the new one the organizer has it, and nobody is found under anybody else's key.
        assert_eq!(new.get(&number), Some(&(second, key(2))));
        assert_eq!(new.len(), 3);
        for (person, seed) in [(first, 1), (second, 2), (third, 3)] {
            assert_eq!(
                crate::succession::bound(&new, person, number),
                Some(&key(seed))
            );
        }
        let stranger = PrincipalId::from_bytes([4; 16]);
        assert!(starting(&held, second, &[(stranger, number)]).is_none());
        // Without a shared number nothing is stored differently than before.
        let other = DeviceId::from_bytes([8; 16]);
        let plain = Devices::from([(number, (first, key(1))), (other, (second, key(2)))]);
        let same = starting(&plain, first, &[(first, number), (second, other)]);
        assert_eq!(same, Some(plain));
    }
}
