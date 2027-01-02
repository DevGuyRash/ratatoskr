//! Space succession from the intact, jointly verified tip (PRD §§18.2, 18.4, 19, C3).
//! The operator gives the replacement the surviving stores. No request carries a roster.
//! See docs/notes/succession.md for the trust boundary and unsupported recovery cases.

pub(crate) mod burns;
pub mod fresh;
pub mod lost;
pub(crate) mod own_keys;
pub(crate) mod switch;

use std::collections::{BTreeMap, BTreeSet};

use rtk_crypto::{ComputePool, KeyClass, StatementClass, VerifyingKey};
use rtk_delivery::{
    Anchor, SuccessionPolicy, SuccessionQuorum, SuccessionSigner, SuccessionStatement,
    SuccessionVote, verify_succession,
};
use rtk_env::log::{Step, note};
use rtk_identity::MembershipLock;
use rtk_proto::{
    AuthorityEvent, BrokerId, DedupKey, DeliveryAnnotation, JournalHead, Scope, Signed, Statement,
    tagged_digest,
};
use rtk_store::{
    ApplyTxn, JournalApplier, JournalKind, JournalStore, SequencedTxn, SequencerLease, StateTable,
    pending_transfer,
};
use rtk_types::{
    DeviceId, Generation, HeaderDigest, Outcome, PrincipalId, Seq, SpaceId, Timestamp,
};
use serde::{Deserialize, Serialize};

use crate::blob::succession::Files;
use crate::journal::{AuthorityData, Journals, SpaceState, policy_key, space_state_key};
use crate::keys::KeyLine;
use crate::wire::{LogRecord, Roster, decode, encode, state_key};
use crate::{BrokerError, BrokerResult, ServingMode, SpacePolicy};

fn denied() -> BrokerError {
    BrokerError::refused(Outcome::PolicyDenied)
}
#[track_caller]
fn fenced() -> BrokerError {
    BrokerError::refused(Outcome::Fenced)
}

/// Why the local history cannot support an appointment at the proposed
/// position. Two unequal lengths alone are not evidence of equivocation.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum HistoryGap {
    #[error(
        "This principal votes from its first current roster slot ({device}). Use that device, or retire it in the home authority and remove its old admission before making another inspection."
    )]
    VotingDevice { device: DeviceId },
    #[error(
        "The published threshold of {required} is no longer an attainable majority of the {members} current administrators. The current authority must publish a new threshold. The operator cannot change it during an appointment."
    )]
    Electorate { required: usize, members: usize },
    #[error(
        "Recovery needs more than {limit} {index}. The operator must keep the complete stores and use a server with a larger recovery limit. Do not trim either journal or repeat outside work."
    )]
    Capacity { index: &'static str, limit: usize },
    #[error(
        "A later server already served another conversation from these stores. Move that conversation to this replacement first, then inspect this one again."
    )]
    EarlierServer,
    #[error(
        "The lost server had replaced its signing key, and this device had not heard of it. Independent witnesses confirm such a change, and only the server could show their word. Ask its operator for the signed change and take it with rtkd server follow-keys. Then try again."
    )]
    ServerKey,
    #[error(
        "Start the original server once to finish the partner return and record its evidence gaps. Stop it before attempting succession again."
    )]
    PartnerReturn,
    #[error(
        "The declared auditor is missing. Include the auditor and obtain their agreement. The members cannot drop an audit requirement during recovery."
    )]
    Auditor,
    #[error(
        "Guest access depends on an old link and its thread limits. Leave guests out of this appointment. They cannot join the recovered group later. To include them, start another group on a working home service and invite them there."
    )]
    Guest,
    #[error(
        "The roster includes a member whose authority was revoked. Exclude them from this appointment. A direct pair needs both people in good standing."
    )]
    RevokedMember,
    #[error(
        "The group is still a read-only archive on this device. Ask the operator for the opening receipt and the organizer for your Welcome. Use rtk space recover to enter. The organizer uses the activate step."
    )]
    Prepared,
    #[error(
        "The quorum left you out of this appointment. You cannot join the recovered group later. To continue together, start another group on a working home service and invite the others there."
    )]
    LeftOut,
    #[error(
        "This checkpoint would leave out positions {first} through {last}. An intact move cannot discard them. Keep both journals and ask for a new inspection of the full history. If the end is lost, use rtk space recover to compare histories for a fresh group."
    )]
    Discard { first: u64, last: u64 },
    #[error(
        "This copy is missing positions {first} through {last}. Keep the full history. If this is a device, ask a caught-up member to run rtk bundle export --space SPACE --after N --output-dir DIR with N just before the first missing position. Transfer the files privately and run rtk bundle import --file FILES in order. Then try again. If the server is behind, its operator must restore the complete stores. If the end is lost, use rtk space recover to compare histories for a fresh group."
    )]
    Behind { first: u64, last: u64 },
    #[error(
        "The signed record here and the proposed history first differ at position {position} in the stretch this device can check. Keep both versions. Compare signed records with the other members before trusting either history. Use rtk space recover to agree on the last common checkpoint for a fresh group."
    )]
    Different { position: u64 },
    #[error(
        "The server signed conflicting records. Keep both records and alert the other members and the operator. Do not install saved votes. Compare the histories through a point no later than position {last_before}. This limit does not prove agreement. Use rtk space recover for a fresh encrypted group. Before the quorum appoints a different eligible server, each remaining member must agree separately to the last verified common checkpoint and the exact membership."
    )]
    Conflict { last_before: u64 },
    #[error(
        "Position {position} cannot be verified in this copy. Ask the operator for the complete permitted history. A later matching message cannot fill this gap. Never restore burned content."
    )]
    Unverified { position: u64 },
    #[error(
        "This device has received later messages that it cannot yet put in order. Ask the operator for the missing signed history before voting. A fresh group also needs the gap resolved before rtk space recover can compare histories."
    )]
    Buffered,
    #[error(
        "The proposed execution evidence does not preserve this device’s verified journal through entry {position}. Ask the operator for the original journal and its verified continuation. Do not repeat outside work."
    )]
    Evidence { position: u64 },
    #[error(
        "Position {position} may have changed who belongs or who decides. Ask the members for a verified record of the policy and roles at the common checkpoint. This build cannot recover them from a later policy."
    )]
    Governance { position: u64 },
    #[error(
        "The rules of this conversation changed after position {position}, and not every device has that change. Repeat the rebuild step with \"through\" set to {position}. Have the operator sign the new description, and compare again."
    )]
    Rules { position: u64 },
    #[error(
        "{changes} changes of this conversation's rules came after the point that everybody has. This device keeps the rules from before {kept} changes, so it can no longer tell which rules held at that point. That is the reason why the conversation cannot go on from there. Start a new conversation and keep this one to read."
    )]
    TooManyChanges { changes: usize, kept: usize },
    #[error(
        "This device knows of a change at position {position} that takes something away, and the comparison leaves it out. Run the history step on this device too, and give its text to whoever compares, together with the voters' texts."
    )]
    Later { position: u64 },
    #[error(
        "Device {device} came into this conversation, got its present key or was removed after the agreed point. Without the old server nobody can answer for it. Agree from a device that all of you already knew then."
    )]
    NewDevice { device: DeviceId },
    #[error(
        "A later change took this server off the list of replacements. Choose another server that is still on the list."
    )]
    Withdrawn,
    #[error(
        "This conversation is joined to another service by a bridge, and it cannot go on without the old server's stores. Start a new conversation on a working server and attach the bridge again there. The old conversation stays readable on the devices."
    )]
    Bridge,
    #[error(
        "The members cannot verify the signed admission checkpoint at position {position}. Ask the voting devices for their original checked Welcome records. A later join cannot establish missing earlier history."
    )]
    Admission { position: u64 },
}

impl rtk_types::HasOutcome for HistoryGap {
    fn outcome(&self) -> Outcome {
        match self {
            Self::Electorate { .. } | Self::VotingDevice { .. } => Outcome::PolicyDenied,
            Self::Capacity { .. } => Outcome::Overloaded,
            Self::EarlierServer => Outcome::Fenced,
            Self::PartnerReturn => Outcome::JournalUnavailable,
            Self::ServerKey => Outcome::PolicyInputStale,
            Self::Guest | Self::RevokedMember | Self::Auditor => Outcome::PolicyDenied,
            Self::Prepared => Outcome::CapabilityAbsent,
            Self::LeftOut => Outcome::NotAdmitted,
            Self::Withdrawn | Self::NewDevice { .. } => Outcome::PolicyDenied,
            Self::Bridge => Outcome::CapabilityAbsent,
            Self::TooManyChanges { .. } => Outcome::Fenced,
            Self::Rules { .. } => Outcome::PolicyInputStale,
            Self::Later { .. } => Outcome::DependencyMissing,
            Self::Different { .. } => Outcome::HeaderMismatch,
            Self::Unverified { .. } | Self::Admission { .. } => Outcome::DependencyMissing,
            Self::Behind { .. }
            | Self::Discard { .. }
            | Self::Conflict { .. }
            | Self::Buffered
            | Self::Governance { .. }
            | Self::Evidence { .. } => Outcome::Fenced,
        }
    }

    fn explanation(&self) -> Option<String> {
        Some(self.to_string())
    }
}

/// The only restorable checkpoint is the entire verified log. A shorter
/// checkpoint would reuse positions that still name deduplication, burns,
/// read counters and links (§18.4, §19). Never derive a new tip from a vote.
pub fn require_intact_tip(held: Seq, proposed: Seq) -> Result<(), HistoryGap> {
    match held.cmp(&proposed) {
        std::cmp::Ordering::Greater => Err(HistoryGap::Discard {
            first: proposed.0 + 1,
            last: held.0,
        }),
        std::cmp::Ordering::Less => Err(HistoryGap::Behind {
            first: held.0 + 1,
            last: proposed.0,
        }),
        std::cmp::Ordering::Equal => Ok(()),
    }
}

/// A fresh proof of the shared checkpoint from the server named in the plan.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Offer {
    pub checked_at: Timestamp,
    pub epoch: u64,
    pub generations: BTreeMap<DeviceId, u64>,
    pub proposal: Proposal,
    /// The files this server would withhold if the space moved at the time of the check
    /// (§18.4). Absent where nobody looked at the files.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub files: Option<crate::blob::FileRecovery>,
    /// How many journal entries and messages the former server's audit log never went through. This
    /// server adds what they show after the move, marked as recorded late (§18.4).
    #[serde(default, skip_serializing_if = "rtk_proto::compat::is_zero")]
    pub unaudited: u64,
    /// Where the former servers changed their keys: that the earlier keys had vouched for the
    /// positions that members' history reports name one by one. Somebody who came later never held
    /// those of the others, and the lost server can't be asked any more.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub vouched: Vec<crate::cut::CutProof>,
    /// The lost server left no stores. A member rebuilt the inspection, and this operator agreed to
    /// take over what it shows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lost: Option<Box<lost::LostSpace>>,
}
impl Statement for Offer {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.succession.offer", KeyClass::Broker)
    }
}

/// The same rule in the members' sealed policy and the broker's policy projection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Plan {
    pub origin: VerifyingKey,
    pub brokers: BTreeSet<BrokerId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<AdministratorVote>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pair: Option<PairRule>,
}

/// Fixed at creation. The represented voter's enrollment never adds a member.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairRule {
    pub bridge: PrincipalId,
    pub counterpart: PrincipalId,
    pub represented: Option<(PrincipalId, DeviceId, VerifyingKey)>,
    pub home: BrokerId,
    pub binding: [u8; 32],
}

/// The bridge attests to its continuing home service, original link and completed
/// admission. This signature cannot count as a vote. No notebook data travels.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Continuity {
    pub device: DeviceId,
    pub checked_at: Timestamp,
    pub previous: VerifyingKey,
    pub prior: Option<Signed<Installed>>,
    pub plan: Plan,
    pub statement: SuccessionStatement,
    /// What the operator's inspection said about the files ([`Offer::files`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub files: Option<crate::blob::FileRecovery>,
    /// The key changes that the proposal shows ([`Proposal::changes`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub changes: Vec<KeyLine>,
}
impl Continuity {
    /// The first report starts at the pin. Every later one carries the
    /// predecessor's installation receipt, including its exact prior ballot.
    pub fn predecessor(&self) -> BrokerResult<BrokerId> {
        let previous = BrokerId::from_key(&self.previous);
        let named = Named::of(&self.changes, self.previous)?;
        let new_broker = self.statement.new_broker;
        let successor = self
            .changes
            .iter()
            .filter_map(KeyLine::last)
            .find(|key| BrokerId::from_key(key) == new_broker);
        let eligible = match successor {
            Some(key) => Named::of(&self.changes, key)?.is_one_of(&self.plan.brokers),
            None => self.plan.brokers.contains(&new_broker),
        };
        if !eligible {
            return Err(denied());
        }
        match &self.prior {
            None if named.is(&BrokerId::from_key(&self.plan.origin)) => {}
            Some(proof) if named.is_one_of(&self.plan.brokers) => {
                let prior = Installed::verify(proof)?;
                if prior.space != self.statement.space
                    || !named.is(&prior.new_broker)
                    || prior.generation >= self.statement.generation
                    || prior.anchor.seq > self.statement.anchor.seq
                {
                    return Err(fenced());
                }
            }
            _ => return Err(fenced()),
        }
        if previous == self.statement.new_broker {
            return Err(fenced());
        }
        Ok(previous)
    }
}
impl Statement for Continuity {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.pair.continuity", KeyClass::Device)
    }
}

pub const CONTINUITY_WINDOW: rtk_types::DurationMs = rtk_types::DurationMs::from_mins(5);

/// A command file carries at most one vote and its prerequisite.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PairBallot {
    pub vote: SuccessionVote,
    pub continuity: Signed<Continuity>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdministratorVote {
    pub principals: BTreeSet<PrincipalId>,
    pub required: usize,
}

impl Plan {
    /// The exact succession rule in a member's signed grants, including the membership lock.
    pub fn custody_commitment(&self, lock: &MembershipLock) -> BrokerResult<[u8; 32]> {
        Ok(tagged_digest(
            "ratatoskr.custody.succession/1",
            &(self, lock),
        )?)
    }

    pub fn quorum(&self, lock: &MembershipLock) -> BrokerResult<SuccessionQuorum> {
        if let Some(pair) = &self.pair {
            let represented = pair.represented.map(|(p, _, _)| p);
            let valid = match (lock, represented) {
                (
                    MembershipLock::UnlinkedBridgedPair {
                        bridge,
                        counterpart,
                    },
                    None,
                ) => (*bridge, *counterpart) == (pair.bridge, pair.counterpart),
                (MembershipLock::BridgedPair { parties }, Some(person)) => {
                    *parties == BTreeSet::from([pair.bridge, pair.counterpart, person])
                }
                _ => false,
            };
            if !valid
                || self.group.is_some()
                || pair.home == BrokerId::from_key(&self.origin)
                || self.brokers.contains(&pair.home)
            {
                return Err(denied());
            }
            return Ok(SuccessionQuorum::Bridged {
                bridge: pair.bridge,
                counterpart: pair.counterpart,
                represented,
            });
        }
        match (lock, &self.group) {
            (MembershipLock::Pair { first, second }, None) => Ok(SuccessionQuorum::Direct {
                first: *first,
                second: *second,
            }),
            (MembershipLock::None, Some(group)) if group.required <= MAX_VOTES => {
                Ok(SuccessionQuorum::Admins {
                    principals: group.principals.clone(),
                    k: group.required,
                })
            }
            _ => Err(denied()),
        }
    }

    /// Keep the k that the policy published. The electorate is the current
    /// holders of the right at the inspected decision (§12.2, §18.4).
    pub fn electorate(&mut self, principals: BTreeSet<PrincipalId>) -> BrokerResult<()> {
        let group = self.group.as_mut().ok_or_else(denied)?;
        let members = principals.len();
        let required = group.required;
        if required > members || required <= members / 2 {
            rtk_env::log::note!(
                Refused,
                rtk_env::log::Step::Admission,
                "published threshold cannot form a current majority",
                members,
                required
            );
            return Err(HistoryGap::Electorate { members, required }.into());
        }
        if group.principals != principals {
            rtk_env::log::note!(
                Info,
                rtk_env::log::Step::Admission,
                "retaining the published threshold with the current administrators",
                members,
                required
            );
            group.principals = principals;
        }
        Ok(())
    }

    /// The signed set still has to match when the fence changes hands.
    pub fn check_administrators(
        &self,
        policy: &SpacePolicy,
        devices: &Devices,
        at: Timestamp,
    ) -> BrokerResult<()> {
        if let Some(group) = &self.group {
            let actual = devices
                .values()
                .map(|(principal, _)| *principal)
                .filter(|principal| {
                    crate::policy::holds(
                        &policy.rights_at(*principal, at),
                        crate::policy::rights::ADMIN,
                    )
                })
                .collect::<BTreeSet<_>>();
            if actual != group.principals {
                return Err(denied());
            }
        }
        Ok(())
    }

    /// The brokers this plan names, with the present name of `successor` if `lines` show that a
    /// key named here led to it.
    pub fn eligible(
        &self,
        lines: &[KeyLine],
        successor: VerifyingKey,
    ) -> BrokerResult<BTreeSet<BrokerId>> {
        let mut brokers = self.brokers.clone();
        if Named::of(lines, successor)?.is_one_of(&brokers) {
            brokers.insert(BrokerId::from_key(&successor));
        }
        Ok(brokers)
    }

    pub fn rule(&self) -> String {
        if let Some(pair) = &self.pair {
            return if pair.represented.is_some() {
                "The counterpart and the linked person must agree. The bridge cannot vote."
            } else {
                "The counterpart must agree. The bridge cannot vote."
            }
            .into();
        }
        match &self.group {
            Some(group) => format!(
                "{} of the {} current administrators must agree.",
                group.required,
                group.principals.len()
            ),
            None => "Both people must agree.".into(),
        }
    }

    pub fn validate(&self, lock: &MembershipLock) -> BrokerResult<()> {
        self.quorum(lock)?.required()?;
        if self.brokers.is_empty()
            || self.brokers.len() > 8
            || self.brokers.contains(&BrokerId::from_key(&self.origin))
        {
            return Err(denied());
        }
        Ok(())
    }
}

/// Only metadata digests travel to voters. Every position must be
/// accounted for, including messages erased under a verified burn.
/// Pages are this long near the end, where somebody may have missed something.
pub const PAGE: usize = 128;
/// Older ones are longer, so that the inspection of an old conversation stays small. Somebody whose
/// copy ends in the middle of a page lowers the agreed position to its beginning.
pub const LARGEST_PAGE: usize = 512;

/// How long a page may get that ends `after` positions before the end: at most a part in 64 of what
/// somebody who stopped there has missed anyway.
fn page_limit(after: u64) -> usize {
    usize::try_from(after / 64).map_or(LARGEST_PAGE, |part| part.clamp(PAGE, LARGEST_PAGE))
}

/// Bound whole indexes independently of the size of one transport page.
/// Stop before certifying a partial inspection, even on a retry.
pub fn check_capacity(index: &'static str, used: usize, limit: usize) -> Result<(), HistoryGap> {
    if used > limit {
        rtk_env::log::note!(
            Refused,
            rtk_env::log::Step::Broker,
            "recovery index exceeds its limit, keep the complete stores",
            count = used,
            limit = limit
        );
        return Err(HistoryGap::Capacity { index, limit });
    }
    Ok(())
}
// Retain exact position comparisons for recent disagreements, including
// an incomplete final page and the last two completed pages.
const RECENT: usize = 2 * PAGE;
/// Keep the signed proof inside the bounded command and session frames.
pub const MAX_VOTES: usize = 128;

/// A server by every key it had, as signed changes prove them. A plan names a server by the key of
/// its day, and it stays the same server after a change. A key that somebody else signed a change
/// for is held against what the reader already followed (`server_keys` in the SDK and the
/// custodian, [`crate::keys::Former`] here).
struct Named<'a> {
    present: BrokerId,
    line: Option<&'a KeyLine>,
}

impl Plan {
    /// Whether the plan names the server that has `key` now, under any key of its signed `line`.
    pub fn allows(&self, line: &KeyLine, key: VerifyingKey) -> BrokerResult<bool> {
        Ok(self.name_of(std::slice::from_ref(line), key)?.is_some())
    }

    /// The name that the plan has for the server that `key` is the present key of.
    pub fn name_of(&self, lines: &[KeyLine], key: VerifyingKey) -> BrokerResult<Option<BrokerId>> {
        let named = Named::of(lines, key)?;
        Ok(self.brokers.iter().find(|id| named.is(id)).copied())
    }

    /// Let `rule` count the receipts by which servers of this plan released one of `votes` from an
    /// earlier decision. Each can have changed its key since the plan or since that decision.
    pub fn count_releases(
        &self,
        votes: &[SuccessionVote],
        rule: &mut SuccessionPolicy,
    ) -> BrokerResult<()> {
        for receipt in votes
            .iter()
            .filter_map(|vote| vote.statement.retirement.as_ref())
        {
            let released = &receipt.statement;
            let name = released.decision.new_broker;
            let line = KeyLine::decode(&released.changes)?;
            let named = Named::of(std::slice::from_ref(&line), released.server)?;
            if named.is(&name) && named.is_one_of(&self.brokers) {
                rule.released_by
                    .insert((name, BrokerId::from_key(&released.server)));
            }
        }
        Ok(())
    }
}

impl<'a> Named<'a> {
    fn of(lines: &'a [KeyLine], present: VerifyingKey) -> BrokerResult<Self> {
        let line = lines.iter().find(|line| line.last() == Some(present));
        if let Some((line, first)) = line.and_then(|line| Some((line, line.first()?))) {
            line.since(&first)?;
        }
        Ok(Self {
            present: BrokerId::from_key(&present),
            line,
        })
    }

    fn is(&self, id: &BrokerId) -> bool {
        self.present == *id || self.line.is_some_and(|line| line.names(id))
    }

    fn is_one_of(&self, ids: &BTreeSet<BrokerId>) -> bool {
        ids.iter().any(|id| self.is(id))
    }
}

/// A candidate checkpoint. Both principals independently reconstruct the statement.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Proposal {
    pub selection: rtk_delivery::VoterSelection,
    pub space: SpaceId,
    pub previous: BrokerId,
    pub successor: VerifyingKey,
    pub authority: JournalHead,
    pub evidence: JournalHead,
    /// The end of each complete page and the digest of all its positions.
    /// Both the pages and the individual tail are in the signed anchor.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub pages: BTreeMap<Seq, [u8; 32]>,
    pub history: Vec<[u8; 32]>,
    /// The signed key changes of the former server and of its successor, where one of them had
    /// replaced a key. The plan may name either by an older one.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub changes: Vec<KeyLine>,
    /// Where the former server changed its key: what its new key signed of who may appoint another
    /// server. Custodians need it if the server was lost before it told a member.
    #[serde(default, skip_serializing_if = "Vec::is_empty", with = "serde_bytes")]
    pub custody_page: Vec<u8>,
    /// A member rebuilt this from its own copy, because the server left no stores. It came after
    /// this position and says nothing about what was there through it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rebuilt: Option<Seq>,
}

pub type Devices = BTreeMap<DeviceId, (PrincipalId, VerifyingKey)>;

/// The key an appointment bound to this person's device. Two people can share a device
/// number, so the second of them has a slot of their own.
pub(crate) fn bound(
    devices: &Devices,
    person: PrincipalId,
    device: DeviceId,
) -> Option<&VerifyingKey> {
    place(devices, person, device).map(|slot| &devices[&slot].1)
}

/// Where `devices` holds this person's device.
pub(crate) fn place(devices: &Devices, person: PrincipalId, device: DeviceId) -> Option<DeviceId> {
    [device, crate::wire::qualified_device(person, device)]
        .into_iter()
        .find(|slot| devices.get(slot).is_some_and(|(p, _)| *p == person))
}

/// Every participant derives the same single voting leaf from the
/// ordered roster bound to the anchor. Other leaves may follow.
pub fn voting_device(devices: &Devices, person: PrincipalId) -> BrokerResult<DeviceId> {
    devices
        .iter()
        .find_map(|(id, (p, _))| (*p == person).then_some(*id))
        .ok_or_else(denied)
}

/// A ballot can circulate freely. Withdrawing it needs a separate
/// signature of the same voting device.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RetireVote(pub SuccessionVote);

impl Statement for RetireVote {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.succession.retire-vote/1", KeyClass::Device)
    }
}

/// The voted decision and the quorum signatures, retained through the journal commit.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Appointment {
    pub statement: SuccessionStatement,
    pub votes: Vec<SuccessionVote>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub continuity: Option<Signed<Continuity>>,
    /// The changes of the successor's key between the vote and the installation. The voters named it
    /// by the key it had then, and the stores name it by the one it installed with.
    #[serde(default, skip_serializing_if = "KeyLine::is_empty")]
    pub changes: KeyLine,
}

/// The successor acknowledges the exact statement only after applying it. The last part has the
/// changes that lead from the key that the voters named to the one that signs here. It is empty
/// where both are the same. The log is where this server enters its later key changes, so that
/// whoever accepts it here follows them like those of the home (§7.6).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Installed(
    pub SuccessionStatement,
    pub Timestamp,
    pub VerifyingKey,
    pub KeyLine,
    pub crate::ServerLog,
);

impl Installed {
    pub(crate) fn by(
        statement: SuccessionStatement,
        at: Timestamp,
        keys: &crate::BrokerKeys,
    ) -> BrokerResult<Self> {
        let changes = keys.as_named(&statement.new_broker)?.since;
        Ok(Self(
            statement,
            at,
            keys.verifying_key(),
            changes,
            keys.log(),
        ))
    }

    /// The other endpoint may have appointed a different eligible broker.
    /// Authenticate the signed key against the broker ID before comparison.
    /// Whoever followed a change of these keys itself holds `proof`'s line against that.
    pub fn verify(proof: &Signed<Self>) -> BrokerResult<&SuccessionStatement> {
        let installed = proof.verify(&proof.statement.2)?;
        signs_for(&installed.0.new_broker, &installed.3, installed.2)?;
        Ok(&installed.0)
    }

    /// The changes since the vote, where there were any.
    pub fn changes(&self) -> Option<&KeyLine> {
        Some(&self.3).filter(|line| !line.is_empty())
    }

    /// The key that the voters named the server by.
    pub fn voted_key(&self) -> VerifyingKey {
        self.3
            .first()
            .filter(|key| BrokerId::from_key(key) == self.0.new_broker)
            .unwrap_or(self.2)
    }
}

/// Whether the server that `receipt`'s decision names signed it, under that key or a later one.
pub fn check_release(receipt: &Signed<rtk_delivery::Retirement>) -> BrokerResult<()> {
    let released = receipt.verify(&receipt.statement.server)?;
    let line = KeyLine::decode(&released.changes)?;
    signs_for(&released.decision.new_broker, &line, released.server)
}

/// Whether `key` answers for the server that a decision names as `id`: it is the key of that name,
/// or `line` shows by signed changes that it came after it.
fn signs_for(id: &BrokerId, line: &KeyLine, key: VerifyingKey) -> BrokerResult<()> {
    let named = Named::of(std::slice::from_ref(line), key)?;
    if !named.is(id) || (named.line.is_none() && !line.is_empty()) {
        return Err(denied());
    }
    Ok(())
}
impl Statement for Installed {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.succession.installed", KeyClass::Broker)
    }
}

/// What a change of server commits to of a message, from the annotation it was delivered with.
pub fn commitment(annotation: &DeliveryAnnotation) -> BrokerResult<[u8; 32]> {
    item(
        annotation.space,
        annotation.seq,
        annotation.generation,
        annotation.header_digest,
        annotation.delivered_at,
        annotation.epoch,
    )
}

/// What a change of server commits to of `record`, which `generation` sequenced at `seq`.
pub(crate) fn item_of(
    space: SpaceId,
    seq: Seq,
    generation: Generation,
    record: &LogRecord,
) -> BrokerResult<[u8; 32]> {
    let epoch = match record {
        LogRecord::Message(m) => m.epoch,
        LogRecord::Commit(c) => c.epoch,
        LogRecord::Notice(n) => n.epoch,
    };
    item(
        space,
        seq,
        generation,
        record.digest()?,
        record.accepted_at(),
        epoch,
    )
}

fn item(
    space: SpaceId,
    seq: Seq,
    generation: Generation,
    digest: HeaderDigest,
    at: Timestamp,
    epoch: u64,
) -> BrokerResult<[u8; 32]> {
    Ok(tagged_digest(
        "ratatoskr.succession.item",
        &(space, seq, generation, digest, at, epoch),
    )?)
}

fn page_digest(items: &[[u8; 32]]) -> BrokerResult<[u8; 32]> {
    Ok(tagged_digest("ratatoskr.succession.page/1", items)?)
}

/// One sequential comparison. No item from an incomplete page can certify
/// the page. A voter starts at its own admission, always a page boundary.
#[derive(Default)]
pub struct PageCheck {
    items: Vec<[u8; 32]>,
}

impl PageCheck {
    /// None while a page is incomplete, otherwise its first position and verdict.
    pub fn observe(
        &mut self,
        proposal: &Proposal,
        at: &DeliveryAnnotation,
    ) -> BrokerResult<Option<(Seq, bool)>> {
        let seq = at.seq;
        if at.space != proposal.space || seq.0 == 0 {
            return Err(fenced());
        }
        let hash = item(
            at.space,
            seq,
            at.generation,
            at.header_digest,
            at.delivered_at,
            at.epoch,
        )?;
        let last = proposal.paged_through();
        if seq > last {
            let index = usize::try_from(seq.0 - last.0 - 1).map_err(|_| fenced())?;
            return Ok(Some((seq, proposal.history.get(index) == Some(&hash))));
        }
        self.items.push(hash);
        if self.items.len() > LARGEST_PAGE {
            return Err(fenced());
        }
        let Some(digest) = proposal.pages.get(&seq) else {
            return Ok(None);
        };
        let start = Seq(seq
            .0
            .checked_sub(self.items.len() as u64 - 1)
            .ok_or_else(fenced)?);
        let matches = page_digest(&self.items)? == *digest;
        self.items.clear();
        if proposal.rebuilt.is_some_and(|unseen| seq <= unseen) {
            return Ok(None);
        }
        Ok(Some((start, matches)))
    }
}

/// The pages and the tail of single items of a [`Proposal`].
pub type Paged = (BTreeMap<Seq, [u8; 32]>, Vec<[u8; 32]>);

impl Proposal {
    /// The history part of a rebuilt inspection. `items` are the commitments to the positions after
    /// `unseen`, each with whether the roster changed there. Pages end as the stores' do
    /// ([`checkpoint`]), so that a report can begin at any admission.
    pub fn paged(
        unseen: Seq,
        items: impl ExactSizeIterator<Item = ([u8; 32], bool)>,
    ) -> BrokerResult<Paged> {
        let mut pages = BTreeMap::new();
        let mut at = 0;
        while at < unseen.0 {
            at = unseen.0.min(at.saturating_add(LARGEST_PAGE as u64));
            pages.insert(Seq(at), [0; 32]);
            check_capacity("checkpoint pages", pages.len(), 12_288)?;
        }
        let last = unseen.0.saturating_add(items.len() as u64);
        let mut history = Vec::with_capacity(PAGE);
        let mut items = items.peekable();
        while let Some((item, changed)) = items.next() {
            at += 1;
            history.push(item);
            let next = items.peek().is_some_and(|(_, changed)| *changed);
            if at <= last.saturating_sub(RECENT as u64)
                && (history.len() >= page_limit(last - at) || changed || next)
            {
                check_capacity("checkpoint pages", pages.len() + 1, 12_288)?;
                pages.insert(Seq(at), page_digest(&history)?);
                history.clear();
            }
        }
        Ok((pages, history))
    }

    fn paged_through(&self) -> Seq {
        self.pages.last_key_value().map_or(Seq(0), |(end, _)| *end)
    }

    pub fn tip(&self) -> Seq {
        Seq(self
            .paged_through()
            .0
            .saturating_add(self.history.len() as u64))
    }

    /// The former server's key changes that this proposal shows.
    pub fn previous_changes(&self) -> Option<&KeyLine> {
        self.changes.iter().find(|line| {
            line.last()
                .is_some_and(|key| BrokerId::from_key(&key) == self.previous)
        })
    }

    /// The successor's key changes that this proposal shows.
    pub fn successor_changes(&self) -> Option<&KeyLine> {
        self.changes
            .iter()
            .find(|line| line.last() == Some(self.successor))
    }

    fn previous_named(&self) -> BrokerResult<Named<'_>> {
        match self.previous_changes().and_then(KeyLine::last) {
            Some(key) => Named::of(&self.changes, key),
            None => Ok(Named {
                present: self.previous,
                line: None,
            }),
        }
    }

    /// Supply the actual policy and devices held locally. The broker uses its fenced
    /// records and an endpoint uses the policy notice and its own MLS group.
    pub fn statement(
        &self,
        policy: &SpacePolicy,
        devices: &Devices,
    ) -> BrokerResult<SuccessionStatement> {
        let plan = policy.succession.as_ref().ok_or_else(denied)?;
        plan.validate(&policy.lock)?;
        let successor = BrokerId::from_key(&self.successor);
        let scope = Scope::Space(self.space);
        let generation = self.authority.generation;
        let previous = self.previous_named()?;
        let named = Named::of(&self.changes, self.successor)?;
        if self.changes.len()
            != usize::from(previous.line.is_some()) + usize::from(named.line.is_some())
            || !named.is_one_of(&plan.brokers)
            || named.is(&BrokerId::from_key(&plan.origin))
            || previous.is(&successor)
            || self.authority.scope != scope
            || self.evidence.scope != scope
            || generation == Generation(0)
            || self.evidence.generation != generation
            || self.tip().0 == 0
            || self.tip().0 == u64::MAX
            || self.history.len() >= RECENT + PAGE
        {
            return Err(denied());
        }
        check_capacity("checkpoint pages", self.pages.len(), 12_288)?;
        let mut last = 0;
        for end in self.pages.keys() {
            if end.0 == 0 || end.0 - last > LARGEST_PAGE as u64 {
                return Err(denied());
            }
            last = end.0;
        }
        let (electorate, required) = plan.quorum(&policy.lock)?.required()?;
        if self.selection.voters.len() != required || !self.selection.voters.is_subset(&electorate)
        {
            return Err(denied());
        }
        let members: BTreeSet<_> = devices.values().map(|(p, _)| *p).collect();
        let keys: std::collections::HashSet<_> = devices.values().map(|(_, key)| *key).collect();
        if keys.len() != devices.len() {
            return Err(denied());
        }
        // Unexpired rights are checked again under the transfer lock.
        let actual: BTreeSet<_> = members
            .into_iter()
            .filter(|p| {
                policy.lock != MembershipLock::None
                    || crate::policy::holds(&policy.rights_of(*p), crate::policy::rights::ADMIN)
            })
            .collect();
        if let Some(pair) = &plan.pair {
            let required = BTreeSet::from([pair.bridge, pair.counterpart]);
            if !required.is_subset(&actual)
                || !actual.is_subset(&required.union(&electorate).copied().collect())
                || !(previous.is(&BrokerId::from_key(&plan.origin))
                    || previous.is_one_of(&plan.brokers))
            {
                return Err(denied());
            }
            if let Some((person, device, key)) = pair.represented {
                if actual.contains(&person) {
                    if devices.get(&device) != Some(&(person, key)) {
                        return Err(denied());
                    }
                } else if devices.contains_key(&device) || keys.contains(&key) {
                    return Err(denied());
                }
            }
        } else if (plan.group.is_some() && !electorate.is_subset(&actual))
            || (plan.group.is_none() && actual != electorate)
        {
            return Err(denied());
        }
        Ok(SuccessionStatement {
            selection: Some(self.selection.clone()),
            space: self.space,
            new_broker: successor,
            generation: generation.next().ok_or_else(fenced)?,
            anchor: Anchor {
                seq: self.tip(),
                hash: tagged_digest("ratatoskr.succession.direct", &(self, policy, devices))?,
            },
        })
    }

    pub fn verify(
        &self,
        policy: &SpacePolicy,
        devices: &Devices,
        decision: &Appointment,
    ) -> BrokerResult<()> {
        let statement = self.statement(policy, devices)?;
        self.verify_decision(policy, devices, decision, statement)
    }

    fn verify_decision(
        &self,
        policy: &SpacePolicy,
        devices: &Devices,
        decision: &Appointment,
        statement: SuccessionStatement,
    ) -> BrokerResult<()> {
        let plan = policy.succession.as_ref().ok_or_else(denied)?;
        let quorum = plan.quorum(&policy.lock)?;
        let (_, required) = quorum.required()?;
        // Require exactly the threshold. A duplicate, outsider or bad signature
        // then cannot be hidden among a surplus of good signatures.
        if decision.statement != statement || decision.votes.len() != required {
            return Err(denied());
        }
        let mut voters = devices.clone();
        match (&plan.pair, &decision.continuity) {
            (None, None) => {}
            (Some(pair), Some(signed)) => {
                let (principal, key) = devices.get(&signed.statement.device).ok_or_else(denied)?;
                let proof = signed.verify(key)?;
                if *principal != pair.bridge
                    || proof.plan != *plan
                    || proof.statement != statement
                    || proof.predecessor()? != self.previous
                {
                    return Err(denied());
                }
                if let Some((person, device, key)) = pair.represented {
                    voters.insert(device, (person, key));
                }
            }
            _ => return Err(denied()),
        }
        // A principal has only one voting device, even if several can
        // read the space. The pair rule explicitly names its outside leaf.
        let mut seen = BTreeSet::new();
        voters.retain(|_, (principal, _)| seen.insert(*principal));
        let mut rule = SuccessionPolicy {
            space: self.space,
            generation: self.authority.generation,
            // The statement built above has already matched the plan, under the
            // name that the successor has now.
            eligible_brokers: BTreeSet::from([statement.new_broker]),
            released_by: BTreeSet::new(),
            quorum,
            devices: voters
                .iter()
                .map(|(&device, &(principal, key))| {
                    (
                        device,
                        SuccessionSigner {
                            principal,
                            key,
                            verified_anchor: statement.anchor,
                        },
                    )
                })
                .collect(),
        };
        plan.count_releases(&decision.votes, &mut rule)?;
        verify_succession(&statement, &decision.votes, &rule)?;
        Ok(())
    }
}

impl Appointment {
    pub(crate) fn event(&self) -> BrokerResult<AuthorityEvent> {
        Ok(AuthorityEvent::SequencerGeneration {
            space: self.statement.space,
            generation: self.statement.generation,
            broker: self.statement.new_broker,
            succession: Some(tagged_digest(
                "ratatoskr.succession.statement",
                &self.statement,
            )?),
        })
    }

    /// The successor as the stores name it: by the key it installed the decision with.
    pub(crate) fn holder(&self) -> BrokerId {
        self.changes
            .last()
            .map_or(self.statement.new_broker, |key| BrokerId::from_key(&key))
    }

    fn lease(&self) -> SequencerLease {
        SequencerLease::new(self.statement.generation, self.holder())
    }

    /// The lease, where it has another holder than the decision names.
    fn own_lease(&self) -> Option<SequencerLease> {
        (!self.changes.is_empty()).then(|| self.lease())
    }
}

pub(crate) fn projection_key() -> DedupKey {
    state_key("succession.member-feed", &[])
}

async fn check_projection(
    primary: &impl rtk_store::PrimaryStore,
    space: SpaceId,
    keys: &crate::BrokerKeys,
) -> BrokerResult<()> {
    let expected = encode(&keys.projection_id(space)?)?;
    if primary.read_register(space, projection_key()).await? != Some(expected) {
        return Err(BrokerError::Failed(
            "missing or changed member feed projection",
        ));
    }
    Ok(())
}

pub(crate) fn current_key() -> DedupKey {
    state_key("succession.current", &[])
}

struct Source {
    policy: SpacePolicy,
    devices: Devices,
    state: SpaceState,
    roster: Roster,
    /// The former server by its present name.
    previous: BrokerId,
    /// The name in its last lease. It may have changed its key and never started again.
    holder: BrokerId,
    // Raw root commits to every page of the file inventory.
    blobs: Vec<u8>,
}

fn agrees(applied: JournalHead, head: JournalHead) -> bool {
    applied.scope == head.scope
        && applied.position == head.position
        && applied.hash == head.hash
        && applied.generation <= head.generation
}

/// Lock the space under the lease that the former server held last, at `generation`. The holder is
/// one of the names that this server had.
async fn held_by<P: rtk_store::PrimaryStore>(
    primary: &P,
    space: SpaceId,
    generation: Generation,
    names: &[BrokerId],
) -> Result<(P::Txn, BrokerId), rtk_store::StoreError> {
    for &name in names {
        match primary
            .sequenced(space, SequencerLease::new(generation, name))
            .await
        {
            Err(rtk_store::StoreError::Fenced) => {}
            other => return Ok((other?, name)),
        }
    }
    Err(rtk_store::StoreError::Fenced)
}

async fn source<T: ApplyTxn>(
    tx: &mut T,
    at: Option<Timestamp>,
    former: &crate::keys::Former,
) -> BrokerResult<Source> {
    let mut policy: SpacePolicy = decode(&tx.get(policy_key()).await?.ok_or_else(denied)?)?;
    let plan = policy.succession.as_ref().ok_or_else(denied)?;
    let previous = match tx.get(current_key()).await? {
        Some(bytes) => decode::<Appointment>(&bytes)?.statement.new_broker,
        None => BrokerId::from_key(&plan.origin),
    };
    let previous = former.newest_id(previous);
    let state: SpaceState = decode(
        &tx.get_sequenced(StateTable::Registers, space_state_key())
            .await?
            .ok_or_else(fenced)?,
    )?;
    let roster: Roster = decode(
        &tx.get_sequenced(StateTable::Registers, crate::space::roster_key())
            .await?
            .ok_or_else(fenced)?,
    )?;
    if state.policy_generation != policy.generation
        || state.epoch != roster.epoch
        || roster.members.is_empty()
        || (!roster.members.values().any(|e| e.joined_at == Seq(0))
            && !roster
                .departed
                .values()
                .any(|left| left.entry.joined_at == Seq(0)))
    {
        return Err(fenced());
    }
    let mut devices = Devices::new();
    for (&device, entry) in &roster.members {
        let cert = &entry.certificate.statement;
        if device != roster.slot(cert.principal, cert.device)
            || entry.principal != cert.principal
            || entry.guest.is_some()
        {
            return Err(denied());
        }
        devices.insert(device, (cert.principal, cert.device_key));
    }
    if let Some(pair) = &plan.pair {
        let mut creators = roster
            .members
            .values()
            .filter(|entry| entry.joined_at == Seq(0));
        let creator = creators.next().ok_or_else(denied)?;
        if creators.next().is_some()
            || creator.principal != pair.bridge
            || !matches!(
                creator.certificate.statement.key_custody,
                rtk_types::KeyCustody::OperatedBy(_)
            )
        {
            return Err(denied());
        }
    }
    if plan.group.is_some() {
        let at = at.max(state.last_at).unwrap_or_default();
        let admins = devices
            .values()
            .map(|(p, _)| *p)
            .filter(|p| {
                crate::policy::holds(&policy.rights_at(*p, at), crate::policy::rights::ADMIN)
            })
            .collect();
        policy
            .succession
            .as_mut()
            .ok_or_else(denied)?
            .electorate(admins)?;
    }
    let blobs = tx
        .get_sequenced(StateTable::Registers, crate::blob::inventory_key())
        .await?
        .ok_or(BrokerError::Failed("missing attachment inventory"))?;
    Ok(Source {
        blobs,
        policy,
        devices,
        state,
        roster,
        previous,
        holder: previous,
    })
}

/// Read the candidate from the surviving stores while the predecessor is down.
/// No appointment is reserved. An interrupted ordinary acquisition by the
/// recorded predecessor may finish. Installation repeats the inspection.
/// `state` is the former server's directory, which shows the key changes it made.
pub async fn propose<P: JournalApplier, J: JournalStore>(
    primary: &P,
    authority: &J,
    evidence: &J,
    compute: &ComputePool,
    space: SpaceId,
    successor: VerifyingKey,
    state: &std::path::Path,
) -> BrokerResult<Proposal> {
    let former = crate::keys::Former::read(&[state.to_owned()])?;
    crate::partner_return::Start::read(primary, evidence)
        .await?
        .require_finished(None)?;
    Ok(checkpoint(
        primary,
        authority,
        evidence,
        compute,
        space,
        successor,
        Phase::Inspect,
        None,
        (&former, KeyLine::default()),
    )
    .await?
    .0)
}

enum Phase<'a> {
    Inspect,
    Install(&'a Appointment),
    Resume(&'a Appointment),
    Reopen(&'a Appointment),
}

#[allow(clippy::too_many_arguments)]
async fn checkpoint<P: JournalApplier, J: JournalStore>(
    primary: &P,
    authority: &J,
    evidence: &J,
    compute: &ComputePool,
    space: SpaceId,
    successor: VerifyingKey,
    phase: Phase<'_>,
    at: Option<Timestamp>,
    (former_keys, own_changes): (&crate::keys::Former, KeyLine),
) -> BrokerResult<(Proposal, Source)> {
    let pending = match phase {
        Phase::Resume(appointment) | Phase::Reopen(appointment) => Some(appointment),
        _ => None,
    };
    let scope = Scope::Space(space);
    if !rtk_store::evidence_marks(primary, space).await?.is_empty() {
        return Err(BrokerError::refused(Outcome::OutcomeUnknown {
            reason: Some(rtk_types::UnknownReason::EvidenceGap),
        }));
    }
    let mut auth = authority.head(scope).await?;
    let mut proof = evidence.head(scope).await?;
    if let Some(pending) = pending {
        // The primary changed holder before either journal. A retry can see either
        // fence already advanced but the signed checkpoint still names the old one.
        let installed = pending.statement.generation;
        let original = Generation(installed.0.checked_sub(1).ok_or_else(fenced)?);
        for head in [&mut auth, &mut proof] {
            if head.generation != installed && head.generation != original {
                return Err(fenced());
            }
            head.generation = original;
        }
    }
    if auth.position == 0
        || !agrees(
            primary.applied_head(JournalKind::Evidence, scope).await?,
            proof,
        )
    {
        return Err(fenced());
    }
    let mut tx = primary
        .begin_apply(JournalKind::Authority, scope, None)
        .await?;
    if !agrees(tx.head(), auth)
        || tx
            .get_sequenced(StateTable::Registers, pending_transfer())
            .await?
            != pending.map(encode).transpose()?
    {
        return Err(fenced());
    }
    let at = if pending.is_some() {
        let saved: History = decode(
            &tx.get_sequenced(StateTable::Registers, history_key())
                .await?
                .ok_or_else(fenced)?,
        )?;
        Some(saved.decided_at.ok_or_else(fenced)?)
    } else {
        at
    };
    let mut source = source(&mut tx, at, former_keys).await?;
    // A complete pair of journals need not include every ordered message.
    // Installation reads this state again under the transfer lock.
    if source.state.gap.is_some() {
        return Err(BrokerError::refused(Outcome::BrokerRecordRegressed));
    }
    if let Some(bytes) = tx.get(retired_key()).await?
        && decode::<BTreeSet<BrokerId>>(&bytes)?.contains(&BrokerId::from_key(&successor))
    {
        return Err(fenced());
    }
    drop(tx);
    let count = source.state.next_seq.0.checked_sub(1).ok_or_else(fenced)?;
    if let Phase::Install(decision) | Phase::Resume(decision) = phase {
        // Do this before even completing an interrupted predecessor lease.
        // The primary rechecks the unchanged tip again under the transfer lock.
        require_intact_tip(Seq(count), decision.statement.anchor.seq)?;
    }
    // A departed voting device may have cast a competing vote. A group
    // removal alone cannot retire that vote. Require the original home's
    // durable device removal, including for older evicted departures.
    let plan = source.policy.succession.as_ref().ok_or_else(denied)?;
    let (eligible, _) = plan.quorum(&source.policy.lock)?.required()?;
    let mut former = BTreeSet::new();
    for left in source.roster.departed.values() {
        let cert = &left.entry.certificate.statement;
        if eligible.contains(&cert.principal)
            && source.roster.member(cert.principal, cert.device).is_none()
        {
            former.insert((cert.principal, cert.device));
            check_capacity("former voting devices", former.len(), 65_536)?;
        }
    }
    let mut pages = BTreeMap::new();
    let joins = source
        .roster
        .members
        .values()
        .map(|entry| entry.joined_at.0.max(1))
        .collect::<BTreeSet<_>>();
    let mut history = Vec::with_capacity(PAGE);
    let mut append = |n: u64, hash| -> BrokerResult<()> {
        history.push(hash);
        // Leave a tail of individual hashes for the most recent checkpoint.
        // An admission is always a page of its own, even after a burn.
        if n <= count.saturating_sub(RECENT as u64)
            && (history.len() >= page_limit(count - n)
                || joins.contains(&n)
                || joins.contains(&(n + 1)))
        {
            check_capacity("checkpoint pages", pages.len() + 1, 12_288)?;
            pages.insert(Seq(n), page_digest(&history)?);
            history.clear();
        }
        Ok(())
    };
    let mut erased = None;
    for n in 1..=count {
        let seq = Seq(n);
        let mut page = primary.read_space_from(space, seq, 1).await?;
        let Some(row) = page
            .pop()
            .filter(|row| row.space == space && row.seq == seq)
        else {
            let burns = match &mut erased {
                Some(burns) => burns,
                None => erased.insert(
                    burns::load(primary, authority, compute, auth, &source, former_keys).await?,
                ),
            };
            append(
                n,
                burns
                    .remove(seq)
                    .ok_or(HistoryGap::Unverified { position: n })?,
            )?;
            continue;
        };
        if row.generation > auth.generation {
            return Err(HistoryGap::Unverified { position: n }.into());
        }
        let (hash, added) = compute
            .submit(move || -> BrokerResult<_> {
                let record = LogRecord::decode(&row.ciphertext)?;
                let hash = item_of(space, seq, row.generation, &record)?;
                let added = match record {
                    LogRecord::Commit(c) => c.adds,
                    _ => Vec::new(),
                };
                Ok((hash, added))
            })?
            .await??;
        for added in added {
            let cert = added.statement;
            if eligible.contains(&cert.principal)
                && source.roster.member(cert.principal, cert.device).is_none()
            {
                former.insert((cert.principal, cert.device));
                check_capacity("former voting devices", former.len(), 65_536)?;
            }
        }
        append(n, hash)?;
    }
    for (person, device) in former {
        let scope = Scope::Principal(person);
        let mut read = primary
            .begin_apply(JournalKind::Authority, scope, None)
            .await?;
        if !agrees(read.head(), authority.head(scope).await?)
            || read
                .get(crate::journal::removed_device_key(device))
                .await?
                .is_none()
        {
            rtk_env::log::note!(
                Refused,
                rtk_env::log::Step::Broker,
                "the former voting device lacks an authoritative retirement",
                space = space,
                principal = person
            );
            return Err(fenced());
        }
    }
    if erased.is_some_and(|others| !others.is_accounted()) {
        return Err(fenced());
    }
    let previous = source.previous;
    if pending.is_none() {
        // Single-coordinator acquisition advances primary, authority, evidence,
        // in that order (§19). Probe the exact holder under the row lock. Never
        // infer a higher generation from participants or move the primary here.
        let g = auth.generation;
        if proof.generation != g && proof.generation.next() != Some(g) {
            return Err(fenced());
        }
        let names = former_keys.names(previous);
        let (generation, (mut locked, holder)) = match held_by(primary, space, g, &names).await {
            Ok(held) => (g, held),
            Err(rtk_store::StoreError::Fenced) if proof.generation == g => {
                let next = g.next().ok_or_else(fenced)?;
                (next, held_by(primary, space, next, &names).await?)
            }
            Err(e) => return Err(e.into()),
        };
        source.holder = holder;
        locked.require_e1().await?;
        drop(locked);
        if proof.generation != generation {
            if !matches!(phase, Phase::Inspect) {
                return Err(fenced());
            }
            // Same-generation calls check the recorded holder on both journals
            // before completing either missing step. A retry is idempotent.
            authority.advance_generation(scope, g, holder).await?;
            evidence
                .advance_generation(scope, proof.generation, holder)
                .await?;
            authority
                .advance_generation(scope, generation, holder)
                .await?;
            evidence
                .advance_generation(scope, generation, holder)
                .await?;
            auth.generation = generation;
            proof.generation = generation;
            if authority.head(scope).await? != auth || evidence.head(scope).await? != proof {
                return Err(fenced());
            }
        }
    }
    let selection = match phase {
        Phase::Install(decision) | Phase::Resume(decision) => {
            decision.statement.selection.clone().ok_or_else(denied)?
        }
        _ => {
            let rule = source.policy.succession.as_ref().ok_or_else(denied)?;
            let (eligible, threshold) = rule.quorum(&source.policy.lock)?.required()?;
            rtk_delivery::VoterSelection {
                voters: eligible.into_iter().take(threshold).collect(),
                attempt: 0,
            }
        }
    };
    let proposal = Proposal {
        selection,
        space,
        previous,
        successor,
        authority: auth,
        evidence: proof,
        pages,
        history,
        changes: [former_keys.line_of(previous), own_changes]
            .into_iter()
            .filter(|line| !line.is_empty())
            .collect(),
        custody_page: former_keys.page_of(previous, space)?,
        rebuilt: None,
    };
    proposal.statement(&source.policy, &source.devices)?;
    Ok((proposal, source))
}

// Follow only the independently recorded origin of each group. Other
// conversations on the volume grant no rights to this appointment.
async fn check_companions<
    P: JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
>(
    journals: &Journals<P, J>,
    target: SpaceId,
    destination: Option<SpaceId>,
) -> BrokerResult<()> {
    let dedicated = journals
        .authority_state(Scope::Space(target), policy_key())
        .await?
        .map(|bytes| decode::<SpacePolicy>(&bytes))
        .transpose()?
        .and_then(|policy| policy.succession)
        .is_some_and(|plan| plan.pair.is_some());
    let mut parents = BTreeMap::new();
    for scope in journals.authority.scopes().await? {
        let Scope::Space(id) = scope else { continue };
        if id == target || Some(id) == destination {
            continue;
        }
        if dedicated {
            return Err(BrokerError::refused(Outcome::CapabilityAbsent));
        }
        if let Some(cut) = switch::held(&journals.primary, id).await? {
            let dest = cut.plan.destination;
            cut.verify_origin(&journals.primary, dest).await?;
            if cut.plan.statement.space != id || parents.insert(dest, id).is_some() {
                return Err(fenced());
            }
        }
    }
    let mut at = target;
    while let Some(parent) = parents.remove(&at) {
        at = parent;
    }
    // The remaining chains belong to other conversations of the same server.
    if journals
        .primary
        .read_register(at, switch::origin_key())
        .await?
        .is_some()
    {
        return Err(fenced());
    }
    Ok(())
}

pub(crate) async fn inspect<
    P: JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
>(
    journals: &Journals<P, J>,
    space: SpaceId,
    keys: &crate::BrokerKeys,
    checked_at: Timestamp,
    audit: &mut crate::audit::AuditStore,
    files: &Files<'_>,
    certificate: Option<&fresh::Certificate>,
) -> BrokerResult<(Offer, SpacePolicy, Devices, fresh::Signers)> {
    if switch::held(&journals.primary, space).await?.is_some() {
        return Err(fenced());
    }
    check_companions(journals, space, None).await?;
    check_projection(&journals.primary, space, keys).await?;
    let former_keys = &journals.former;
    // Votes stay with the key they name, also after this server replaced it.
    let named = keys.as_named(&match certificate {
        Some(held) => BrokerId::from_key(&held.offer.statement.proposal.successor),
        None => keys.broker_id(),
    })?;
    let (proposal, source) = checkpoint(
        &journals.primary,
        &journals.authority,
        &journals.evidence,
        journals.compute(),
        space,
        named.key,
        Phase::Inspect,
        Some(checked_at),
        (former_keys, named.before),
    )
    .await?;
    let mut proposal = proposal;
    if let Some(certificate) = certificate {
        proposal
            .selection
            .clone_from(&certificate.offer.statement.proposal.selection);
        for ballot in &certificate.ballots {
            let report = &ballot.report.statement;
            let first = report.records.first().ok_or_else(fenced)?.statement.seq;
            let joined = source
                .roster
                .members
                .get(&report.device)
                .ok_or_else(denied)?
                .joined_at;
            if first != joined.max(Seq(1)) {
                return Err(HistoryGap::Admission { position: joined.0 }.into());
            }
        }
    }
    check_devices(journals, &source).await?;
    source
        .policy
        .succession
        .as_ref()
        .ok_or_else(denied)?
        .check_administrators(
            &source.policy,
            &source.devices,
            checked_at.max(source.state.last_at.unwrap_or(checked_at)),
        )?;
    let past = tenures(journals, space).await?;
    let unaudited = check_audit(
        journals,
        &proposal,
        &source,
        &past,
        keys.verifying_key(),
        audit,
    )
    .await?;
    let origin = source.policy.succession.as_ref().ok_or_else(denied)?.origin;
    let current = former_keys.newest(past.current.unwrap_or(origin));
    let signers = fresh::Signers {
        replaced: past
            .past
            .iter()
            .map(|tenure| tenure.key)
            .chain([current])
            .map(|key| former_keys.replaced(&key, space))
            .try_fold(crate::cut::Replaced::default(), |mut all, one| {
                let one = one?;
                all.changes.extend(one.changes);
                all.vouched.extend(one.vouched);
                Ok::<_, BrokerError>(all)
            })?,
        current,
        previous: past
            .past
            .iter()
            .filter(|tenure| {
                tenure
                    .authority
                    .is_none_or(|head| head.scope == Scope::Space(space))
            })
            .map(|tenure| (tenure.through, tenure.key))
            .collect(),
    };
    let mut generations = BTreeMap::new();
    for (&slot, entry) in &source.roster.members {
        let principal = entry.principal;
        let device = entry.certificate.statement.device;
        let mut tx = journals
            .primary
            .begin_apply(JournalKind::Authority, Scope::Principal(principal), None)
            .await?;
        let (registered, sent) =
            crate::endpoint_state::observed_generation(&mut tx, device).await?;
        generations.insert(slot, registered.max(sent).unwrap_or(0));
    }
    let decision = proposal.statement(&source.policy, &source.devices)?;
    let former = SequencerLease::new(proposal.authority.generation, source.holder);
    let withheld = files
        .forecast(
            journals.primary.sequenced(space, former).await?,
            crate::blob::succession::Appointment {
                former,
                successor: SequencerLease::new(decision.generation, keys.broker_id()),
                space,
                through: decision.anchor.seq,
                anchor: decision.anchor.hash,
            },
            checked_at,
        )
        .await?;
    // A report names its writer's admission and everything after the last complete page.
    let tail = proposal.paged_through().0 + 1..=proposal.tip().0;
    let mut named: Vec<_> = source
        .roster
        .members
        .values()
        .map(|entry| entry.joined_at.max(Seq(1)))
        .chain(tail.map(Seq))
        .collect();
    named.sort_unstable();
    named.dedup();
    let vouched = former_keys.proofs(space, &named)?;
    Ok((
        Offer {
            checked_at,
            epoch: source.state.epoch,
            generations,
            proposal,
            files: Some(withheld),
            vouched,
            unaudited,
            lost: None,
        },
        source.policy,
        source.devices,
        signers,
    ))
}

async fn check_devices<P: JournalApplier + Clone + 'static, J: JournalStore + Clone + 'static>(
    journals: &Journals<P, J>,
    source: &Source,
) -> BrokerResult<()> {
    if let Some((person, device, _)) = source
        .policy
        .succession
        .as_ref()
        .and_then(|plan| plan.pair.as_ref())
        .and_then(|rule| rule.represented)
    {
        check_removal(journals, person, device).await?;
        if journals.is_revoked(person, device).await? {
            return Err(BrokerError::refused(Outcome::NotAdmitted));
        }
    }
    for entry in source.roster.members.values() {
        let principal = entry.principal;
        let device = entry.certificate.statement.device;
        check_removal(journals, principal, device).await?;
        if journals.is_revoked(principal, device).await? {
            note!(
                Refused,
                Step::Admission,
                "a device or principal at the proposed checkpoint was revoked",
                principal,
                device
            );
            return Err(BrokerError::refused(Outcome::NotAdmitted));
        }
    }
    Ok(())
}

/// The principal's authority can advance independently of the space (§4.7).
/// Reconcile a late suffix before trusting a negative revocation lookup, including
/// on a session that was already open when the entry arrived.
pub(crate) async fn check_removal<P, J>(
    journals: &Journals<P, J>,
    principal: PrincipalId,
    device: DeviceId,
) -> BrokerResult<()>
where
    P: JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let scope = Scope::Principal(principal);
    let applied = journals
        .primary
        .applied_head(JournalKind::Authority, scope)
        .await?;
    if !agrees(applied, journals.authority.head(scope).await?) {
        journals.repair(scope).await?;
    }
    if journals
        .authority_state(scope, crate::journal::removed_device_key(device))
        .await?
        .is_some()
    {
        note!(
            Refused,
            Step::Admission,
            "the surviving authority records a device removal",
            principal,
            device
        );
        return Err(BrokerError::refused(Outcome::NotAdmitted));
    }
    Ok(())
}

pub(crate) fn retired_key() -> DedupKey {
    state_key("succession.retired", &[])
}

/// Recover before starting the listener. Pending decisions live under the primary
/// fence until the authority journal takes over. No operator retry needs the source
/// broker, another ballot or a new generation.
pub(crate) async fn start<P, J>(
    journals: &Journals<P, J>,
    leases: &crate::Leases,
    keys: &crate::BrokerKeys,
    requested: Option<Appointment>,
    clock: &dyn rtk_env::Clock,
    audit: &mut crate::audit::AuditStore,
    files: &Files<'_>,
) -> BrokerResult<(BTreeSet<SpaceId>, Vec<Archive>)>
where
    P: JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    if journals.mode() != ServingMode::Serving {
        return if requested.is_some() {
            Err(BrokerError::refused(Outcome::JournalUnavailable))
        } else {
            Ok((BTreeSet::new(), Vec::new()))
        };
    }
    let key = keys.verifying_key();
    let broker = BrokerId::from_key(&key);
    let requested = match requested {
        Some(request) => Some(Appointment {
            changes: keys.as_named(&request.statement.new_broker)?.since,
            ..request
        }),
        None => None,
    };
    let scopes = journals.authority.scopes().await?;
    // Each conversation moves by its own appointment. Several can name the
    // same replacement, which then serves exactly those (§18.4).
    let mut appointed = BTreeSet::new();
    let mut archive = Vec::new();
    let mut accompanying = BTreeMap::new();
    let mut installed = Vec::new();
    if Terms::load(journals).await?.retired(&key) {
        return Err(fenced());
    }
    let mut foreign_owner = false;
    let mut found = false;
    for scope in scopes {
        let Scope::Space(space) = scope else { continue };
        let Some(bytes) = journals.authority_state(scope, policy_key()).await? else {
            continue;
        };
        let policy: SpacePolicy = decode(&bytes)?;
        let request = requested.as_ref().filter(|r| r.statement.space == space);
        found |= request.is_some();
        let current = journals
            .authority_state(scope, current_key())
            .await?
            .map(|bytes| decode::<Appointment>(&bytes))
            .transpose()?;
        let mut cut = switch::held(&journals.primary, space).await?;
        if let Some(saved) = &cut
            && !keys.is_own_id(&saved.plan.statement.new_broker)
        {
            if request.is_some() || saved.plan.statement.space != space {
                return Err(fenced());
            }
            let dest = saved.plan.destination;
            if accompanying.insert(dest, cut.ok_or_else(fenced)?).is_some() {
                return Err(fenced());
            }
            continue;
        }
        if let Some(saved) = &cut
            && (request.is_some() || saved.plan.statement.space != space)
        {
            return Err(fenced());
        }
        if policy.succession.is_none() && current.is_none() && request.is_none() && cut.is_none() {
            continue;
        }
        let pending = journals
            .primary
            .read_register(space, pending_transfer())
            .await?
            .map(|bytes| decode::<Appointment>(&bytes))
            .transpose()?;
        let owner = current
            .as_ref()
            .map(|a| a.statement.new_broker)
            .or_else(|| {
                policy
                    .succession
                    .as_ref()
                    .map(|plan| BrokerId::from_key(&plan.origin))
            })
            .map(|id| journals.former.newest_id(id));
        // Its members appointed another server and have not moved it here.
        // It waits, closed, while this one serves what was appointed to it.
        let elsewhere = pending.is_none()
            && request.is_none()
            && cut.is_none()
            && current.is_some()
            && owner.is_some_and(|owner| owner != broker);
        if !elsewhere && (pending.is_some() || request.is_some() || current.is_some()) {
            installed.push(space);
            appointed.insert(space);
            check_companions(journals, space, cut.as_ref().map(|c| c.plan.destination)).await?;
            check_projection(&journals.primary, space, keys).await?;
            let history = tenures(journals, space).await?;
            if pending.is_none()
                && current.is_some()
                && (history
                    .current
                    .map(|key| BrokerId::from_key(&journals.former.newest(key)))
                    != owner
                    || history.devices.is_empty()
                    || history.past.is_empty())
            {
                return Err(fenced());
            }
        }
        if let Some(pending) = pending {
            if request.is_some_and(|r| r.statement != pending.statement) {
                return Err(fenced());
            }
            install(
                journals,
                leases,
                keys,
                &pending,
                true,
                audit,
                files,
                clock,
                cut.as_ref(),
            )
            .await?;
        } else if let Some(decision) = request {
            if current
                .as_ref()
                .is_some_and(|c| c.statement == decision.statement)
            {
                // Lost acknowledgment. Never count a different request as a retry.
                if owner != Some(broker) {
                    return Err(fenced());
                }
            } else {
                install(
                    journals, leases, keys, decision, false, audit, files, clock, None,
                )
                .await?;
            }
        } else if owner.is_some_and(|owner| owner != broker) {
            if cut.is_some() {
                return Err(fenced());
            }
            // A policy can name candidates for another space. Serving
            // without a verified restriction to appointed spaces stays forbidden.
            foreign_owner = true;
        }
        // Before anything serves or moves the lease on. The files of an
        // archive stay with it, whatever the destination does.
        if appointed.contains(&space) {
            own_keys::follow(journals, keys, space, cut.as_mut()).await?;
            files.settle(journals, space, clock.now()).await?;
        }
        if let Some(cut) = cut {
            switch::finish(journals, keys, &cut).await?;
            let opened = cut.plan.destination;
            own_keys::follow(journals, keys, opened, None).await?;
            // The group that goes on has files of its own once its organizer created it.
            if journals
                .authority_state(Scope::Space(opened), policy_key())
                .await?
                .is_some()
            {
                files.settle(journals, opened, clock.now()).await?;
            }
            appointed.remove(&space);
            appointed.insert(opened);
            archive.push(Archive {
                space,
                group: opened,
                through: cut.plan.statement.anchor.seq,
                lease: cut.lease(),
            });
        }
    }
    if requested.is_some() && !found {
        return Err(denied());
    }
    if foreign_owner && appointed.is_empty() {
        return Err(fenced());
    }
    // Walk backwards from the actually installed decisions. Every ancestor
    // moves under its own lease. A crash may leave only a suffix moved.
    for installed in installed {
        let mut at = installed;
        while let Some(cut) = accompanying.remove(&at) {
            at = cut.plan.statement.space;
            archive.push(switch::carry(journals, keys, cut, installed, files, clock.now()).await?);
        }
    }
    // An archive waits together with a conversation that has not moved here.
    if !accompanying.is_empty() && !foreign_owner {
        return Err(fenced());
    }
    audit.past = Terms::load(journals).await?.signed_until(&key).into();
    if !appointed.is_empty() {
        rtk_env::log::note!(
            Info,
            rtk_env::log::Step::Broker,
            "serves the conversations whose members appointed this server",
            count = appointed.len(),
            waiting = foreign_owner
        );
    }
    Ok((appointed, archive))
}

/// Only the completed opening can authorize maintenance of the original
/// scope. It keeps the same fence as settlement, including after restart.
#[derive(Clone, Copy)]
pub(crate) struct Archive {
    pub space: SpaceId,
    /// The conversation that goes on from it, after every later opening.
    pub group: SpaceId,
    pub through: Seq,
    pub lease: SequencerLease,
}

fn retirement_key(statement: &SuccessionStatement) -> BrokerResult<DedupKey> {
    Ok(state_key(
        "succession.retirement",
        &tagged_digest("ratatoskr.succession.statement", statement)?,
    ))
}

pub(crate) async fn was_retired<P: JournalApplier>(
    primary: &P,
    statement: &SuccessionStatement,
) -> BrokerResult<bool> {
    Ok(primary
        .read_register(statement.space, retirement_key(statement)?)
        .await?
        .is_some())
}

/// A partial vote suffices. There may be no offer on this machine, and
/// the voter may have discovered a different history after signing it.
/// Where the stores are lost, `kept` has the electorate that the vote was cast in.
pub(crate) async fn retire_vote<P, J>(
    journals: &Journals<P, J>,
    keys: &crate::BrokerKeys,
    kept: Option<&lost::Kept>,
    request: Signed<RetireVote>,
) -> BrokerResult<Signed<rtk_delivery::Retirement>>
where
    P: JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let ballot = &request.statement.0;
    let decision = &ballot.statement.decision;
    let space = decision.space;
    let scope = Scope::Space(space);
    let primary = &journals.primary;
    // Restarting the same writer advances the lease even if no appointment
    // began. Lock its current generation, but never certify a decision from
    // before or at the last installed appointment, or one from the future.
    let head = journals.authority.head(scope).await?;
    if let Some(kept) = kept
        && head.position == 0
        && switch::held(primary, space).await?.is_none()
    {
        let offer = &kept.offer.statement;
        let (policy, devices, _) = offer.rebuilt()?.ok_or_else(denied)?;
        let next = offer.proposal.authority.generation.next();
        if decision.generation.0 == 0 || decision.generation > next.ok_or_else(fenced)? {
            return Err(fenced());
        }
        let key = voter_key(&policy, &devices, ballot, keys)?;
        let decision = decided(journals, request, key).await?;
        lost::retire(journals, &decision).await?;
        return released(journals, keys, decision).await;
    }
    let generation = head.generation;
    let mut read = primary
        .begin_apply(JournalKind::Authority, scope, None)
        .await?;
    if decision.generation.0 == 0
        || decision.generation > generation.next().ok_or_else(fenced)?
        || read
            .get(current_key())
            .await?
            .map(|bytes| decode::<Appointment>(&bytes))
            .transpose()?
            .is_some_and(|installed| installed.statement.generation >= decision.generation)
    {
        return Err(fenced());
    }
    let source = source(&mut read, None, &journals.former).await?;
    drop(read);
    let key = voter_key(&source.policy, &source.devices, ballot, keys)?;
    let marker = retirement_key(decision)?;
    let decision = decided(journals, request, key).await?;
    // The same predecessor lease and row lock guard transfer_space. A
    // transfer changes that lease in its commit, excluding a late receipt.
    let names = journals.former.names(source.previous);
    let (mut tx, _) = held_by(primary, space, generation, &names).await?;
    tx.require_e1().await?;
    if tx
        .get(StateTable::Registers, pending_transfer())
        .await?
        .is_some()
        || tx
            .get(StateTable::Registers, crate::space::roster_key())
            .await?
            != Some(encode(&source.roster)?)
        || tx.get(StateTable::Registers, space_state_key()).await? != Some(encode(&source.state)?)
    {
        return Err(fenced());
    }
    tx.put(StateTable::Registers, marker, encode(&decision)?)
        .await?;
    tx.commit().await?;
    released(journals, keys, decision).await
}

/// The key that `ballot` has to be signed with, if its decision names this server and its signer
/// can vote under `policy`.
fn voter_key(
    policy: &SpacePolicy,
    devices: &Devices,
    ballot: &SuccessionVote,
    keys: &crate::BrokerKeys,
) -> BrokerResult<VerifyingKey> {
    let decision = &ballot.statement.decision;
    let plan = policy.succession.as_ref().ok_or_else(denied)?;
    let (eligible, required) = plan.quorum(&policy.lock)?.required()?;
    let (person, key) = devices
        .get(&ballot.statement.device)
        .copied()
        .or_else(|| {
            plan.pair
                .as_ref()?
                .represented
                .filter(|(_, d, _)| *d == ballot.statement.device)
                .map(|(p, _, k)| (p, k))
        })
        .ok_or_else(denied)?;
    let named = &decision.selection.as_ref().ok_or_else(denied)?.voters;
    if !keys.is_own_id(&decision.new_broker)
        || !plan.brokers.iter().any(|id| keys.is_own_id(id))
        || named.len() != required
        || !named.is_subset(&eligible)
        || !named.contains(&person)
    {
        return Err(denied());
    }
    Ok(key)
}

async fn decided<P: JournalApplier, J: JournalStore>(
    journals: &Journals<P, J>,
    request: Signed<RetireVote>,
    key: VerifyingKey,
) -> BrokerResult<SuccessionStatement> {
    journals
        .compute()
        .submit(move || -> BrokerResult<_> {
            let signed = request.verify(&key)?;
            Ok(signed.0.verify(&key)?.decision.clone())
        })?
        .await?
}

/// The receipt that lets the voter of `decision` vote again. The mark against it is in the stores.
async fn released<P: JournalApplier, J: JournalStore>(
    journals: &Journals<P, J>,
    keys: &crate::BrokerKeys,
    decision: SuccessionStatement,
) -> BrokerResult<Signed<rtk_delivery::Retirement>> {
    let signing = keys.signing().clone();
    let receipt = rtk_delivery::Retirement {
        decision,
        server: keys.verifying_key(),
        changes: encode(&keys.line())?,
    };
    Ok(journals
        .compute()
        .submit(move || Signed::sign(receipt, &signing))?
        .await??)
}

#[allow(clippy::too_many_arguments)]
async fn install<P, J>(
    journals: &Journals<P, J>,
    leases: &crate::Leases,
    keys: &crate::BrokerKeys,
    decision: &Appointment,
    resuming: bool,
    audit: &mut crate::audit::AuditStore,
    files: &Files<'_>,
    clock: &dyn rtk_env::Clock,
    cut: Option<&switch::Cut>,
) -> BrokerResult<()>
where
    P: JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let key = keys.verifying_key();
    let lease = decision.lease();
    let named = keys.as_named(&decision.statement.new_broker)?;
    if leases.renew_interval().is_some()
        || leases.holder() != lease.holder
        || keys.broker_id() != lease.holder
        || named.since != decision.changes
    {
        return Err(fenced());
    }
    let space = decision.statement.space;
    let scope = Scope::Space(space);
    let (proposal, source) = checkpoint(
        &journals.primary,
        &journals.authority,
        &journals.evidence,
        journals.compute(),
        space,
        named.key,
        match (resuming, cut.is_some()) {
            (true, true) => Phase::Reopen(decision),
            (false, true) => Phase::Inspect,
            (true, false) => Phase::Resume(decision),
            (false, false) => Phase::Install(decision),
        },
        Some(clock.now()),
        (&journals.former, named.before),
    )
    .await?;
    let mut proposal = proposal;
    if let Some(cut) = cut {
        proposal.selection.clone_from(&cut.selection);
    }
    check_devices(journals, &source).await?;
    let mut history = tenures(journals, space).await?;
    if !resuming {
        let unaudited = check_audit(journals, &proposal, &source, &history, key, audit).await?;
        if unaudited > 0 {
            note!(
                Warn,
                Step::Admission,
                "the former server's audit log never reached the end of the space, this server adds what is lacking under its own key and marks it",
                space,
                count = unaudited
            );
        }
        let former = history
            .current
            .unwrap_or(source.policy.succession.as_ref().ok_or_else(denied)?.origin);
        let former = journals.former.newest(former);
        // It stopped signing when the first of its conversations moved.
        let heads = match Terms::load(journals).await?.of(&former) {
            Some(term) => term.heads.clone(),
            None => audit.heads()?,
        };
        history.past.push(crate::audit::Tenure {
            authority: Some(proposal.authority),
            through: Seq(source.state.next_seq.0.checked_sub(1).ok_or_else(fenced)?),
            key: former,
            heads,
        });
        history.current = Some(key);
    } else {
        if history.current != Some(key) {
            return Err(fenced());
        }
        check_audit(journals, &proposal, &source, &history, key, audit).await?;
    }
    let previous = SequencerLease::new(proposal.authority.generation, source.holder);
    let heads = (proposal.authority, proposal.evidence);
    if decision.votes.is_empty() || decision.votes.len() > MAX_VOTES {
        return Err(denied());
    }
    let ballot = decision.clone();
    let policy = source.policy.clone();
    let devices = source.devices.clone();
    if let Some(cut) = cut {
        // open verified the complete certificate against the independently
        // inspected electorate. The fence must still see that exact source.
        cut.matches(&proposal, &source, decision)?;
        let first = &cut.first.certificate.statement;
        // The new group can keep a shared device number at another place.
        if cut
            .devices
            .values()
            .any(|agreed| !devices.values().any(|held| held == agreed))
            || source
                .roster
                .members
                .get(&source.roster.slot(first.principal, first.device))
                .is_none_or(|entry| entry.certificate != cut.first.certificate)
        {
            return Err(fenced());
        }
        journals
            .compute()
            .submit(move || {
                proposal.verify_decision(&policy, &devices, &ballot, ballot.statement.clone())
            })?
            .await??;
    } else {
        journals
            .compute()
            .submit(move || proposal.verify(&policy, &devices, &ballot))?
            .await??;
    }
    let plan = source.policy.succession.as_ref().ok_or_else(denied)?;
    if !resuming {
        let mut tx = journals.primary.sequenced(space, previous).await?;
        if tx
            .get(StateTable::Registers, retirement_key(&decision.statement)?)
            .await?
            .is_some()
        {
            return Err(fenced());
        }
        let current = tx
            .get(StateTable::Registers, space_state_key())
            .await?
            .ok_or_else(fenced)?;
        let roster = tx
            .get(StateTable::Registers, crate::space::roster_key())
            .await?
            .ok_or_else(fenced)?;
        if decode::<SpaceState>(&current)? != source.state
            || decode::<Roster>(&roster)? != source.roster
            || journals.authority.head(scope).await? != heads.0
            || journals.evidence.head(scope).await? != heads.1
        {
            return Err(fenced());
        }
        let inventory = tx
            .get(StateTable::Registers, crate::blob::inventory_key())
            .await?
            .ok_or_else(fenced)?;
        if inventory != source.blobs {
            return Err(fenced());
        }
        // Linearize the electorate check under the same lock as the fence.
        // A retry after this commit and a member returning later both judge
        // the decision by this instant, even if a role has ended since.
        let now = clock.now();
        let at = source.state.last_at.map_or(now, |last| last.max(now));
        plan.check_administrators(&source.policy, &source.devices, at)?;
        if let Some(proof) = &decision.continuity
            && !proof.statement.checked_at.is_fresh(at, CONTINUITY_WINDOW)
        {
            return Err(BrokerError::refused(Outcome::PolicyStaleSyncRequired));
        }
        if let Some(cut) = cut {
            // A fresh namespace starts a new message history. Its home
            // still signs as the original organization in the audit chain.
            let home = history.past.first().map_or(&plan.origin, |term| &term.key);
            cut.retire(&mut tx, home, at).await?;
        }
        files
            .hand_over(
                &mut tx,
                crate::blob::succession::Appointment {
                    former: previous,
                    successor: lease,
                    space,
                    through: decision.statement.anchor.seq,
                    anchor: decision.statement.anchor.hash,
                },
                now,
            )
            .await?;
        crate::projection::hand_over(
            &mut tx,
            files.predecessor(previous.holder)?.as_ref(),
            space,
            key,
            lease.generation,
        )
        .await?;
        history.decided_at = Some(at);
        history.devices.clone_from(&source.devices);
        tx.put(StateTable::Registers, history_key(), encode(&history)?)
            .await?;
        tx.transfer_space(lease.holder, source.state.next_seq, encode(decision)?)
            .await?;
        rtk_env::failpoint!("succession.after_primary").map_err(|_| fenced())?;
    }
    if resuming {
        if history.devices != source.devices {
            return Err(fenced());
        }
        plan.check_administrators(
            &source.policy,
            &source.devices,
            history.decided_at.ok_or_else(fenced)?,
        )?;
        journals
            .primary
            .confirm_transfer(space, lease, encode(decision)?)
            .await?;
    }
    if leases.acquire(scope, previous.generation).await? != lease {
        return Err(fenced());
    }
    journals
        .authority
        .advance_generation(scope, lease.generation, lease.holder)
        .await?;
    rtk_env::failpoint!("succession.after_authority_fence").map_err(|_| fenced())?;
    journals
        .evidence
        .advance_generation(scope, lease.generation, lease.holder)
        .await?;
    rtk_env::failpoint!("succession.after_evidence_fence").map_err(|_| fenced())?;
    let event = decision.event()?;
    let expected = encode(decision)?;
    journals
        .commit_authority_data(
            lease,
            &event,
            event.dedup_key()?,
            AuthorityData {
                appointment: Some(Box::new(decision.clone())),
                ..Default::default()
            },
            move |tx| {
                Box::pin(async move {
                    tx.require_e1().await?;
                    if !agrees(tx.head(), heads.0)
                        || tx
                            .get_sequenced(StateTable::Registers, pending_transfer())
                            .await?
                            != Some(expected)
                    {
                        return Err(rtk_store::StoreError::Fenced);
                    }
                    Ok(())
                })
            },
        )
        .await?;
    rtk_env::failpoint!("succession.after_apply").map_err(|_| fenced())?;
    Ok(())
}

#[derive(Default, Serialize, Deserialize)]
struct History {
    /// Starts with the keys verified against the anchor. Only application
    /// of the membership journal changes these bindings thereafter.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    devices: Devices,
    #[serde(default)]
    decided_at: Option<Timestamp>,
    current: Option<VerifyingKey>,
    past: Vec<crate::audit::Tenure>,
}

/// An appointment authenticates an existing membership in this space only.
/// The installed map fixes the key and the live roster still has to hold the
/// very certificate presented, including the certified client class.
pub(crate) async fn check_member<P, J>(
    shared: &std::sync::Arc<crate::context::Shared<P, J>>,
    space: SpaceId,
    certificate: &Signed<rtk_proto::DeviceCertificate>,
    org: rtk_types::OrgId,
) -> BrokerResult<()>
where
    P: JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let cert = &certificate.statement;
    let history = tenures(&shared.journals, space).await?;
    if !history.current.is_some_and(|key| shared.keys.is_own(&key)) || history.devices.is_empty() {
        return Err(fenced());
    }
    let refused = || {
        note!(
            Refused,
            Step::Admission,
            "the appointment and current membership do not establish this device certificate",
            space,
            principal = cert.principal,
            device = cert.device
        );
        BrokerError::refused(Outcome::NotAdmitted)
    };
    if bound(&history.devices, cert.principal, cert.device) != Some(&cert.device_key) {
        return Err(refused());
    }
    let entry = crate::space::listed(shared, (cert.principal, cert.device), space)
        .await?
        .ok_or_else(refused)?;
    if entry.certificate != *certificate
        || matches!(entry.journal_admission, Some(crate::wire::JournalAdmission::Admitted(receipt))
            if receipt.statement.validation.statement.permission.statement.org != org)
    {
        return Err(refused());
    }
    check_removal(&shared.journals, cert.principal, cert.device).await
}

/// A session opens for a member of any conversation appointed to this server.
/// Requests about the others still need the proof for those.
pub(crate) async fn check_any<P, J>(
    shared: &std::sync::Arc<crate::context::Shared<P, J>>,
    certificate: &Signed<rtk_proto::DeviceCertificate>,
    org: rtk_types::OrgId,
) -> BrokerResult<()>
where
    P: JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    use rtk_types::HasOutcome as _;
    let mut refused = None;
    for &space in &shared.appointed {
        match check_member(shared, space, certificate, org).await {
            Ok(()) => return Ok(()),
            Err(error) if error.outcome() == Outcome::NotAdmitted => refused = Some(error),
            Err(error) => return Err(error),
        }
    }
    Err(refused.unwrap_or_else(fenced))
}

fn history_key() -> DedupKey {
    state_key("succession.audit", &[])
}
/// Who signed for this service so far, over all its conversations. They move one
/// at a time, but the audit log is one and changes its signer only once.
#[derive(Default)]
struct Terms {
    /// In the order in which the servers stopped.
    past: Vec<crate::audit::Tenure>,
    serving: Vec<VerifyingKey>,
    former: crate::keys::Former,
}

impl Terms {
    async fn load<P: JournalApplier, J: JournalStore>(
        journals: &Journals<P, J>,
    ) -> BrokerResult<Self> {
        let mut terms = Self {
            former: journals.former.clone(),
            ..Self::default()
        };
        for scope in journals.authority.scopes().await? {
            let Scope::Space(space) = scope else { continue };
            let history = tenures(journals, space).await?;
            terms.past.extend(history.past);
            terms
                .serving
                .extend(history.current.map(|key| journals.former.newest(key)));
        }
        // A later server continued the log, so its heads cover more entries.
        terms.past.sort_by_key(|term| {
            term.heads
                .iter()
                .map(|head| u128::from(head.position))
                .sum::<u128>()
        });
        Ok(terms)
    }

    fn of(&self, key: &VerifyingKey) -> Option<&crate::audit::Tenure> {
        self.past.iter().find(|term| term.key == *key)
    }

    fn retired(&self, key: &VerifyingKey) -> bool {
        self.of(key).is_some() || self.former.newest(*key) != *key
    }

    /// Who signed the audit log until which entry, before `key` did. A server that changed its
    /// keys has several of these.
    fn signed_until(&self, key: &VerifyingKey) -> Vec<crate::audit::Tenure> {
        self.past
            .iter()
            .flat_map(|term| {
                let mut all = self.former.tenures(&term.key);
                all.push(term.clone());
                all
            })
            .chain(self.former.tenures(key))
            .collect()
    }
}

/// Everybody who signed the audit log of these stores before `keys` do.
pub(crate) async fn audit_terms<P: JournalApplier, J: JournalStore>(
    journals: &Journals<P, J>,
    keys: &crate::BrokerKeys,
    audit: &mut crate::audit::AuditStore,
) -> BrokerResult<()> {
    let terms = Terms::load(journals).await?;
    audit.past = terms.signed_until(&keys.verifying_key()).into();
    Ok(())
}

async fn tenures<P: JournalApplier, J>(
    journals: &Journals<P, J>,
    space: SpaceId,
) -> BrokerResult<History> {
    Ok(journals
        .primary
        .read_register(space, history_key())
        .await?
        .map(|bytes| decode(&bytes))
        .transpose()?
        .unwrap_or_default())
}
/// The former servers' audit log has to be whole as far as it goes. It is written from the journals
/// and the messages from time to time, so a server that was lost may not have come to all of them.
/// Returns how many it never went through. This server collects them once it serves. That the log
/// reaches what its witnesses saw is checked with the other heads.
async fn check_audit<P, J>(
    journals: &Journals<P, J>,
    proposal: &Proposal,
    source: &Source,
    history: &History,
    own: VerifyingKey,
    audit: &mut crate::audit::AuditStore,
) -> BrokerResult<u64>
where
    P: JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let mut key = journals.former.newest(
        history
            .current
            .unwrap_or(source.policy.succession.as_ref().ok_or_else(denied)?.origin),
    );
    let terms = Terms::load(journals).await?;
    // One signed log covers the whole service. The replacement goes on in it
    // from the first conversation it takes over.
    if terms.serving.contains(&own) {
        key = own;
    } else if terms.retired(&key) {
        return Err(HistoryGap::EarlierServer.into());
    }
    audit.past = terms.signed_until(&key).into();
    let log = audit.clone();
    let (space, authority, through) = (proposal.space, proposal.authority.position, proposal.tip());
    journals
        .compute()
        .submit(move || {
            log.verify(&key, &[])?;
            log.unread(space, authority, through)
        })?
        .await?
        .map_err(|error| {
            note!(
                Refused,
                Step::Storage,
                "signed audit history of the moved space",
                space,
                outcome = rtk_types::HasOutcome::outcome(&error),
                development_detail = rtk_env::log::causes(&error)
            );
            BrokerError::Failed("missing or damaged signed space audit history")
        })
}

/// Authenticated WSS query by a voter. No caller supplies a key or a roster.
pub const INSTALLED: &str = "succession.installed";

/// A member asks for the signed key changes of the server that a space moved to. The devices of
/// another org reach it through their home, so they see no handshake of its own that shows them.
pub const KEYS: &str = "succession.keys";

/// A member asks what the attachments of earlier messages lost with the move (§18.4).
/// The answer counts. It names no file, no message and nobody else's upload.
pub const FILES: &str = "succession.files";

pub(crate) async fn lost_files<
    P: JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
>(
    shared: &crate::context::Shared<P, J>,
    space: SpaceId,
) -> BrokerResult<crate::blob::FileRecovery> {
    if !shared.appointed.contains(&space) {
        return Ok(Default::default());
    }
    let primary = &shared.journals.primary;
    let mut total = crate::blob::succession::loss(primary, space).await?;
    for archive in shared.archive.iter().filter(|a| a.group == space) {
        total = total.after(crate::blob::succession::loss(primary, archive.space).await?);
    }
    Ok(total)
}

pub(crate) async fn proof<
    P: JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
>(
    shared: &crate::context::Shared<P, J>,
    space: SpaceId,
) -> BrokerResult<(Appointment, Signed<Installed>)> {
    let record = shared
        .journals
        .authority_state(Scope::Space(space), current_key())
        .await?
        .ok_or_else(BrokerError::not_found)?;
    let appointment: Appointment = decode(&record)?;
    if shared.journals.mode() != ServingMode::Serving
        || !shared.appointed.contains(&space)
        || !shared.keys.is_own_id(&appointment.statement.new_broker)
        || shared
            .journals
            .primary
            .read_register(space, pending_transfer())
            .await?
            .is_some()
    {
        return Err(fenced());
    }
    if let Some(signed) = own_keys::installed(&shared.journals.primary, space).await? {
        // From before this server replaced the key that the members appointed.
        if signed.statement.0 != appointment.statement {
            return Err(fenced());
        }
        return Ok((appointment, signed));
    }
    let keys = shared.keys.clone();
    let at = tenures(&shared.journals, space)
        .await?
        .decided_at
        .ok_or_else(fenced)?;
    let installed = Installed::by(appointment.statement.clone(), at, &keys)?;
    let signed = shared
        .journals
        .compute()
        .submit(move || Signed::sign(installed, keys.signing()))?
        .await??;
    Ok((appointment, signed))
}
