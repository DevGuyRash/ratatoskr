//! What stops work in a space and how its members go on (PRD §4.6, §7.7, §19, §20.1).
use crate::schema::Via;
use rtk_types::*;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// What stands in the way of work in a space, whose evidence says so, and what to do about it.
/// Nothing listed means that nothing does.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct SpaceRecoveryView {
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    pub contradiction: Option<ContradictionView>,
    /// Where the broker's record is older than what this device holds. While one is not
    /// acknowledged, this device starts no E2 or E3 work. In the space itself nothing is sent
    /// until the broker has its record again. While a loss of scope `device` is not acknowledged,
    /// nothing is sent in any space.
    pub broker_regressions: Vec<BrokerRegressionView>,
    /// Requests that are `outcome-unknown: evidence-gap`. They are never run again.
    pub evidence_gaps: Vec<EvidenceGapView>,
    /// The contradicted space this one goes on from.
    pub recovered_from: Option<RecoveredFromView>,
    /// Where the members have agreed but the new space is not serving.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prepared: Option<PreparedRecovery>,
    /// Files of earlier messages that the new server of the space could not take over.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lost_files: Option<LostFilesView>,
    /// Restrictions that somebody brought after the move and that wait for an administrator.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub later_changes: Vec<String>,
}

/// Counts only. The server does not know which messages these files belong to.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct LostFilesView {
    /// Files that can no longer be opened from their messages.
    pub withheld: u64,
    /// Files whose content is gone from the server's storage or damaged.
    pub missing: u64,
    /// What members can do now, in words.
    pub guidance: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct PreparedRecovery {
    pub name: String,
    #[schemars(with = "Vec<Via<PrincipalId>>")]
    pub members: Vec<PrincipalId>,
    pub roles: Vec<String>,
    #[schemars(with = "std::collections::BTreeMap<String, Vec<Via<PrincipalId>>>")]
    pub role_holders: std::collections::BTreeMap<String, Vec<PrincipalId>>,
    #[schemars(with = "Via<PrincipalId>")]
    pub creator: PrincipalId,
    pub invitation_only: bool,
    pub approval_threshold: u64,
    pub guidance: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ContradictionView {
    /// The kind of evidence.
    pub evidence: String,
    /// SHA-256 of the evidence this device keeps, in hex.
    pub evidence_digest: String,
    pub fault: ForkFault,
    /// Two positions of the space that the server signed and that cannot both be true. Whoever has
    /// the server's key can check them without this device's word. They name the space, the digest
    /// of each item's header and the server's times, and nothing of what was said.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub server_records: Vec<crate::dto::Rce<rtk_proto::SignedAnnotation>>,
    /// Whose statement or act this device disagreed with. Where `fault` names nobody, that does not
    /// show which of them is wrong.
    #[schemars(with = "Vec<Via<PrincipalId>>")]
    pub disputed_with: Vec<PrincipalId>,
    /// What members can do now, in words.
    pub guidance: String,
    #[schemars(with = "Option<Via<Timestamp>>")]
    pub acknowledged_at: Option<Timestamp>,
}

/// Whose own signature shows that it conflicted (§7.7).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "party", rename_all = "kebab-case")]
pub enum ForkFault {
    /// A member: the others can go on without it.
    Member {
        #[schemars(with = "Via<PrincipalId>")]
        principal: PrincipalId,
        /// The last position before the fork.
        #[schemars(with = "Via<Seq>")]
        last_before: Seq,
    },
    /// The broker: the space needs a new sequencer first (§18.4).
    Broker {
        /// The ID of the server that signed both records, in lowercase hex.
        broker: String,
        #[schemars(with = "Via<Generation>")]
        generation: Generation,
        #[schemars(with = "Via<Seq>")]
        last_before: Seq,
    },
    /// A custodian signed two uses of one place in a secret's budget.
    Custodian {
        #[schemars(with = "Via<PrincipalId>")]
        creator: PrincipalId,
        #[schemars(with = "Via<SecretHandleId>")]
        handle: SecretHandleId,
    },
    /// The evidence does not say.
    Unattributed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum RegressionScope {
    /// The space's log: `held` and `broker` are positions in it.
    Space,
    /// The broker's record of this device: `held` and `broker` are its state generations.
    Device,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct BrokerRegressionView {
    pub scope: RegressionScope,
    pub held: u64,
    pub broker: u64,
    /// What this means for work here, in words.
    pub guidance: String,
    #[schemars(with = "Option<Via<Timestamp>>")]
    pub acknowledged_at: Option<Timestamp>,
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct EvidenceGapView {
    #[schemars(with = "Via<RequestId>")]
    pub request: RequestId,
    #[schemars(with = "Option<Via<Timestamp>>")]
    pub acknowledged_at: Option<Timestamp>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct RecoveredFromView {
    /// What was lost with the former server, where the group goes on without its stores.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lost: Option<String>,
    /// The principals whose verified votes appointed this fresh group.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(with = "Vec<Via<PrincipalId>>")]
    pub voters: Vec<PrincipalId>,
    #[schemars(with = "Via<SpaceId>")]
    pub source: SpaceId,
    /// Every member barred from admission by the recovery plan.
    #[schemars(with = "Vec<Via<PrincipalId>>")]
    pub excluded: Vec<PrincipalId>,
    /// The last position of the source both sides agreed on.
    #[schemars(with = "Via<Seq>")]
    pub agreed: Seq,
    /// The messages of the source that carried over and that this device still holds. Read them
    /// as messages of the source.
    #[schemars(with = "Vec<Via<MessageRef>>")]
    pub carried: Vec<MessageRef>,
}

/// One step of a recovery. Every acknowledgment and agreement is a ceremony: the step answers
/// `ceremony-required` with the proposal to confirm. Nothing can be sent in the contradicted
/// space, so what one member hands another (`text`) is carried outside it; it holds no key and no
/// message content.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "step", rename_all = "kebab-case", deny_unknown_fields)]
pub enum SpaceRecoverRequest {
    /// Exchange signed installations under the original space ID.
    Decision {
        #[schemars(with = "Via<SpaceId>")]
        space: SpaceId,
        #[serde(default)]
        proof: Option<String>,
    },
    /// Request permanent exclusion of this device's exact binding vote.
    RetireVote {
        #[schemars(with = "Via<SpaceId>")]
        space: SpaceId,
    },
    /// Verify the appointed broker's receipt before voting again.
    RecordRetirement { receipt: String },
    /// The server is lost with its stores: describe the space from this device's copy for the
    /// operator of one of the servers named before. `server` is that server's public key. Give
    /// `through` if a member's device answered that the rules changed after a position.
    Rebuild {
        #[schemars(with = "Via<SpaceId>")]
        space: SpaceId,
        server: String,
        #[serde(default)]
        #[schemars(with = "Option<Via<Seq>>")]
        through: Option<Seq>,
    },
    /// Say which later rule changes this device knows of. It also works after the others went on
    /// without their old server's stores, for somebody they did not wait for.
    Missed { offer: String },
    /// Hand such a list to the members of the new space, or decide on one that waits there. What its
    /// own signed message proves counts at once. The rest is its sender's word and changes nothing
    /// until an administrator accepts it.
    TakeMissed {
        #[schemars(with = "Via<SpaceId>")]
        space: SpaceId,
        /// The text from `missed`.
        #[serde(default)]
        changes: Option<String>,
        /// Instead of the text, where the list stands in the new space.
        #[serde(default)]
        #[schemars(with = "Option<Via<Seq>>")]
        position: Option<Seq>,
        /// True to accept what waits, false to decline it. Without it nothing is decided.
        #[serde(default)]
        accept: Option<bool>,
    },
    /// Sign the continuous history checked here for the chosen operator's inspection.
    History { offer: String },
    /// Without agreements, return a draft. With every agreement, review and vote.
    Appoint {
        offer: String,
        reports: Vec<String>,
        #[serde(default)]
        agreements: Option<Vec<String>>,
        /// The old members continuing together. Omit for everyone. Both people continue in a direct space.
        #[serde(default)]
        #[schemars(with = "Option<Vec<Via<PrincipalId>>>")]
        members: Option<Vec<PrincipalId>>,
    },
    /// Check the whole quorum and retain the same appointment on retry.
    Certify { offer: String, ballots: Vec<String> },
    /// Ask the recipient custodian to recompute its sealed spend register.
    RecoverSpend {
        #[schemars(with = "Via<SpaceId>")]
        space: SpaceId,
        #[schemars(with = "Via<SecretHandleId>")]
        handle: SecretHandleId,
    },
    /// Review one discarded attempt and ask for a separate, signed decision.
    ResolveAttempt {
        #[schemars(with = "Via<SpaceId>")]
        space: SpaceId,
        #[schemars(with = "Via<RequestId>")]
        request: RequestId,
        #[schemars(with = "Via<AttemptId>")]
        attempt: AttemptId,
        #[schemars(with = "Via<rtk_proto::Resolution>")]
        resolution: rtk_proto::Resolution,
        work: String,
    },
    /// Ask the original executor for positive evidence. Never repeat the call.
    Reconcile {
        #[schemars(with = "Via<SpaceId>")]
        space: SpaceId,
        #[schemars(with = "Via<RequestId>")]
        request: RequestId,
        work: String,
    },
    /// Retrieve the quorum certificate kept on this device after a restart.
    Appointed {
        #[schemars(with = "Via<SpaceId>")]
        space: SpaceId,
    },
    /// Review this person's participation in exactly the certified group.
    Agree { certificate: String },
    /// Confirm all the members' separate agreements and prepare their archive.
    Assemble {
        certificate: String,
        agreements: Vec<String>,
    },
    /// Issue the agreed group's invitations on the elected organizer's consenting device.
    Invitations {
        #[schemars(with = "Via<SpaceId>")]
        space: SpaceId,
    },
    /// Sign the agreed opening for the operator after issuing invitations.
    Opening {
        #[schemars(with = "Via<SpaceId>")]
        space: SpaceId,
        /// Only if the lost server was the organizer's home too: the operator's `work` from
        /// `--agreements`, which checks this device.
        #[serde(default)]
        work: Option<String>,
    },
    /// Install the operator receipt and open the group on the organizer's device.
    Activate { receipt: String },
    /// Commit the consenting member once. Repeat to retrieve the same Welcome.
    Admit {
        offer: String,
        /// Only if the lost server was the organizer's home too, and the check from `opening` is
        /// older than five minutes: a new `work` from `--agreements`.
        #[serde(default)]
        work: Option<String>,
    },
    /// Join on the device that consented and retire the original space.
    Enter { receipt: String, welcome: String },
    /// Answer just this member's invitation with an ordinary signed admission offer.
    Consent { invitation: String },
    /// Record that the human knows the space is contradicted. It stays stopped, except where the
    /// only evidence is `evidence-journal-conflict`: then this takes the server's present record
    /// and the space goes on.
    AcknowledgeContradiction {
        #[schemars(with = "Via<SpaceId>")]
        space: SpaceId,
    },
    /// Record that the human knows this request's evidence has a gap. It is not run again.
    AcknowledgeEvidenceGap {
        #[schemars(with = "Via<SpaceId>")]
        space: SpaceId,
        #[schemars(with = "Via<RequestId>")]
        request: RequestId,
    },
    /// Take the broker's loss as it is and work through it again: of the space's log, or, without
    /// a space, of its record of this device. The space itself stays held.
    AcknowledgeRegression {
        #[schemars(with = "Option<Via<SpaceId>>")]
        #[serde(default)]
        space: Option<SpaceId>,
    },
    /// Propose a new space for the members who go on. The result has the proposer's own proposal to
    /// confirm and one invitation text for each other member.
    Propose {
        #[schemars(with = "Via<SpaceId>")]
        space: SpaceId,
        /// Who goes on. When absent, everybody but the member the evidence names; where it names
        /// nobody, this has to be given.
        #[schemars(with = "Option<Vec<Via<PrincipalId>>>")]
        #[serde(default)]
        members: Option<Vec<PrincipalId>>,
        /// Messages from before the fork that carry over as history, at most 64.
        #[schemars(with = "Vec<Via<MessageRef>>")]
        #[serde(default)]
        carry: Vec<MessageRef>,
    },
    /// Answer an invitation text. After the confirmation the same step returns the answer text to
    /// carry back; it is good for an hour, and repeating the step makes a fresh one.
    Answer { invitation: String },
    /// Create the new space with everybody's answer texts. The result has a welcome text for each.
    /// Repeating it goes on where it stopped.
    Complete {
        /// The new space the proposal named.
        #[schemars(with = "Via<SpaceId>")]
        space: SpaceId,
        answers: Vec<String>,
    },
    /// Join the new space with the welcome text.
    Join { welcome: String },
}

/// What a recovery step produced.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct SpaceRecoverResult {
    /// The principals whose verified votes appointed this fresh group.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(with = "Vec<Via<PrincipalId>>")]
    pub voters: Vec<PrincipalId>,
    /// The destination for a move, the original space for reconciliation.
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    /// The caller's own decision, to confirm before the space can be created.
    #[schemars(with = "Option<Via<ProposalId>>")]
    pub proposal: Option<ProposalId>,
    pub handovers: Vec<RecoveryHandover>,
    /// Changes from after the common history, and what became of each in the new space.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub changes: Vec<String>,
}

/// Text to carry to one member, outside the contradicted space.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct RecoveryHandover {
    #[schemars(with = "Via<PrincipalId>")]
    pub to: PrincipalId,
    pub text: String,
}

/// Naming, inspecting, approving and following a replacement for an intact direct space or group (PRD §18.4).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SuccessionRequest {
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    /// Replace the entire eligible list. Omit to inspect it.
    pub name: Option<Vec<String>>,
    /// A strict majority of current group administrators, or a higher threshold.
    pub quorum: Option<u16>,
    /// Carry a quorum to a member that did not vote.
    #[serde(default)]
    pub follow: bool,
    /// Candidate-signed checkpoints and optional votes carried outside the failed service.
    #[serde(default)]
    pub offers: Vec<String>,
    #[serde(default)]
    pub votes: Vec<String>,
    #[serde(default)]
    pub approve: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct SuccessorServerView {
    pub broker: String,
    pub ready_for_approval: bool,
    pub can_take_over: bool,
    pub reason: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct SuccessionView {
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    pub current: String,
    pub successors: Vec<SuccessorServerView>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offer: Option<String>,
    pub vote: Option<String>,
    pub guidance: String,
}
