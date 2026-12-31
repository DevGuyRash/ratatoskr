//! Private space authority for a secret use (§7.11, §12.1, §14.5).
//! Only a commitment goes into the sequencer policy. Its opening and
//! subsequent control openings travel locally, never through the broker.
use crate::{Signed, SignedHeader, Statement};
use rtk_crypto::{EffectKey, KeyClass, StatementClass, VerifyingKey};
use rtk_types::{DeviceId, Generation, Outcome, PrincipalId, Seq, SpaceId, Timestamp};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Authority as of the last published policy. An absent key grants nothing.
/// An end, where present, is the first instant at which the right is absent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UseGrants {
    pub generation: Generation,
    /// Who may use a secret here (`secret:use`).
    pub users: BTreeMap<PrincipalId, Option<Timestamp>>,
    /// Who may hand one on (`secret:share`).
    pub sharers: BTreeMap<PrincipalId, Option<Timestamp>>,
    pub approvers: BTreeMap<PrincipalId, Option<Timestamp>>,
    pub operators: BTreeMap<PrincipalId, Option<Timestamp>>,
    pub approvals_on_e3: bool,
    pub threshold: usize,
    /// The stops in force at the anchor's position.
    pub stops: BTreeMap<AndonScope, Andon>,
    /// The devices that can read what follows. A new one needs these grants sent anew.
    pub devices: std::collections::BTreeSet<DeviceId>,
    /// Hides the rights from a broker enumerating possible assignments.
    pub policy_signature: rtk_crypto::Signature,
}

impl UseGrants {
    pub fn digest(&self) -> Result<[u8; 32], crate::ProtoError> {
        crate::tagged_digest("ratatoskr.custody.grants", self)
    }
}

/// Whether `rights` names `principal` at `now`.
pub fn holds(
    rights: &BTreeMap<PrincipalId, Option<Timestamp>>,
    principal: PrincipalId,
    now: Timestamp,
) -> bool {
    rights
        .get(&principal)
        .is_some_and(|end| end.is_none_or(|end| now < end))
}

/// The controls that may change what a member may do in a space. The SDK judges them; the custodian
/// only has to know that its grants may be out of date.
pub const AUTHORITY_CONTROL: &str = "rtk-sdk.authority/2";
pub const ROLE_CONTROL: &str = "rtk-sdk.role/3";
pub const GRANT_CONTROL: &str = "rtk-sdk.grant/2";
pub const GRANT_REVOKE_CONTROL: &str = "rtk-sdk.grant-revoke";
pub const POLICY_CONTROL: &str = "rtk-sdk.space-policy";
pub const ADMISSIONS_ENDED_CONTROL: &str = "rtk-sdk.admissions-ended/1";
pub fn changes_authority(name: &str) -> bool {
    [
        AUTHORITY_CONTROL,
        ROLE_CONTROL,
        GRANT_CONTROL,
        GRANT_REVOKE_CONTROL,
        POLICY_CONTROL,
        ADMISSIONS_ENDED_CONTROL,
    ]
    .contains(&name)
}

/// A publisher of the space's policy signs the grants and stops as of a position. The signed feed
/// names every later control ([`ControlMark`]), so none can be omitted after it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantAnchor {
    pub space: SpaceId,
    pub through: Seq,
    pub grants: [u8; 32],
    pub issuer: DeviceId,
}
impl Statement for GrantAnchor {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.custody.anchor", KeyClass::Device)
    }
}

/// Taken together with the space head under the sequencer fence.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustodyHead {
    pub anchor: Signed<GrantAnchor>,
    pub members: BTreeMap<DeviceId, (PrincipalId, VerifyingKey)>,
    /// Every message whose header says `op_class: control` after the later of the query's cursor
    /// and the anchor, in order, through the space's head.
    pub controls: Vec<ControlMark>,
}

/// A sequenced message that takes something away: a stop, a right, or work that was going on. The
/// header says so itself, and members refuse such a message whose header does not. What it says
/// stays sealed; whoever holds its opening shows it against the header's commitment.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlMark {
    pub seq: Seq,
    pub at: Timestamp,
    pub sender: PrincipalId,
    pub header: SignedHeader,
}

impl ControlMark {
    /// The body `padded` opens, if it is the one this message was sent with.
    pub fn open(&self, padded: &[u8]) -> Result<crate::SealedBody, Outcome> {
        open_body(&self.header.statement, padded)
    }
}

/// The sealed body `padded` is the plaintext of, checked against the header's franking commitment
/// (§9.4). It proves what a member sent without the group's keys.
pub fn open_body(
    header: &crate::PublicHeader,
    padded: &[u8],
) -> Result<crate::SealedBody, Outcome> {
    if padded.len() > 1024 * 1024 || padded.len() as u64 != u64::from(header.size_bucket.0) {
        return Err(Outcome::Malformed);
    }
    let body = crate::SealedBody::from_plaintext(padded).map_err(|_| Outcome::Malformed)?;
    let encoded = body.encode().map_err(|_| Outcome::Malformed)?;
    let context = header.commitment_input().map_err(|_| Outcome::Malformed)?;
    rtk_crypto::verify_opening(
        &header.content_commitment,
        &body.franking_key,
        &context,
        &encoded,
    )
    .map_err(|_| Outcome::SignatureInvalid)?;
    Ok(body)
}

/// What the endpoint hands its custodian beside a signed feed page: the opening of the anchor's
/// grants, and the padded plaintext of each listed control it can read. It travels over the gate's
/// local channel only.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Openings {
    pub grants: UseGrants,
    pub controls: BTreeMap<Seq, serde_bytes::ByteBuf>,
}
impl std::fmt::Debug for Openings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Openings")
            .field("controls", &self.controls.len())
            .finish_non_exhaustive()
    }
}

/// What opens an attempt's keyed commitments (§10.3). Every member that can read the request holds
/// the key; the custodian of the executing principal gets it over the gate's local channel.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectOpening {
    key: [u8; 32],
    pub epoch: u64,
    pub op: String,
    #[serde(with = "serde_bytes")]
    pub args: Vec<u8>,
    pub target: String,
}
impl std::fmt::Debug for EffectOpening {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EffectOpening")
            .field("op", &self.op)
            .finish_non_exhaustive()
    }
}
impl Drop for EffectOpening {
    fn drop(&mut self) {
        use zeroize::Zeroize as _;
        self.key.zeroize();
    }
}
impl EffectOpening {
    pub fn new(key: &EffectKey, epoch: u64, op: String, args: Vec<u8>, target: String) -> Self {
        Self {
            key: *key.expose_secret(),
            epoch,
            op,
            args,
            target,
        }
    }
}

/// The evidence of one journaled attempt, for a custodian to check itself (§7.11 step 4).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttemptProof {
    /// The space whose journal holds it. An effect elsewhere may use a secret of this one.
    pub space: SpaceId,
    pub event: crate::AttemptEvent,
    pub position: u64,
    /// The sequencer's signature over the [`crate::AttemptCommit`] of this event.
    pub commit: rtk_crypto::Signature,
    pub opening: EffectOpening,
    /// The approvals the attempt consumed, as their approvers signed them, and what they are for.
    pub approvals: Vec<Signed<crate::Approval>>,
    pub scope: Option<crate::ApprovalScope>,
}

impl AttemptProof {
    /// Whether the sequencer whose key is `sequencer` holds this attempt durably, `executor` signed
    /// it, and it is for exactly the operation the opening names. Returns the external key the
    /// attempt goes out under.
    pub fn verify(
        &self,
        sequencer: &VerifyingKey,
        executor: &VerifyingKey,
    ) -> Result<[u8; 32], Outcome> {
        let event = crate::EvidenceEvent::Attempt(Box::new(self.event.clone()))
            .dedup_key()
            .map_err(|_| Outcome::Malformed)?;
        Signed {
            statement: crate::AttemptCommit {
                space: self.space,
                position: self.position,
                event,
            },
            signature: self.commit,
        }
        .verify(sequencer)
        .map_err(|_| Outcome::JournalUnavailable)?;
        let record = self
            .event
            .record()
            .verify(executor)
            .map_err(|_| Outcome::SignatureInvalid)?;
        // Every step of a request is an effect of its own (§10.3), signed here by its executor.
        let effect = record.effect_id;
        let key = EffectKey::from_bytes(self.opening.key);
        let committed = rtk_crypto::args_commitment(
            &key,
            &self.opening.op,
            self.opening.args.as_slice(),
            self.opening.target.as_str(),
            &effect,
        )
        .map_err(|_| Outcome::Malformed)?;
        if committed != record.args_commitment.0 {
            return Err(Outcome::PolicyDenied);
        }
        Ok(rtk_crypto::ext_key(&key, &effect, self.opening.epoch))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum AndonScope {
    Space,
    Principal(PrincipalId),
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Andon {
    pub pause_dispatch: bool,
    pub stop_execution: bool,
}

impl Andon {
    pub fn engaged(self) -> bool {
        self.pause_dispatch || self.stop_execution
    }
}

/// A single sequenced change. Earlier senders replaced both bits.
pub const ANDON_CONTROL: &str = "rtk-sdk.andon/2";
pub const LEGACY_ANDON_CONTROL: &str = "rtk-sdk.andon";
pub fn change(
    name: &str,
    body: &[u8],
) -> Result<(AndonScope, Option<crate::AndonControl>, Andon), rtk_codec::Error> {
    if name == LEGACY_ANDON_CONTROL {
        let (scope, state) = rtk_codec::from_slice(body)?;
        return Ok((scope, None, state));
    }
    let (scope, control, raised) = rtk_codec::from_slice(body)?;
    Ok((
        scope,
        Some(control),
        Andon {
            pause_dispatch: raised,
            stop_execution: raised,
        },
    ))
}

impl Andon {
    pub fn update(&mut self, control: Option<crate::AndonControl>, state: Self) {
        if control != Some(crate::AndonControl::StopExecution) {
            self.pause_dispatch = state.pause_dispatch;
        }
        if control != Some(crate::AndonControl::PauseDispatch) {
            self.stop_execution = state.stop_execution;
        }
    }
}
