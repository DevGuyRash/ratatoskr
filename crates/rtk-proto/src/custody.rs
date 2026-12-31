//! Private space authority for a secret use (§7.11, §12.1, §14.5).
//! Only a commitment goes into the sequencer policy. Its opening and
//! subsequent control openings travel locally, never through the broker.
use crate::{Signed, SignedHeader, Statement};
use rtk_crypto::{EffectKey, KeyClass, StatementClass, VerifyingKey};
use rtk_types::{DeviceId, Generation, Outcome, PrincipalId, Seq, SpaceId, Timestamp};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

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
    pub devices: BTreeSet<DeviceId>,
    /// Who may take a right or a role away here. Anybody else's word on that is void.
    pub editors: BTreeMap<PrincipalId, Option<Timestamp>>,
    /// Who granted something above to a member. It ends when they leave.
    pub rests_on: BTreeMap<PrincipalId, BTreeSet<Behind>>,
    /// The last control taken in here that [`changes_authority`], 0 where there was none.
    pub changed: Seq,
    /// Hides the rights from a broker enumerating possible assignments.
    pub policy_signature: rtk_crypto::Signature,
    /// Who may put another server in the place of this one, where the space says so (§18.4).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub succession: Option<Successors>,
}

/// The succession rule of a space, as its members' own policy has it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Successors {
    /// The servers that may follow.
    pub brokers: BTreeSet<crate::BrokerId>,
    pub voters: BTreeSet<PrincipalId>,
    /// How many of them it takes.
    pub needed: usize,
    /// The one device of a voter who is represented by a bridge and is no member.
    pub represented: Option<(PrincipalId, DeviceId, VerifyingKey)>,
}

/// Who stands behind a grant: its issuer, and the issuer's device where the grant is signed with a
/// key of that device's own.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Behind {
    pub issuer: PrincipalId,
    pub device: Option<DeviceId>,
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

/// What a control that [`changes_authority`] does to the rights a custodian asks about. Its sender
/// says it in the same sealed body, so a custodian applies what is taken away at once and by itself,
/// and everybody else's work goes on without new grants (§7.11).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Shift {
    /// Everybody who held one of those rights by what the control changes, and everybody whose
    /// right rests on theirs. Nobody of them uses a secret until new grants say what is left.
    pub loses: BTreeSet<PrincipalId>,
    /// The last such control its sender had taken in. Whom a later one gave something is not
    /// named in `loses`.
    pub seen: Seq,
    /// Whether somebody may hold more than before. Only new grants say who.
    pub gives: bool,
    /// What the space asks before an external effect from here on.
    pub approvals: Option<ApprovalNeed>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalNeed {
    pub generation: Generation,
    pub on_e3: bool,
    pub threshold: usize,
}
/// No encoding of a control's own body starts like this: it would be a struct of 127 fields or more.
const SHIFT_TAG: &[u8] = b"\xffrtk-custody-shift/1";
impl Shift {
    /// The body of a control that does this, in front of the control's `own`.
    pub fn wrap(&self, own: &[u8]) -> Result<Vec<u8>, rtk_codec::Error> {
        let mut body = SHIFT_TAG.to_vec();
        rtk_codec::write_bytes(&mut body, &rtk_codec::to_vec(self)?);
        body.extend_from_slice(own);
        Ok(body)
    }
    /// What the control does and its own body. One that says nothing about it does anything.
    pub fn split(body: &[u8]) -> Result<(Option<Self>, &[u8]), rtk_codec::Error> {
        let Some(mut rest) = body.strip_prefix(SHIFT_TAG) else {
            return Ok((None, body));
        };
        let shift = rtk_codec::from_slice(rtk_codec::read_bytes(&mut rest)?)?;
        Ok((Some(shift), rest))
    }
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
    pub members: BTreeMap<DeviceId, CustodyMember>,
    /// Every message whose header says `op_class: control`, in order, after the query's cursor, or after
    /// the anchor where it is `u64::MAX`.
    pub controls: Vec<ControlMark>,
    /// The last control taken in with this page, 0 where the space has none: the next cursor. It is
    /// `u64::MAX` while the sequencer still looks for where the anchor's end.
    pub through: Seq,
    /// Later ones follow on the next page. Nobody is admitted by this one.
    pub more: bool,
}

/// A device in the space, as the sequencer holds it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustodyMember {
    pub principal: PrincipalId,
    pub key: VerifyingKey,
    /// Where it came in. What a member held before it left counts for nothing when it returns.
    pub since: Seq,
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
    /// The one use of a secret this attempt makes, by the digest of its exact content.
    pub uses: Option<[u8; 32]>,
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
    pub fn new(
        key: &EffectKey,
        epoch: u64,
        op: String,
        args: Vec<u8>,
        target: String,
        uses: Option<[u8; 32]>,
    ) -> Self {
        Self {
            key: *key.expose_secret(),
            epoch,
            op,
            args,
            target,
            uses,
        }
    }
}

/// The target an attempt's `args_commitment` names (§10.3): where the call goes and, where the call
/// is made with a secret, the digest of that exact use. So a custodian ties the attempt to the use
/// whatever the operation is, and the record looks like any other to the sequencer.
pub fn bound_target<'a>(target: &'a str, uses: Option<&[u8; 32]>) -> std::borrow::Cow<'a, str> {
    match uses {
        None => target.into(),
        Some(uses) => {
            let mut bound = format!("{target}\nuse:");
            for byte in uses {
                use std::fmt::Write as _;
                let _ = write!(bound, "{byte:02x}");
            }
            bound.into()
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
    /// The request's own header, signed by the device that asked: nobody approves what they ask for.
    pub request: SignedHeader,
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
            &bound_target(&self.opening.target, self.opening.uses.as_ref()),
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
