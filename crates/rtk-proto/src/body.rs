//! The sealed body (§6.3, §14.8): content, references and lineage travel only inside MLS ciphertext.
//! Replies, quotes, mentions, locators, register names, and secret envelopes live here and
//! never in the public header, so the broker learns none of that structure.
//!
//! The body holds key material (the franking key `k_f`, the `effect_key`, attachment keys) in
//! `rtk_crypto`'s zeroizing types. It therefore has no `Clone`, a `Debug` that shows neither
//! content nor keys, and no `Serialize`: its one encoding is [`SealedBody::to_plaintext`], the
//! padded plaintext handed to MLS, returned in a zeroizing buffer.

use std::fmt;

use rtk_crypto::{
    AttachmentKey, EffectKey, FrankingKey, HpkeEnvelope, SealedAttachment, X25519Public,
};
use rtk_types::{
    DeviceId, ExtensionKind, HeaderDigest, Kind, MessageRef, Outcome, PrincipalId, RequestId,
    SecretHandle, SecretHandleId, Seq, SpaceId, ThreadId, Timestamp,
};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::Zeroizing;

use crate::ProtoError;
use crate::approval::{Approval, ApprovalScope};
use crate::burn::Checkpoint;
use crate::consent::DerivativePolicy;
use crate::custodian::SecretAuthority;
use crate::effect::AttemptRecord;
use crate::header::SizeBucket;
use crate::receipt::Receipt;
use crate::sign::Signed;

/// Provenance order for the lowest-trust input to a message (PRD §14.8).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum TrustFloor {
    External,
    BridgeAsserted,
    HostAsserted,
    #[default]
    MemberVerified,
}
/// Authenticated source references and their inherited provenance (PRD §14.8).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessageLineage {
    /// RCE inherited constraints for a request from another space (§14.9).
    #[serde(default, skip_serializing_if = "Vec::is_empty", with = "serde_bytes")]
    pub parent_constraints: Vec<u8>,
    pub derived_from: std::collections::BTreeSet<MessageRef>,
    pub trust_floor: TrustFloor,
    /// The extension that produced the content, where one did (§16.2c). The sender vouches for
    /// having run it, not for what it says.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extension: Option<ExtensionOrigin>,
}

/// Which extension produced a message's content (§16.2c).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtensionOrigin {
    /// The operation that ran; it names the extension's namespace.
    pub operation: ExtensionKind,
    /// SHA-256 of the module and its generation. Absent where another device finished the work
    /// and doesn't know them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub module: Option<([u8; 32], rtk_types::Generation)>,
}

/// The sealed body.
pub struct SealedBody {
    legacy_encoding: bool,
    /// Source lineage, authenticated with all other sealed fields (§14.8).
    pub lineage: MessageLineage,
    /// Text content; the typed operation for a `request`; the register write for `state`; the
    /// secret envelope and use policy for `secret`.
    pub payload: Payload,
    /// One reference to an earlier message in the same space (§6.7).
    pub reply_to: Option<MessageRef>,
    /// An excerpt of the replied-to message with its digest (§6.7).
    pub quote: Option<Quote>,
    /// The sender's claim of the reply chain's length (§6.7).
    pub reply_depth: u32,
    /// Principal or role references with text ranges (§6.8).
    pub mentions: Vec<Mention>,
    /// Return key of the mentioning device for a voluntarily disclosed refusal (§6.8).
    pub mention_feedback: Option<X25519Public>,
    /// Locators carried as structured references (§6.12).
    pub refs: Vec<Locator>,
    /// Attachment keys and ciphertext hashes (§7.9).
    pub attachments: Vec<Attachment>,
    /// The franking opening key `k_f` (§9.4).
    pub franking_key: FrankingKey,
    /// Opens the signed commitment to attachments, independently of franking.
    pub file_opening: Option<rtk_crypto::FileOpening>,
    /// The author's per-message derivative restriction (§12.9).
    pub derivative_policy: DerivativePolicy,
    /// A named bridge is the only exception to the cross-post refusal (§12.9).
    pub bridge_only: bool,
    /// For a request with an E2 or E3 operation: the random 256-bit `effect_key` (§10.3).
    pub effect_key: Option<EffectKey>,
}

impl SealedBody {
    /// Whole-body copies cannot independently erase an embedded attachment key (§7.9).
    pub fn has_timed_attachments(&self) -> bool {
        self.attachments
            .iter()
            .any(|file| file.expires_at.is_some() || file.expires_after.is_some())
    }

    /// Build the declaration from the actual attachment slots, never a second list.
    pub fn file_uses(&self) -> Result<Vec<crate::files::FileUse>, ProtoError> {
        use crate::files::{FileEnd, FileUse};
        self.attachments
            .iter()
            .map(|file| {
                let end = match (file.expires_at, file.expires_after) {
                    (Some(at), None) => FileEnd::At(at),
                    (None, Some(span)) => FileEnd::After(span),
                    (None, None) => FileEnd::Message,
                    _ => return Err(ProtoError::HeaderMismatch("file_commitment")),
                };
                Ok(FileUse {
                    ciphertext_hash: file.sealed.ciphertext_hash,
                    end,
                })
            })
            .collect()
    }

    pub fn file_commitment(&self) -> Result<Option<[u8; 32]>, ProtoError> {
        match (&self.file_opening, self.attachments.is_empty()) {
            (None, true) => Ok(None),
            (Some(opening), false) => {
                crate::files::commitment(opening, &self.file_uses()?).map(Some)
            }
            _ => Err(ProtoError::HeaderMismatch("file_commitment")),
        }
    }

    /// Earliest evidence loss from file terms, relative to message acceptance.
    pub fn first_file_end(&self, accepted: rtk_types::Timestamp) -> Option<rtk_types::Timestamp> {
        self.attachments
            .iter()
            .filter_map(|file| file.deadline(accepted))
            .min()
    }

    /// Before acceptance only absolute ends can already have elapsed.
    pub fn absolute_file_end(&self) -> Option<rtk_types::Timestamp> {
        self.attachments.iter().filter_map(|a| a.expires_at).min()
    }

    /// A body carrying `payload` and nothing else, with a fresh franking key the caller drew.
    pub fn new(payload: Payload, franking_key: FrankingKey) -> Self {
        SealedBody {
            legacy_encoding: false,
            lineage: MessageLineage {
                parent_constraints: Vec::new(),
                derived_from: Default::default(),
                trust_floor: if matches!(payload, Payload::External(_)) {
                    TrustFloor::External
                } else {
                    TrustFloor::MemberVerified
                },
                extension: None,
            },
            payload,
            reply_to: None,
            quote: None,
            reply_depth: 0,
            mentions: Vec::new(),
            mention_feedback: None,
            refs: Vec::new(),
            attachments: Vec::new(),
            franking_key,
            file_opening: None,
            derivative_policy: DerivativePolicy::default(),
            bridge_only: false,
            effect_key: None,
        }
    }

    /// The canonical RCE encoding of the body, unpadded, in a zeroizing buffer.
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>, ProtoError> {
        Ok(Zeroizing::new(rtk_codec::to_vec(&WireBodyRef::of(self))?))
    }

    /// The padded plaintext MLS encrypts and its bucket: the body's length-prefixed encoding,
    /// zero-filled up to its bucket ([`SizeBucket::choose`], §5 size-padding buckets).
    pub fn to_plaintext(
        &self,
        buckets: &[u32],
    ) -> Result<(SizeBucket, Zeroizing<Vec<u8>>), ProtoError> {
        let encoded = self.encode()?;
        let mut framed = Zeroizing::new(Vec::with_capacity(encoded.len() + 10));
        rtk_codec::write_bytes(&mut framed, &encoded);
        let bucket = SizeBucket::choose(framed.len(), buckets)
            .ok_or(ProtoError::Invalid("sealed body: too large"))?;
        let padded_len =
            usize::try_from(bucket.0).map_err(|_| ProtoError::Invalid("sealed body: bucket"))?;
        framed.resize(padded_len, 0);
        Ok((bucket, framed))
    }

    /// Decode a padded plaintext: the length-prefixed body followed only by zero bytes.
    pub fn from_plaintext(plaintext: &[u8]) -> Result<Self, ProtoError> {
        let mut rest = plaintext;
        let encoded = rtk_codec::read_bytes(&mut rest)?;
        if rest.iter().any(|byte| *byte != 0) {
            return Err(ProtoError::Invalid("sealed body: non-zero padding"));
        }
        match rtk_codec::from_slice::<WireBody>(encoded) {
            Ok(wire) => Ok(wire.into_body()),
            Err(rtk_codec::Error::MissingField("lineage")) => {
                Ok(rtk_codec::from_slice::<WireBodyV1>(encoded)?.into_body())
            }
            Err(error) => Err(error.into()),
        }
    }
}

impl fmt::Debug for SealedBody {
    /// Shows the payload's kind and the shape of the references, never content or keys.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SealedBody")
            .field("kind", &self.payload.kind())
            .field("reply_to", &self.reply_to.is_some())
            .field("quote", &self.quote.is_some())
            .field("reply_depth", &self.reply_depth)
            .field("mentions", &self.mentions.len())
            .field("refs", &self.refs.len())
            .field("attachments", &self.attachments.len())
            .field("effect_key", &self.effect_key.is_some())
            .finish_non_exhaustive()
    }
}

/// The typed content of a message, one variant per core kind (§6.1) plus extension kinds.
/// Kinds whose content another crate defines carry that crate's RCE encoding as bytes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Payload {
    /// Prose, injected as untrusted data.
    Text(TextPayload),
    /// A typed operation (§6.4).
    Request(RequestPayload),
    /// The result of a request.
    Result(ResultPayload),
    /// Progress on a claimed request (§6.9).
    Progress(ProgressPayload),
    /// A NOTAM-style notice (§14.7).
    Notice(NoticePayload),
    /// A structured defect report (§11.8).
    DefectReport(DefectReport),
    /// A two-phase cooperative interrupt (§14.6).
    Interrupt(InterruptPayload),
    /// Control: cancel, andon, attempt copies, outcome details, and domain control messages.
    Control(ControlPayload),
    /// A chain checkpoint (§9.1).
    Checkpoint(Signed<Checkpoint>),
    /// A receipt (§9.2).
    Receipt(Signed<Receipt>),
    /// A report to a moderator (§9.4), as `rtk-retention` encodes it.
    Report(#[serde(with = "serde_bytes")] Vec<u8>),
    /// A reaction: no authority, no wake (§6.9).
    Reaction(Reaction),
    /// A request for approval: the typed operation and scope the approver renders (§6.9).
    ApprovalRequest(ApprovalRequestPayload),
    /// An approval (§6.9).
    Approval(Signed<Approval>),
    /// An introduction (§13.3), as its owner encodes it.
    Introduction(#[serde(with = "serde_bytes")] Vec<u8>),
    /// A join request sealed to the admission key (§13.9), as its owner encodes it.
    JoinRequest(#[serde(with = "serde_bytes")] Vec<u8>),
    /// A sealed secret (§7.11).
    Secret(SecretPayload),
    /// A register write (§6.13).
    State(RegisterWrite),
    /// Untrusted input from outside the group (§13.5, §17.3, §17.6).
    External(ExternalPayload),
    /// An extension-defined kind and its body.
    Extension {
        /// The namespaced kind.
        kind: ExtensionKind,
        /// Its body.
        #[serde(with = "serde_bytes")]
        body: Vec<u8>,
    },
}

impl Payload {
    /// The message kind this payload is; header honesty requires the header to say the same.
    pub fn kind(&self) -> Kind {
        match self {
            Payload::Text(_) => Kind::Text,
            Payload::Request(_) => Kind::Request,
            Payload::Result(_) => Kind::Result,
            Payload::Progress(_) => Kind::Progress,
            Payload::Notice(_) => Kind::Notice,
            Payload::DefectReport(_) => Kind::DefectReport,
            Payload::Interrupt(_) => Kind::Interrupt,
            Payload::Control(_) => Kind::Control,
            Payload::Checkpoint(_) => Kind::Checkpoint,
            Payload::Receipt(_) => Kind::Receipt,
            Payload::Report(_) => Kind::Report,
            Payload::Reaction(_) => Kind::Reaction,
            Payload::ApprovalRequest(_) => Kind::ApprovalRequest,
            Payload::Approval(_) => Kind::Approval,
            Payload::Introduction(_) => Kind::Introduction,
            Payload::JoinRequest(_) => Kind::JoinRequest,
            Payload::Secret(_) => Kind::Secret,
            Payload::State(_) => Kind::State,
            Payload::External(_) => Kind::External,
            Payload::Extension { kind, .. } => Kind::Extension(kind.clone()),
        }
    }
}

/// `text`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TextPayload {
    /// The text.
    pub text: String,
    /// The earlier text message by the same principal this one supersedes (an edit, §6.5).
    pub supersedes: Option<MessageRef>,
}

/// A known-principal introduction (§12.9); carried as canonical RCE in `Payload::Introduction`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntroductionPayload {
    pub subject: PrincipalId,
    pub note: String,
    pub proposed_space: SpaceId,
}

/// `request{op, args, capability_ref, parent_request}` (§6.4): the operation and its arguments
/// are sealed here; `capability_ref` and `parent_request` are in the header. Every request has a
/// deadline.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequestPayload {
    /// The registry operation (core or namespaced extension).
    pub op: String,
    /// The arguments, RCE-encoded per the operation's schema.
    pub args: Vec<u8>,
    /// The deadline; when it passes the outcome is `timed-out (state unknown)`.
    pub deadline: Timestamp,
    /// The acceptance contract requires evidence reproducible through dispute closure (§8.4).
    pub independently_reproducible_evidence: bool,
    /// Device public key for consent feedback (§12.9), inside the sealed request only.
    pub feedback_key: Option<rtk_crypto::X25519Public>,
}

impl Serialize for RequestPayload {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut fields = serializer.serialize_struct(
            "RequestPayload",
            3 + usize::from(self.independently_reproducible_evidence)
                + usize::from(self.feedback_key.is_some()),
        )?;
        fields.serialize_field("op", &self.op)?;
        fields.serialize_field("args", serde_bytes::Bytes::new(&self.args))?;
        fields.serialize_field("deadline", &self.deadline)?;
        if let Some(key) = self.feedback_key {
            fields.serialize_field("feedback_key", &key)?;
        }
        if self.independently_reproducible_evidence {
            fields.serialize_field("independently_reproducible_evidence", &true)?;
        }
        fields.end()
    }
}

impl<'de> Deserialize<'de> for RequestPayload {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct RequestVisitor;
        impl<'de> serde::de::Visitor<'de> for RequestVisitor {
            type Value = RequestPayload;
            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str(
                    "request with an optional independently reproducible evidence contract",
                )
            }
            fn visit_map<M: serde::de::MapAccess<'de>>(
                self,
                mut map: M,
            ) -> Result<Self::Value, M::Error> {
                let mut op = None;
                let mut args = None;
                let mut deadline = None;
                let mut contract = None;
                let mut feedback_key = None;
                while let Some(field) = map.next_key::<String>()? {
                    match field.as_str() {
                        "op" if op.is_none() => op = Some(map.next_value()?),
                        "args" if args.is_none() => {
                            args = Some(map.next_value::<serde_bytes::ByteBuf>()?.into_vec());
                        }
                        "feedback_key" if feedback_key.is_none() => {
                            feedback_key = Some(map.next_value()?)
                        }
                        "deadline" if deadline.is_none() => deadline = Some(map.next_value()?),
                        "independently_reproducible_evidence" if contract.is_none() => {
                            let required: bool = map.next_value()?;
                            if !required {
                                return Err(serde::de::Error::custom(
                                    "empty evidence contract extension",
                                ));
                            }
                            contract = Some(required);
                        }
                        _ => {
                            return Err(serde::de::Error::custom(
                                "unknown or duplicate request field",
                            ));
                        }
                    }
                }
                Ok(RequestPayload {
                    op: op.ok_or_else(|| serde::de::Error::missing_field("op"))?,
                    args: args.ok_or_else(|| serde::de::Error::missing_field("args"))?,
                    deadline: deadline
                        .ok_or_else(|| serde::de::Error::missing_field("deadline"))?,
                    feedback_key,
                    independently_reproducible_evidence: contract.unwrap_or(false),
                })
            }
        }
        deserializer.deserialize_map(RequestVisitor)
    }
}

/// How a request ended, as its result reports it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ResultStatus {
    /// Completed.
    Completed,
    /// A structured failure with its typed outcome.
    Failed(Outcome),
}

/// `result`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ResultPayload {
    /// The request.
    pub request: RequestId,
    /// How it ended.
    pub status: ResultStatus,
    /// Retries that may have repeated an earlier effect (§10.2). Omitted at zero
    /// to preserve the original sealed result encoding.
    #[serde(skip_serializing_if = "crate::compat::is_zero")]
    pub possible_duplicates: u64,
    /// It was done, and whoever closed the request does not hold what it returned, or may not pass
    /// it on (§10.2). `output` is then empty and says nothing. Omitted where it does not apply.
    #[serde(skip_serializing_if = "crate::compat::is_unset")]
    pub output_unavailable: bool,
    /// The output, RCE-encoded per the operation.
    #[serde(with = "serde_bytes")]
    pub output: Vec<u8>,
}

impl<'de> Deserialize<'de> for ResultPayload {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Fields {
            request: RequestId,
            status: ResultStatus,
            #[serde(default)]
            possible_duplicates: crate::compat::Newer<u64>,
            #[serde(default)]
            output_unavailable: crate::compat::Newer<bool>,
            #[serde(with = "serde_bytes")]
            output: Vec<u8>,
        }
        let fields: Fields = crate::compat::fields(deserializer)?;
        let output_unavailable = fields.output_unavailable.0;
        if output_unavailable
            && (fields.status != ResultStatus::Completed || !fields.output.is_empty())
        {
            return Err(serde::de::Error::custom(
                "only a completed result without output lacks its answer",
            ));
        }
        Ok(Self {
            request: fields.request,
            status: fields.status,
            possible_duplicates: fields.possible_duplicates.0,
            output_unavailable,
            output: fields.output,
        })
    }
}

/// `progress` (§6.9).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProgressPayload {
    /// The claimed request.
    pub request: RequestId,
    /// What was done.
    pub note: String,
}

/// `notice` (§14.7).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NoticePayload {
    /// A non-waivable safety notice from a space administrator (§12.9).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub safety: bool,
    /// The notice.
    pub text: String,
    /// Where it applies.
    pub scope: String,
    /// When it expires.
    pub expiry: Timestamp,
    /// The notice it supersedes.
    pub supersedes: Option<MessageRef>,
}

/// A defect report's severity (§11.8).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Severity {
    /// Low.
    Low,
    /// Medium.
    Medium,
    /// High.
    High,
    /// Critical.
    Critical,
}

/// `defect-report` (§11.8): routed to the owner role.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DefectReport {
    /// What is defective.
    pub target: String,
    /// Steps to reproduce.
    pub steps: Vec<String>,
    /// What was observed.
    pub observed: String,
    /// What was expected.
    pub expected: String,
    /// How bad it is.
    pub severity: Severity,
    /// The recurring-error fingerprint that triggered it.
    pub fingerprint: String,
}

/// `interrupt` (§14.6).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterruptPayload {
    /// The request being interrupted, if any.
    pub request: Option<RequestId>,
    /// Why.
    pub reason: String,
    /// By when the agent reaches a safe point or reports it could not.
    pub deadline: Timestamp,
}

/// What an andon applies to (§14.5).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AndonScope {
    /// The whole space.
    Space,
    /// One thread.
    Thread(ThreadId),
    /// One principal.
    Principal(PrincipalId),
}

/// The two andon controls (§14.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AndonControl {
    /// Stop new work from starting.
    PauseDispatch,
    /// Interrupt work already running.
    StopExecution,
}

/// `control` (§6.1).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ControlPayload {
    /// Cancel a request (§14.4).
    Cancel {
        /// The request.
        request: RequestId,
    },
    /// Raise or clear an andon (§14.5).
    Andon {
        /// Where.
        scope: AndonScope,
        /// Which control.
        control: AndonControl,
        /// Raised (`true`) or cleared.
        raised: bool,
    },
    /// The sealed `attempt` copy in the executor's sender chain (§10.3).
    Attempt(Signed<AttemptRecord>),
    /// Sealed outcome details: response, error body, external reference (§10.3).
    OutcomeDetails {
        /// The attempt.
        attempt_id: rtk_types::AttemptId,
        /// The details, RCE-encoded per the operation.
        #[serde(with = "serde_bytes")]
        details: Vec<u8>,
    },
    /// A control message another crate defines (locator keys, consent projections, admission
    /// keys, use-ledger entries), named and RCE-encoded by its owner.
    Domain {
        /// The owner's name for it.
        name: String,
        /// Its body.
        #[serde(with = "serde_bytes")]
        body: Vec<u8>,
    },
}

/// The fixed reaction token set (§6.9).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ReactionToken {
    /// Agree.
    Agree,
    /// Disagree.
    Disagree,
    /// Seen.
    Seen,
    /// Done.
    Done,
    /// Question.
    Question,
    /// Thanks.
    Thanks,
}

/// `reaction`: `{target, token}` (§6.9).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reaction {
    /// The message reacted to.
    pub target: MessageRef,
    /// The token.
    pub token: ReactionToken,
}

/// `approval-request` (§6.9).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalRequestPayload {
    /// The registry operation.
    pub op: String,
    /// Its typed arguments.
    #[serde(with = "serde_bytes")]
    pub args: Vec<u8>,
    /// The resolved or standing scope.
    pub scope: ApprovalScope,
    /// The request to approve.
    pub request_id: RequestId,
    /// Its generation.
    pub request_generation: rtk_types::Generation,
}

/// One envelope of a secret, sealed to one recipient custodian key (§7.11).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretEnvelope {
    /// The recipient device.
    pub device: DeviceId,
    /// The custodian key it is sealed to.
    pub custodian_key: X25519Public,
    /// The HPKE envelope of the value.
    pub envelope: HpkeEnvelope,
}

impl SecretEnvelope {
    /// Identity of this exact original seal through any transport-key changes (§4.5).
    pub fn delivery_id(&self) -> Result<[u8; 32], ProtoError> {
        crate::tagged_digest("ratatoskr.secret.delivery", self)
    }
}

/// `secret` (§7.11): the handle with its display fields, the envelopes, and the creator-signed
/// use policy. Members and models see only the handle.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SecretPayload {
    /// The handle and its display fields.
    pub handle: SecretHandle,
    /// The value, sealed to each named recipient's custodian key.
    pub envelopes: Vec<SecretEnvelope>,
    /// The creator-signed use policy (a capability token).
    #[serde(with = "serde_bytes")]
    pub policy: Vec<u8>,
    /// The creator's device stating whose secret and which generation this is, which every member
    /// reads. A custodian seals without it; no endpoint takes in a secret that lacks it. Omitted
    /// where there is none, which keeps the encoding secrets had before they could carry one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authority: Option<Signed<SecretAuthority>>,
}

impl<'de> Deserialize<'de> for SecretPayload {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Fields {
            handle: SecretHandle,
            envelopes: Vec<SecretEnvelope>,
            #[serde(with = "serde_bytes")]
            policy: Vec<u8>,
            #[serde(default)]
            authority: crate::compat::Newer<Option<Signed<SecretAuthority>>>,
        }
        let fields: Fields = crate::compat::fields(deserializer)?;
        Ok(Self {
            handle: fields.handle,
            envelopes: fields.envelopes,
            policy: fields.policy,
            authority: fields.authority.0,
        })
    }
}

/// `state`: a register write `{register, value, if_seq?}` (§6.13). The register's name is
/// sealed; the header shows only `kind: state`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisterWrite {
    /// The register.
    pub register: String,
    /// The value.
    #[serde(with = "serde_bytes")]
    pub value: Vec<u8>,
    /// A conditional write: valid only if the register's current write is at this sequence.
    pub if_seq: Option<Seq>,
}

/// `external`: untrusted input sealed by an ingest member (§17.3, §17.6).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalPayload {
    /// The source.
    pub source: String,
    /// The provider's event ID (deduplication).
    pub event_id: String,
    /// The content.
    #[serde(with = "serde_bytes")]
    pub content: Vec<u8>,
    /// When the ingest member received it.
    pub received_at: Timestamp,
}

/// What a quote carries in place of an excerpt (§6.7): a secret envelope is never quoted, only
/// its handle.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Excerpt {
    /// Text of the replied-to message.
    Text(String),
    /// The handle of a quoted secret.
    SecretHandle(SecretHandleId),
}

/// `quote`: an excerpt of the replied-to message and the excerpt's digest (§6.7).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Quote {
    /// The excerpt.
    pub excerpt: Excerpt,
    /// The excerpt's digest; redaction markers are keyed by it.
    pub excerpt_digest: [u8; 32],
}

/// Who a mention names (§6.8).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MentionTarget {
    /// A principal.
    Principal(PrincipalId),
    /// A role, valid against its membership at the recorded epoch.
    Role {
        /// The role.
        role: String,
        /// The role-membership epoch.
        membership_epoch: u64,
    },
}

/// A mention entry: the target and the text range it covers (byte offsets) (§6.8).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Mention {
    /// The target.
    pub target: MentionTarget,
    /// First byte of the covered text.
    pub start: u32,
    /// One past the last byte.
    pub end: u32,
}

/// A locator's key identifier (§6.12).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct LocatorKeyId(pub [u8; 16]);

/// What a locator points at.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LocatorKind {
    /// A message.
    Message,
    /// A thread.
    Thread,
    /// A request.
    Request,
    /// The space.
    Space,
}

/// The plaintext a locator seals: `{space, kind, seq, header_digest}` (§6.12).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocatorTarget {
    /// The space.
    pub space: SpaceId,
    /// The target type.
    pub kind: LocatorKind,
    /// The sequence number.
    pub seq: Seq,
    /// The target's header digest.
    pub header_digest: HeaderDigest,
}

/// A locator: `AEAD(locator_key, RCE(LocatorTarget))` with the key ID as associated data. It
/// carries no content and no authority.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Locator {
    /// The locator key that sealed it.
    pub key_id: LocatorKeyId,
    /// Nonce and ciphertext.
    #[serde(with = "serde_bytes")]
    pub sealed: Vec<u8>,
}

impl Attachment {
    pub fn deadline(&self, accepted: rtk_types::Timestamp) -> Option<rtk_types::Timestamp> {
        self.expires_at
            .or_else(|| self.expires_after.map(|d| accepted.saturating_add(d)))
    }
}

/// An attachment (§7.9): its key and ciphertext hash, and the sealed metadata to show it.
pub struct Attachment {
    /// Optional earlier at-time burn (§8.2), covered by the body commitment.
    pub expires_at: Option<rtk_types::Timestamp>,
    /// Relative to acceptance, mutually exclusive with expires_at.
    pub expires_after: Option<rtk_types::DurationMs>,
    /// The per-attachment key and the SHA-256 of its ciphertext chunks.
    pub sealed: SealedAttachment,
    /// Plaintext size in bytes.
    pub size: u64,
    /// File name.
    pub name: String,
    /// Media type.
    pub media_type: String,
}

// ---------------------------------------------------------------------------------------------
// Plaintext encoding. Key material is written as 32 raw bytes and read back into the zeroizing
// key types; the borrowed view encodes without copying keys out of them.

struct KeyRef<'a>(&'a [u8; 32]);

impl Serialize for KeyRef<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(serializer)
    }
}

struct KeyBytes(Zeroizing<[u8; 32]>);

impl KeyBytes {
    fn take(&self) -> [u8; 32] {
        *self.0
    }
}

impl Serialize for KeyBytes {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for KeyBytes {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Ok(KeyBytes(Zeroizing::new(<[u8; 32]>::deserialize(
            deserializer,
        )?)))
    }
}

#[derive(Serialize)]
struct WireAttachmentRef<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    expires_at: Option<rtk_types::Timestamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    expires_after: Option<rtk_types::DurationMs>,
    key: KeyRef<'a>,
    ciphertext_hash: &'a [u8; 32],
    size: u64,
    name: &'a str,
    media_type: &'a str,
}

#[derive(Serialize, Deserialize)]
struct WireAttachment {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    expires_at: Option<rtk_types::Timestamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    expires_after: Option<rtk_types::DurationMs>,
    key: KeyBytes,
    ciphertext_hash: [u8; 32],
    size: u64,
    name: String,
    media_type: String,
}

struct WireBodyRef<'a> {
    legacy: bool,
    lineage: &'a MessageLineage,
    payload: &'a Payload,
    reply_to: &'a Option<MessageRef>,
    quote: &'a Option<Quote>,
    reply_depth: u32,
    mentions: &'a [Mention],
    mention_feedback: Option<X25519Public>,
    refs: &'a [Locator],
    attachments: Vec<WireAttachmentRef<'a>>,
    franking_key: KeyRef<'a>,
    file_opening: Option<KeyRef<'a>>,
    derivative_policy: &'a DerivativePolicy,
    bridge_only: bool,
    effect_key: Option<KeyRef<'a>>,
}

impl Serialize for WireBodyRef<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut fields = serializer.serialize_struct(
            "SealedBody",
            if self.legacy {
                10
            } else {
                11 + usize::from(self.bridge_only)
                    + usize::from(self.file_opening.is_some())
                    + usize::from(self.mention_feedback.is_some())
            },
        )?;
        if !self.legacy {
            fields.serialize_field("lineage", self.lineage)?;
        }
        fields.serialize_field("payload", self.payload)?;
        fields.serialize_field("reply_to", self.reply_to)?;
        fields.serialize_field("quote", self.quote)?;
        fields.serialize_field("reply_depth", &self.reply_depth)?;
        fields.serialize_field("mentions", self.mentions)?;
        if self.mention_feedback.is_some() {
            fields.serialize_field("mention_feedback", &self.mention_feedback)?;
        }
        fields.serialize_field("refs", self.refs)?;
        fields.serialize_field("attachments", &self.attachments)?;
        fields.serialize_field("franking_key", &self.franking_key)?;
        if self.file_opening.is_some() {
            fields.serialize_field("file_opening", &self.file_opening)?;
        }
        fields.serialize_field("derivative_policy", self.derivative_policy)?;
        if self.bridge_only {
            fields.serialize_field("bridge_only", &true)?;
        }
        fields.serialize_field("effect_key", &self.effect_key)?;
        fields.end()
    }
}

impl<'a> WireBodyRef<'a> {
    fn of(body: &'a SealedBody) -> Self {
        WireBodyRef {
            legacy: body.legacy_encoding
                && body.mention_feedback.is_none()
                && body.file_opening.is_none()
                && !body.bridge_only
                && body.lineage.parent_constraints.is_empty()
                && body.lineage.derived_from.is_empty()
                && body.lineage.trust_floor
                    == if matches!(body.payload, Payload::External(_)) {
                        TrustFloor::External
                    } else {
                        TrustFloor::MemberVerified
                    },
            lineage: &body.lineage,
            payload: &body.payload,
            reply_to: &body.reply_to,
            quote: &body.quote,
            reply_depth: body.reply_depth,
            mentions: &body.mentions,
            mention_feedback: body.mention_feedback,
            refs: &body.refs,
            attachments: body
                .attachments
                .iter()
                .map(|a| WireAttachmentRef {
                    expires_at: a.expires_at,
                    expires_after: a.expires_after,
                    key: KeyRef(a.sealed.key.expose_secret()),
                    ciphertext_hash: &a.sealed.ciphertext_hash,
                    size: a.size,
                    name: &a.name,
                    media_type: &a.media_type,
                })
                .collect(),
            franking_key: KeyRef(body.franking_key.expose_secret()),
            file_opening: body
                .file_opening
                .as_ref()
                .map(|o| KeyRef(o.expose_secret())),
            derivative_policy: &body.derivative_policy,
            bridge_only: body.bridge_only,
            effect_key: body.effect_key.as_ref().map(|k| KeyRef(k.expose_secret())),
        }
    }
}

#[derive(Serialize, Deserialize)]
struct WireBody {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    mention_feedback: Option<X25519Public>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    file_opening: Option<KeyBytes>,
    lineage: MessageLineage,
    payload: Payload,
    reply_to: Option<MessageRef>,
    quote: Option<Quote>,
    reply_depth: u32,
    mentions: Vec<Mention>,
    refs: Vec<Locator>,
    attachments: Vec<WireAttachment>,
    franking_key: KeyBytes,
    derivative_policy: DerivativePolicy,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    bridge_only: bool,
    effect_key: Option<KeyBytes>,
}

// The original ten-field plaintext (§6.3, §19). Keep this layout exact: persisted
// histories, outboxes, archives and backups predate authenticated lineage.
#[derive(Serialize, Deserialize)]
struct WireBodyV1 {
    payload: Payload,
    reply_to: Option<MessageRef>,
    quote: Option<Quote>,
    reply_depth: u32,
    mentions: Vec<Mention>,
    refs: Vec<Locator>,
    attachments: Vec<WireAttachment>,
    franking_key: KeyBytes,
    derivative_policy: DerivativePolicy,
    effect_key: Option<KeyBytes>,
}

impl WireBodyV1 {
    fn into_body(self) -> SealedBody {
        let trust_floor = if matches!(self.payload, Payload::External(_)) {
            TrustFloor::External
        } else {
            TrustFloor::MemberVerified
        };
        let mut body = WireBody {
            mention_feedback: None,
            file_opening: None,
            lineage: MessageLineage {
                parent_constraints: Vec::new(),
                derived_from: Default::default(),
                trust_floor,
                extension: None,
            },
            payload: self.payload,
            reply_to: self.reply_to,
            quote: self.quote,
            reply_depth: self.reply_depth,
            mentions: self.mentions,
            refs: self.refs,
            attachments: self.attachments,
            franking_key: self.franking_key,
            derivative_policy: self.derivative_policy,
            bridge_only: false,
            effect_key: self.effect_key,
        }
        .into_body();
        body.legacy_encoding = true;
        body
    }
}

impl WireBody {
    fn into_body(self) -> SealedBody {
        SealedBody {
            legacy_encoding: false,
            lineage: self.lineage,
            mention_feedback: self.mention_feedback,
            payload: self.payload,
            reply_to: self.reply_to,
            quote: self.quote,
            reply_depth: self.reply_depth,
            mentions: self.mentions,
            refs: self.refs,
            attachments: self
                .attachments
                .into_iter()
                .map(|a| Attachment {
                    expires_at: a.expires_at,
                    expires_after: a.expires_after,
                    sealed: SealedAttachment {
                        key: AttachmentKey::from_bytes(a.key.take()),
                        ciphertext_hash: a.ciphertext_hash,
                    },
                    size: a.size,
                    name: a.name,
                    media_type: a.media_type,
                })
                .collect(),
            franking_key: FrankingKey::from_bytes(self.franking_key.take()),
            file_opening: self
                .file_opening
                .map(|key| rtk_crypto::FileOpening::from_bytes(key.take())),
            derivative_policy: self.derivative_policy,
            bridge_only: self.bridge_only,
            effect_key: self.effect_key.map(|k| EffectKey::from_bytes(k.take())),
        }
    }
}
