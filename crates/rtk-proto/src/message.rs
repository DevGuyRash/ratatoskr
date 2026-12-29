//! The message typestate of the receive pipeline (§6.4):
//! [`UnvalidatedMessage`] → [`ValidatedMessage`] → [`DispatchableMessage`].
//!
//! A compliant endpoint injects nothing until every step has passed. This module does not run
//! the pipeline (that is `rtk-sdk`, calling `rtk-identity`, `rtk-policy`, `rtk-retention` and
//! `rtk-wake`); it makes the order impossible to skip. A [`ValidatedMessage`] exists only when
//! evidence of steps 1–5 is presented, and a [`DispatchableMessage`] only with evidence of the
//! step-6 gates. Each piece of evidence is bound to one message by its header digest, so evidence
//! about one message cannot validate another.
//!
//! - Step 1 evidence, [`Opened`], is produced here by [`UnvalidatedMessage::open`]: it verifies
//!   the broker's annotation, the sender's header signature, and the binding of the header to the
//!   MLS ciphertext (the AAD MLS authenticated), and decodes the sealed body.
//! - Step 3 evidence, [`HeaderHonest`], is produced here by [`HeaderHonest::check`] from the
//!   opened body and the registry's classes ([`OperationClasses`]) for the request's operation.
//! - Steps 2, 4 and 5 are decided by tier-1 crates; their evidence ([`AdmissionChecked`],
//!   [`RequestChecked`], [`ConsentApplied`]) is attested by the pipeline after those decisions.
//! - Step 6, [`GatesPassed`], carries the dispatched level, which never exceeds the requested or
//!   the granted level; [`DispatchableMessage::new`] replaces a secret payload's envelopes with
//!   its handle, so no envelope reaches injection.
//! - Step 7, [`DispatchRecorded`], is the durable `dispatch-attempted` record a per-principal burn
//!   trigger (`view-once`, `after-n-reads`) requires before anything is injected or rendered:
//!   [`DispatchableMessage::new`] refuses such a message without it, so no payload is reachable
//!   before the record.

use rtk_crypto::VerifyingKey;
use rtk_types::{EffectClass, HeaderDigest, Kind, OpClass, PrincipalId, SecretHandle, WakeLevel};

use crate::ProtoError;
use crate::annotation::SignedAnnotation;
use crate::body::{Payload, SealedBody};
use crate::header::SignedHeader;

/// A message as it arrives: the broker's annotation, the sender-signed header, and the MLS
/// message. Nothing in it is trusted yet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnvalidatedMessage {
    annotation: SignedAnnotation,
    header: SignedHeader,
    mls: Vec<u8>,
}

enum Redaction {
    Quote,
    Attachment,
}

impl UnvalidatedMessage {
    /// Wrap a delivered message.
    pub fn new(annotation: SignedAnnotation, header: SignedHeader, mls: Vec<u8>) -> Self {
        UnvalidatedMessage {
            annotation,
            header,
            mls,
        }
    }

    /// The broker's annotation, unverified.
    pub fn annotation(&self) -> &SignedAnnotation {
        &self.annotation
    }

    /// The sender-signed header, unverified.
    pub fn header(&self) -> &SignedHeader {
        &self.header
    }

    /// The MLS message to decrypt.
    pub fn mls(&self) -> &[u8] {
        &self.mls
    }

    /// Step 1: verify the annotation under the sequencer's key and the header under the sender
    /// device's key, check that the annotation names this header and space, that `aad` (what MLS
    /// authenticated when it decrypted [`Self::mls`]) is exactly the signed header, decode the
    /// padded `plaintext` MLS returned, and check that it opens the commitment the sender signed
    /// (§9.4). Without that a sender could deliver what nobody can report, and a copy that came
    /// another way than MLS could carry any text. On success the endpoint issues
    /// `delivered-to-endpoint`.
    pub fn open(
        self,
        sequencer_key: &VerifyingKey,
        sender_key: &VerifyingKey,
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Opened, ProtoError> {
        self.opened(sequencer_key, sender_key, aad, plaintext, None)
    }

    /// [`Self::open`] for a copy whose holder took the quoted excerpt out because the quoted
    /// message burned (§8.5). What is left opens the commitment no more: the holder checked that
    /// when the message arrived, and vouches for its own storage since. Never for a copy from
    /// anybody else. A copy that still quotes is refused.
    pub fn open_redacted(
        self,
        sequencer_key: &VerifyingKey,
        sender_key: &VerifyingKey,
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Opened, ProtoError> {
        self.opened(
            sequencer_key,
            sender_key,
            aad,
            plaintext,
            Some(Redaction::Quote),
        )
    }

    /// Reopen an already verified local copy after deleting an attachment key (§7.9).
    /// Requires a durable local erasure record. Never use on an incoming message.
    pub fn open_after_attachment_erasure(
        self,
        sequencer_key: &VerifyingKey,
        sender_key: &VerifyingKey,
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Opened, ProtoError> {
        self.opened(
            sequencer_key,
            sender_key,
            aad,
            plaintext,
            Some(Redaction::Attachment),
        )
    }

    fn opened(
        self,
        sequencer_key: &VerifyingKey,
        sender_key: &VerifyingKey,
        aad: &[u8],
        plaintext: &[u8],
        redacted: Option<Redaction>,
    ) -> Result<Opened, ProtoError> {
        let annotation = self.annotation.verify(sequencer_key)?;
        let header = self.header.verify(sender_key)?;
        header.validate()?;
        let digest = self.header.digest()?;
        if annotation.header_digest != digest || annotation.space != header.space {
            return Err(ProtoError::Invalid("annotation names another message"));
        }
        if aad != self.header.aad()?.as_slice() {
            return Err(ProtoError::Invalid("header is not bound to the ciphertext"));
        }
        let body = SealedBody::from_plaintext(plaintext)?;
        match redacted {
            Some(Redaction::Quote) if body.quote.is_some() => {
                return Err(ProtoError::Invalid("a redacted copy that still quotes"));
            }
            Some(Redaction::Attachment) if !body.attachments.iter().any(|a| a.erased()) => {
                return Err(ProtoError::Invalid("missing attachment erasure"));
            }
            Some(_) => {}
            None => {
                // A header omitting the deadline still has to reach the
                // honesty check. It cannot authorize a timed disclosure.
                let projected;
                let input = if header.retention_class.attachment_deadline().is_some() {
                    projected = body
                        .franking_bytes()
                        .map_err(|_| ProtoError::HeaderMismatch("content_commitment"))?;
                    projected.as_slice()
                } else {
                    rtk_codec::read_bytes(&mut &plaintext[..])?
                };
                rtk_crypto::verify_opening(
                    &header.content_commitment,
                    &body.franking_key,
                    &header.commitment_input()?,
                    input,
                )
                .map_err(|_| ProtoError::HeaderMismatch("content_commitment"))?;
            }
        }
        Ok(Opened {
            message: self,
            digest,
            body,
            padded_len: plaintext.len(),
            host_readable: false,
        })
    }
}

/// Step 1 passed: the signatures and the header binding verified and the body decoded.
#[derive(Debug)]
pub struct Opened {
    message: UnvalidatedMessage,
    digest: HeaderDigest,
    body: SealedBody,
    padded_len: usize,
    host_readable: bool,
}

impl Opened {
    /// Record that the message travels in the clear in its space, as the pipeline that opened it
    /// knows from the space and the header's kind (§6.2). Sealed unless it says so.
    pub fn in_the_clear(mut self, clear: bool) -> Self {
        self.host_readable = clear;
        self
    }

    /// The verified annotation.
    pub fn annotation(&self) -> &SignedAnnotation {
        &self.message.annotation
    }

    /// The verified header.
    pub fn header(&self) -> &SignedHeader {
        &self.message.header
    }

    /// The header digest every later piece of evidence is bound to.
    pub fn digest(&self) -> HeaderDigest {
        self.digest
    }

    /// The decrypted body. Nothing in it may reach a model before the message is dispatchable.
    pub fn body(&self) -> &SealedBody {
        &self.body
    }
}

/// Step 2 passed: the sender's device was validly admitted (§4.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmissionChecked(HeaderDigest);

impl AdmissionChecked {
    /// Attest that `rtk-identity` found the sender device of `opened` validly admitted.
    pub fn attest(opened: &Opened) -> Self {
        AdmissionChecked(opened.digest)
    }
}

/// Step 3 passed: the body agrees with the header (§6.3 header honesty).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeaderHonest(HeaderDigest);

/// What the operation registry (`rtk-policy`) records about a request's operation: the classes
/// its header must carry (OP-Q1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OperationClasses {
    /// The coarse operation class.
    pub op_class: OpClass,
    /// The effect class; E2 and E3 operations carry an `effect_key`.
    pub effect_class: EffectClass,
}

impl HeaderHonest {
    /// Check header honesty: the body's kind is the header's; the padded plaintext's size is
    /// `size_bucket`; for a request, the registry's classes for its operation (`registry`, from
    /// `rtk-policy`; `None` when the operation is not registered) are exactly the header's
    /// `op_class` and `effect_class`, and the sealed body carries an `effect_key` if and only if
    /// the registry's effect class is E2 or E3 (no other message carries one); and, where a
    /// quote's target is held, the quote does not weaken the target's class
    /// (`quote_weakens_target`, decided by `rtk-retention`).
    pub fn check(
        opened: &Opened,
        registry: Option<OperationClasses>,
        quote_weakens_target: bool,
    ) -> Result<Self, ProtoError> {
        let header = &opened.header().statement;
        let body = &opened.body;
        if body.payload.kind() != header.kind {
            return Err(ProtoError::HeaderMismatch("kind"));
        }
        if usize::try_from(header.size_bucket.0) != Ok(opened.padded_len) {
            return Err(ProtoError::HeaderMismatch("size bucket"));
        }
        if let Payload::Request(_) = body.payload {
            let registered = registry.ok_or(ProtoError::HeaderMismatch("op_class"))?;
            if registered.op_class != header.op_class {
                return Err(ProtoError::HeaderMismatch("op_class"));
            }
            if header.effect_class != Some(registered.effect_class) {
                return Err(ProtoError::HeaderMismatch("effect_class"));
            }
            let external = matches!(registered.effect_class, EffectClass::E2 | EffectClass::E3);
            match (external, body.effect_key.is_some()) {
                (true, false) => return Err(ProtoError::HeaderMismatch("effect_key missing")),
                (false, true) => {
                    return Err(ProtoError::HeaderMismatch("effect_key on an E1 operation"));
                }
                _ => {}
            }
        } else if body.effect_key.is_some() {
            return Err(ProtoError::HeaderMismatch("effect_key outside a request"));
        }
        if quote_weakens_target {
            return Err(ProtoError::QuoteWeakensClass);
        }
        Ok(HeaderHonest(opened.digest))
    }
}

/// Step 4: for a request, the capability token, ancestry and hop limit, and budget reservation
/// were checked; for any other kind the step does not apply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RequestChecked(HeaderDigest);

impl RequestChecked {
    /// Attest that the request in `opened` passed the token, ancestry and budget checks.
    pub fn attest(opened: &Opened) -> Self {
        RequestChecked(opened.digest)
    }

    /// Step 4 does not apply: refused when `opened` is a request.
    pub fn not_a_request(opened: &Opened) -> Result<Self, ProtoError> {
        if opened.header().statement.kind == Kind::Request {
            return Err(ProtoError::Invalid("step 4 applies to a request"));
        }
        Ok(RequestChecked(opened.digest))
    }
}

/// Step 5 passed: the recipient's consent allows it (§12.9).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConsentApplied(HeaderDigest);

impl ConsentApplied {
    /// Attest that the recipient's consent was applied to `opened` and allows it.
    pub fn attest(opened: &Opened) -> Self {
        ConsentApplied(opened.digest)
    }
}

/// A message that passed steps 1–5; the endpoint issues `validated`.
#[derive(Debug)]
pub struct ValidatedMessage {
    annotation: SignedAnnotation,
    header: SignedHeader,
    digest: HeaderDigest,
    host_readable: bool,
    body: SealedBody,
}

impl ValidatedMessage {
    /// Assemble a validated message from the evidence of every step. Refused with
    /// [`ProtoError::EvidenceMismatch`] when any evidence belongs to another message.
    pub fn new(
        opened: Opened,
        admission: AdmissionChecked,
        honesty: HeaderHonest,
        request: RequestChecked,
        consent: ConsentApplied,
    ) -> Result<Self, ProtoError> {
        let digest = opened.digest;
        if [admission.0, honesty.0, request.0, consent.0]
            .iter()
            .any(|d| *d != digest)
        {
            return Err(ProtoError::EvidenceMismatch);
        }
        Ok(ValidatedMessage {
            annotation: opened.message.annotation,
            host_readable: opened.host_readable,
            header: opened.message.header,
            digest,
            body: opened.body,
        })
    }

    /// The verified annotation.
    pub fn annotation(&self) -> &SignedAnnotation {
        &self.annotation
    }

    /// The verified header.
    pub fn header(&self) -> &SignedHeader {
        &self.header
    }

    /// The header digest.
    pub fn digest(&self) -> HeaderDigest {
        self.digest
    }

    /// The body.
    pub fn body(&self) -> &SealedBody {
        &self.body
    }

    /// Whether the message travelled in the clear, so that its space's host can read it (§3.5).
    pub fn host_readable(&self) -> bool {
        self.host_readable
    }

    /// Whether `dispatch-attempted` must be recorded durably before injection: the message
    /// carries a per-principal burn trigger (`view-once`, `after-n-reads`, §8.4).
    pub fn requires_dispatch_record(&self) -> bool {
        self.header.statement.burn_class.is_per_principal()
    }
}

/// Step 6 passed: the message is not burned, a per-principal trigger's view claim is held, and
/// the dispatch level is computed (§11.2). A message that fails a gate never becomes
/// dispatchable: it is an inbox entry or `burned-before-delivery`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GatesPassed {
    digest: HeaderDigest,
    level: WakeLevel,
}

impl GatesPassed {
    /// Attest that `message` passed the burn, view-claim and briefing gates and is dispatched at
    /// `level` (`rtk-wake`'s minimum). The level is capped at the sender's `wake_requested` and
    /// the broker's `wake_granted`, so a broker granting more than was asked changes nothing.
    pub fn attest(message: &ValidatedMessage, level: WakeLevel) -> Self {
        let level = level
            .min(message.header.statement.wake_requested)
            .min(message.annotation.statement.wake_granted);
        GatesPassed {
            digest: message.digest,
            level,
        }
    }

    /// A joined wake uses the signed ceiling for this recipient and message (§11.5).
    pub fn attest_joined(
        message: &ValidatedMessage,
        level: WakeLevel,
        recipient: PrincipalId,
        join: &crate::Signed<crate::WakeJoin>,
        broker: &VerifyingKey,
    ) -> Self {
        if !join.covers(
            broker,
            recipient,
            &message.header.statement,
            &message.annotation.statement,
        ) {
            return Self::attest(message, level);
        }
        GatesPassed {
            digest: message.digest,
            level: level
                .min(message.header.statement.wake_requested)
                .min(join.statement.level),
        }
    }

    /// The dispatched level; `none` means an inbox entry and flags only, no model run.
    pub fn level(&self) -> WakeLevel {
        self.level
    }
}

/// A wake that passed the gates, without what its message says: the evidence that starts an agent
/// (§11.4, §11.7). A message with limited views is never opened for it, because the agent takes
/// the view itself (§8.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WakeCleared {
    level: WakeLevel,
    targets: std::collections::BTreeSet<PrincipalId>,
}

impl WakeCleared {
    /// The wake of `message`, which passed `gates`; refused with
    /// [`ProtoError::EvidenceMismatch`] when they are another message's.
    pub fn new(message: &ValidatedMessage, gates: &GatesPassed) -> Result<Self, ProtoError> {
        if gates.digest != message.digest {
            return Err(ProtoError::EvidenceMismatch);
        }
        Ok(WakeCleared {
            level: gates.level,
            targets: message.header.statement.wake_targets.clone(),
        })
    }

    /// The level it wakes at.
    pub fn level(&self) -> WakeLevel {
        self.level
    }

    /// Whether it starts `agent`: it names the agent, at a level that starts model work.
    pub fn starts(&self, agent: PrincipalId) -> bool {
        matches!(self.level, WakeLevel::Normal | WakeLevel::Urgent) && self.targets.contains(&agent)
    }
}

/// Step 7 passed: `dispatch-attempted` is durably recorded (§8.4, §6.4 step 7), so the one
/// permitted dispatch attempt of a `view-once` or `after-n-reads` message is on record before the
/// message reaches a model or a view.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DispatchRecorded(HeaderDigest);

impl DispatchRecorded {
    /// Attest that the `dispatch-attempted` record of `message` is durable.
    pub fn attest(message: &ValidatedMessage) -> Self {
        DispatchRecorded(message.digest)
    }
}

/// The content a dispatchable message may inject.
#[derive(Debug, Clone, Copy)]
pub enum DispatchPayload<'a> {
    /// Anything but a secret.
    Content(&'a Payload),
    /// A secret, by handle only.
    Secret(&'a SecretHandle),
}

/// A message cleared for injection, framed with its provenance by the dispatcher; the endpoint
/// issues `injected-into-context` after injecting it.
#[derive(Debug)]
pub struct DispatchableMessage {
    message: ValidatedMessage,
    level: WakeLevel,
    secret_handle: Option<SecretHandle>,
}

impl DispatchableMessage {
    /// Clear `message` for dispatch with the gates' evidence and, for a message with a
    /// per-principal burn trigger ([`ValidatedMessage::requires_dispatch_record`]), the durable
    /// `dispatch-attempted` record. A secret's envelopes and use policy are dropped here and
    /// `handle` (from the custodian) stands in for them. Refused when such a message has no
    /// record, a secret has no handle, the handle names another secret, or any evidence is for
    /// another message.
    pub fn new(
        mut message: ValidatedMessage,
        gates: GatesPassed,
        handle: Option<SecretHandle>,
        recorded: Option<DispatchRecorded>,
    ) -> Result<Self, ProtoError> {
        if gates.digest != message.digest
            || recorded.is_some_and(|recorded| recorded.0 != message.digest)
        {
            return Err(ProtoError::EvidenceMismatch);
        }
        if message.requires_dispatch_record() && recorded.is_none() {
            return Err(ProtoError::Invalid("dispatch-attempted is not recorded"));
        }
        let secret_handle = match &mut message.body.payload {
            Payload::Secret(secret) => {
                let handle =
                    handle.ok_or(ProtoError::Invalid("secret dispatched without its handle"))?;
                if handle.id() != secret.handle.id() {
                    return Err(ProtoError::Invalid("handle names another secret"));
                }
                secret.envelopes = Vec::new();
                secret.policy = Vec::new();
                Some(handle)
            }
            _ => None,
        };
        Ok(DispatchableMessage {
            message,
            level: gates.level,
            secret_handle,
        })
    }

    /// Tell whoever gets it this status in place of the one a result carries. What a recipient's
    /// failure means for the request, the endpoint of whoever asked knows better than its sender (§10.3).
    pub fn tell(&mut self, status: crate::ResultStatus) {
        if let Payload::Result(result) = &mut self.message.body.payload {
            result.status = status;
        }
    }

    /// The level it is dispatched at.
    pub fn level(&self) -> WakeLevel {
        self.level
    }

    /// Its wake.
    pub fn wake(&self) -> WakeCleared {
        WakeCleared {
            level: self.level,
            targets: self.message.header.statement.wake_targets.clone(),
        }
    }

    /// Whether the message carries a per-principal burn trigger, so its `dispatch-attempted`
    /// record was required (and is on record) before it became dispatchable.
    pub fn requires_dispatch_record(&self) -> bool {
        self.message.requires_dispatch_record()
    }

    /// What may be injected.
    pub fn payload(&self) -> DispatchPayload<'_> {
        match &self.secret_handle {
            Some(handle) => DispatchPayload::Secret(handle),
            None => DispatchPayload::Content(&self.message.body.payload),
        }
    }

    /// The validated message, for provenance and references. A secret payload in it has no
    /// envelopes and no policy left, and a result says what [`tell`](Self::tell) said last.
    pub fn message(&self) -> &ValidatedMessage {
        &self.message
    }
}
