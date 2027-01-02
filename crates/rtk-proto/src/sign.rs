//! Signed statements and the protocol's domain-separation tags.
//!
//! Every signature covers `RCE(domain_tag) ‖ RCE(value)` (architecture §4.2) through
//! `rtk_crypto`'s [`StatementClass`]: each statement type names its class, and the class names
//! the one key class allowed to sign it, so a device key can never produce a broker annotation
//! or a controller statement, and no signature verifies as another statement.

use rtk_crypto::{KeyClass, Signature, SigningKey, StatementClass, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::ProtoError;

/// A value that is signed as one class of statement.
pub trait Statement: Serialize {
    /// The class this value is signed and verified under.
    fn statement_class(&self) -> StatementClass;
}

/// A statement with its signature. The signer's key is known from context (the device
/// certificate, the space's sequencer, the identity authority) and passed to [`Signed::verify`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Signed<T> {
    /// The signed value. Read it only after [`Signed::verify`] succeeded, unless the reader is
    /// itself only routing the bytes.
    pub statement: T,
    /// Ed25519 signature over `RCE(tag) ‖ RCE(statement)`.
    pub signature: Signature,
}

impl<T: Statement> Signed<T> {
    /// Sign `statement` with `key`. Refused unless `key` is of the class the statement names.
    pub fn sign(statement: T, key: &SigningKey) -> Result<Self, ProtoError> {
        let signature = key.sign(statement.statement_class(), &statement)?;
        Ok(Signed {
            statement,
            signature,
        })
    }

    /// Verify the signature under `key` and return the statement.
    pub fn verify(&self, key: &VerifyingKey) -> Result<&T, ProtoError> {
        key.verify(
            self.statement.statement_class(),
            &self.statement,
            &self.signature,
        )?;
        Ok(&self.statement)
    }
}

/// SHA-256 of `RCE(tag) ‖ RCE(value)`: the digest every reference to a signed record uses
/// (header digests, approval digests, transcript hashes, bundle item digests).
pub fn tagged_digest<T: Serialize + ?Sized>(tag: &str, value: &T) -> Result<[u8; 32], ProtoError> {
    let mut input = Vec::new();
    rtk_codec::write_bytes(&mut input, tag.as_bytes());
    input.extend_from_slice(&rtk_codec::to_vec(value)?);
    Ok(rtk_crypto::sha256(&input))
}

/// Every statement class the core protocol signs. Tags are unique (a test checks it); each is
/// signable only by the key class it names.
pub mod classes {
    use super::{KeyClass, StatementClass};

    /// The sender-signed public header (§6.3).
    pub const HEADER: StatementClass = StatementClass::new("ratatoskr.header", KeyClass::Device);
    /// What frames a message in a transparent space (§6.2).
    pub const CLEAR_FRAME: StatementClass =
        StatementClass::new("ratatoskr.clear-frame", KeyClass::Device);
    /// Broker delivery annotations (§6.3).
    pub const DELIVERY_ANNOTATION: StatementClass =
        StatementClass::new("ratatoskr.delivery-annotation", KeyClass::Broker);
    /// Recipient-specific coalescing evidence (§11.5).
    pub const WAKE_JOIN: StatementClass =
        StatementClass::new("ratatoskr.wake-join", KeyClass::Broker);
    /// Receipts a broker issues (§9.2).
    pub const RECEIPT_BROKER: StatementClass =
        StatementClass::new("ratatoskr.receipt.broker", KeyClass::Broker);
    /// Receipts an endpoint, agent, wrapper, bridge, or custodian issues (§9.2).
    pub const RECEIPT_DEVICE: StatementClass =
        StatementClass::new("ratatoskr.receipt.device", KeyClass::Device);
    /// Attempt records (§10.3), signed by the executing device.
    pub const ATTEMPT: StatementClass = StatementClass::new("ratatoskr.attempt", KeyClass::Device);
    /// Outcome records (§10.3), signed by the executing device.
    pub const OUTCOME: StatementClass = StatementClass::new("ratatoskr.outcome", KeyClass::Device);
    /// Reconciler resolutions (§10.2).
    pub const RECONCILIATION: StatementClass =
        StatementClass::new("ratatoskr.reconciliation", KeyClass::Device);
    /// Disclosure-ledger intents (§7.10).
    pub const DISCLOSURE_INTENT: StatementClass =
        StatementClass::new("ratatoskr.disclosure-intent", KeyClass::Device);
    /// Approvals (§6.9): exactly the PRD's tag.
    pub const APPROVAL: StatementClass =
        StatementClass::new("ratatoskr.approval", KeyClass::Device);
    /// Explicit burn requests by a holder of `burn` (§8.6).
    pub const BURN_REQUEST: StatementClass =
        StatementClass::new("ratatoskr.burn-request", KeyClass::Device);
    /// A source sequencer confirms a global burn for one projection (§8.8).
    pub const PROJECTION_END: StatementClass =
        StatementClass::new("ratatoskr.projection-end", KeyClass::Broker);
    /// A sequencer names the key that goes on from it in one space (§18.4).
    pub const SEQUENCER_HANDOVER: StatementClass =
        StatementClass::new("ratatoskr.sequencer-handover", KeyClass::Broker);
    /// Sequencer signature on a tombstone.
    pub const TOMBSTONE: StatementClass =
        StatementClass::new("ratatoskr.tombstone", KeyClass::Broker);
    /// A device's agreement to reduce tombstones (§8.6).
    pub const COMPACTION: StatementClass =
        StatementClass::new("ratatoskr.compaction", KeyClass::Device);
    /// Checkpoints (§9.1).
    pub const CHECKPOINT: StatementClass =
        StatementClass::new("ratatoskr.checkpoint", KeyClass::Device);
    /// A device certificate signed by the admitting device (§4.1).
    pub const DEVICE_CERTIFICATE: StatementClass =
        StatementClass::new("ratatoskr.device-certificate", KeyClass::Device);
    /// A device certificate signed by the principal's recovery signer (§4.1).
    pub const DEVICE_CERTIFICATE_RECOVERY: StatementClass = StatementClass::new(
        "ratatoskr.device-certificate.recovery",
        KeyClass::RecoverySigner,
    );
    /// A device certificate signed by an org's enrollment service (§4.2).
    pub const DEVICE_CERTIFICATE_ORG: StatementClass = StatementClass::new(
        "ratatoskr.device-certificate.org",
        KeyClass::IdentityAuthority,
    );
    /// Authority confirmation of a parent or device-code admission (§4.2).
    pub const SPONSORED_ADMISSION: StatementClass = StatementClass::new(
        "ratatoskr.identity.sponsored-admission",
        KeyClass::IdentityAuthority,
    );
    /// A custodian key certified by its device (§4.1, §7.11).
    pub const CUSTODIAN_KEY: StatementClass =
        StatementClass::new("ratatoskr.custodian-key", KeyClass::Device);
    /// Principal credentials (§4.1), issued by the identity authority.
    pub const PRINCIPAL_CREDENTIAL: StatementClass = StatementClass::new(
        "ratatoskr.principal-credential",
        KeyClass::IdentityAuthority,
    );
    /// Join-consent (§4.3), signed by the invitee's endpoint.
    pub const JOIN_CONSENT: StatementClass =
        StatementClass::new("ratatoskr.join-consent", KeyClass::Device);
    /// The broker's session challenge carrying its offer and the selection (§4.9, §23.4).
    pub const SESSION_CHALLENGE: StatementClass =
        StatementClass::new("ratatoskr.session.challenge", KeyClass::Broker);
    /// The device's session proof: certifies the session key over the transcript (§4.9).
    pub const SESSION_PROOF: StatementClass =
        StatementClass::new("ratatoskr.session.proof", KeyClass::Device);
    /// A WSS frame batch, signed with the session key (§4.9).
    pub const FRAME_BATCH: StatementClass =
        StatementClass::new("ratatoskr.frame-batch", KeyClass::Session);
    /// An HTTPS request proof, signed with the session key (§4.9).
    pub const HTTP_REQUEST: StatementClass =
        StatementClass::new("ratatoskr.http-request", KeyClass::Session);
    /// A secret use request with its caller-bound use passport (§7.11), signed by the attested
    /// cell's ephemeral key.
    pub const SECRET_USE: StatementClass =
        StatementClass::new("ratatoskr.secret-use", KeyClass::Session);
    /// A recipient's consent to precisely one secret offer (§7.11).
    pub const SECRET_ACCEPTANCE: StatementClass =
        StatementClass::new("ratatoskr.secret-acceptance", KeyClass::Device);
    /// Whose the policy issuer of a secret is (§7.11), signed by its creator's device.
    pub const SECRET_AUTHORITY: StatementClass =
        StatementClass::new("ratatoskr.secret-authority", KeyClass::Device);
    /// `consent:narrow` signed by a device key (§12.9).
    pub const CONSENT_NARROW: StatementClass =
        StatementClass::new("ratatoskr.consent.narrow", KeyClass::Device);
    /// Controller statements (§12.9): one tag per statement kind, all controller-class.
    pub const CONTROLLER_CONSENT_NARROW: StatementClass =
        StatementClass::new("ratatoskr.controller.consent-narrow", KeyClass::Controller);
    /// A consent statement signed by its commitment.
    pub const CONTROLLER_CONSENT_SEALED: StatementClass =
        StatementClass::new("ratatoskr.controller.consent-sealed", KeyClass::Controller);
    /// The `consent:replace` that starts anew.
    pub const CONTROLLER_CONSENT_RESET: StatementClass =
        StatementClass::new("ratatoskr.controller.consent-reset", KeyClass::Controller);
    /// `consent:loosen`.
    pub const CONTROLLER_CONSENT_LOOSEN: StatementClass =
        StatementClass::new("ratatoskr.controller.consent-loosen", KeyClass::Controller);
    /// `consent:replace`.
    pub const CONTROLLER_CONSENT_REPLACE: StatementClass =
        StatementClass::new("ratatoskr.controller.consent-replace", KeyClass::Controller);
    /// `controller:change`.
    pub const CONTROLLER_CHANGE: StatementClass =
        StatementClass::new("ratatoskr.controller.change", KeyClass::Controller);
    /// A veto of a pending `controller:change`.
    pub const CONTROLLER_VETO: StatementClass =
        StatementClass::new("ratatoskr.controller.veto", KeyClass::Controller);
    /// `derivative-relax`.
    pub const CONTROLLER_DERIVATIVE_RELAX: StatementClass = StatementClass::new(
        "ratatoskr.controller.derivative-relax",
        KeyClass::Controller,
    );
    /// The `consent:loosen` of a published derivative decision.
    pub const CONTROLLER_DERIVATIVE_LOOSEN: StatementClass = StatementClass::new(
        "ratatoskr.controller.derivative-loosen",
        KeyClass::Controller,
    );
    /// A thread-specific release of a signed copy restriction.
    pub const CONTROLLER_LIFT_THREAD: StatementClass =
        StatementClass::new("ratatoskr.controller.lift-thread", KeyClass::Controller);
    /// The `consent:loosen` for one member's mentions.
    pub const CONTROLLER_MENTION_PULL: StatementClass =
        StatementClass::new("ratatoskr.controller.mention-pull", KeyClass::Controller);
    /// An author's bridge opt-in.
    pub const CONTROLLER_BRIDGE_OPT_IN: StatementClass =
        StatementClass::new("ratatoskr.controller.bridge-opt-in", KeyClass::Controller);
    /// The answer to an `ask` decision.
    pub const CONTROLLER_ASK_ANSWER: StatementClass =
        StatementClass::new("ratatoskr.controller.ask-answer", KeyClass::Controller);
    /// A secret `reveal` to a controller.
    pub const CONTROLLER_REVEAL: StatementClass =
        StatementClass::new("ratatoskr.controller.reveal", KeyClass::Controller);
    /// A controller allows one exact reveal after the objection window (§12.9).
    pub const CONTROLLER_REVEAL_ALLOW: StatementClass =
        StatementClass::new("ratatoskr.controller.reveal-allow", KeyClass::Controller);
    /// A controller allows one high-risk dispatch (§25 F1).
    pub const CONTROLLER_DISPATCH_ALLOW: StatementClass =
        StatementClass::new("ratatoskr.controller.dispatch-allow", KeyClass::Controller);
    /// A controller's approval for an org-managed agent (§25 F1).
    pub const CONTROLLER_APPROVAL: StatementClass =
        StatementClass::new("ratatoskr.controller.approval", KeyClass::Controller);
    /// An external-key role binding (§4.11).
    pub const CONTROLLER_ROLE_BINDING: StatementClass =
        StatementClass::new("ratatoskr.controller.role-binding", KeyClass::Controller);
    /// A ceremony confirmation over the digest of the rendered decision (§20.1).
    pub const CEREMONY_CONFIRMATION: StatementClass =
        StatementClass::new("ratatoskr.ceremony", KeyClass::Device);
    /// A hardware authenticator's signature that a person was at it for one confirmation (§20.1).
    pub const CEREMONY_PRESENCE: StatementClass =
        StatementClass::new("ratatoskr.ceremony.presence", KeyClass::Controller);
    /// A bundle manifest with its freshness stamp (§5.1), signed by the exporting device.
    pub const BUNDLE_MANIFEST: StatementClass =
        StatementClass::new("ratatoskr.bundle", KeyClass::Device);
    /// An outbound send a bundle carries to the sequencer (§5.1), signed whole by its sending
    /// device: the stand-in for the frame batch signature that covers a send on the network.
    pub const BUNDLE_OUTBOUND: StatementClass =
        StatementClass::new("ratatoskr.bundle.outbound", KeyClass::Device);
    /// A directory card (§13.1).
    pub const CARD: StatementClass = StatementClass::new("ratatoskr.card", KeyClass::Device);

    /// Every class above.
    pub const ALL: &[StatementClass] = &[
        HEADER,
        CLEAR_FRAME,
        DELIVERY_ANNOTATION,
        WAKE_JOIN,
        RECEIPT_BROKER,
        RECEIPT_DEVICE,
        ATTEMPT,
        OUTCOME,
        RECONCILIATION,
        DISCLOSURE_INTENT,
        APPROVAL,
        BURN_REQUEST,
        TOMBSTONE,
        PROJECTION_END,
        SEQUENCER_HANDOVER,
        COMPACTION,
        CHECKPOINT,
        DEVICE_CERTIFICATE,
        DEVICE_CERTIFICATE_RECOVERY,
        DEVICE_CERTIFICATE_ORG,
        SPONSORED_ADMISSION,
        CUSTODIAN_KEY,
        PRINCIPAL_CREDENTIAL,
        JOIN_CONSENT,
        SESSION_CHALLENGE,
        SESSION_PROOF,
        FRAME_BATCH,
        HTTP_REQUEST,
        SECRET_USE,
        SECRET_AUTHORITY,
        SECRET_ACCEPTANCE,
        CONSENT_NARROW,
        CONTROLLER_CONSENT_NARROW,
        CONTROLLER_CONSENT_SEALED,
        CONTROLLER_CONSENT_RESET,
        CONTROLLER_CONSENT_LOOSEN,
        CONTROLLER_CONSENT_REPLACE,
        CONTROLLER_CHANGE,
        CONTROLLER_VETO,
        CONTROLLER_DERIVATIVE_RELAX,
        CONTROLLER_DERIVATIVE_LOOSEN,
        CONTROLLER_LIFT_THREAD,
        CONTROLLER_MENTION_PULL,
        CONTROLLER_BRIDGE_OPT_IN,
        CONTROLLER_ASK_ANSWER,
        CONTROLLER_REVEAL,
        CONTROLLER_REVEAL_ALLOW,
        CONTROLLER_DISPATCH_ALLOW,
        CONTROLLER_APPROVAL,
        CONTROLLER_ROLE_BINDING,
        CEREMONY_CONFIRMATION,
        CEREMONY_PRESENCE,
        BUNDLE_MANIFEST,
        BUNDLE_OUTBOUND,
        CARD,
    ];
}
