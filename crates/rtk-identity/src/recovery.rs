//! Recovery signer/code use, objection windows and safe-rejoin decisions.

use std::collections::BTreeSet;

use rtk_crypto::Rng;
use rtk_types::{DeviceId, DurationMs, PrincipalId, Timestamp};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::error::IdentityError;

/// A high-entropy recovery code.  It has no `Debug`, `Display`, or serialization implementation.
pub struct RecoveryCode(Zeroizing<Vec<u8>>);

impl Clone for RecoveryCode {
    fn clone(&self) -> Self {
        Self(Zeroizing::new(self.0.to_vec()))
    }
}

impl RecoveryCode {
    /// Generates a 128-bit code with the injected RNG.
    pub fn generate(rng: &mut dyn Rng) -> Self {
        let mut bytes = vec![0u8; 16];
        rng.fill_bytes(&mut bytes);
        Self(Zeroizing::new(bytes))
    }

    /// Imports code bytes supplied by a native client.  At least 80 bits are required by §3.9.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, IdentityError> {
        if bytes.len() < 10 {
            return Err(IdentityError::BoundViolated(
                rtk_types::Param::PassphraseEntropy,
            ));
        }
        Ok(Self(Zeroizing::new(bytes.to_vec())))
    }

    fn digest(&self) -> [u8; 32] {
        rtk_crypto::sha256(&self.0)
    }

    /// Returns the public identifier derived locally from this code.  The code bytes remain in
    /// the zeroizing container and never cross an API boundary.
    pub fn signer_id(&self) -> RecoverySignerId {
        RecoverySignerId(self.digest())
    }
}

impl Drop for RecoveryCode {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// A public identifier for a recovery signer; the signer secret is never represented here.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RecoverySignerId(pub [u8; 32]);

/// The public recovery-signer state after deriving it from a code.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RecoverySigner {
    /// Opaque signer identifier.
    pub id: RecoverySignerId,
    /// Generation; use of a code increments it and invalidates the prior signer.
    pub generation: u64,
}

/// Local single-use recovery-code register.  It stores only digests.
#[derive(Clone, Debug, Default)]
pub struct RecoveryCodeStore {
    used: BTreeSet<[u8; 32]>,
    generation: u64,
}

impl RecoveryCodeStore {
    /// Consumes a code locally, derives the next signer and rotates the signer generation.
    pub fn consume(&mut self, code: &RecoveryCode) -> Result<RecoverySigner, IdentityError> {
        let digest = code.digest();
        if !self.used.insert(digest) {
            return Err(IdentityError::NotAdmitted);
        }
        self.generation = self.generation.saturating_add(1);
        Ok(RecoverySigner {
            id: RecoverySignerId(digest),
            generation: self.generation,
        })
    }

    /// Number of consumed generations.
    pub fn generation(&self) -> u64 {
        self.generation
    }
}

/// The four member-visible recovery/re-issuance event kinds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RecoveryEventKind {
    /// A new principal was created.
    NewPrincipal,
    /// A new device was approved by a surviving device.
    NewDevice,
    /// Recovery signer restored an endpoint.
    RecoveredWithRecoveryKey,
    /// Identity authority re-issued a principal without continuity.
    IdentityReissued,
    /// Controller set was re-established after a contested change.
    ControllerSetReestablished,
}

/// A recovery/re-issuance event and its objection window.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryEvent {
    /// Principal affected.
    pub principal: PrincipalId,
    /// Event kind.
    pub kind: RecoveryEventKind,
    /// Optional approving/replacing device.
    pub device: Option<DeviceId>,
    /// Organization named in re-issuance/re-establishment text.
    pub org: Option<rtk_types::OrgId>,
    /// Proposed at.
    pub proposed_at: Timestamp,
    /// Window end.
    pub window_ends: Timestamp,
}

/// Recovery loss case used for authorization and content scope.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RecoveryLossCase {
    /// One device lost while one remains.
    ReplaceDevice,
    /// All devices lost but recovery signer remains.
    RecoverySigner,
    /// Everything lost; identity is re-issued.
    Reissue,
    /// Controller set contested.
    ControllerSet,
}

/// The high-risk rights withheld while recovery is objectionable.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RecoveryRight {
    /// Invite.
    Invite,
    /// Admit.
    Admit,
    /// Declassify.
    Declassify,
    /// Share secrets.
    SecretShare,
    /// Spend above a threshold.
    Spend,
}

/// Recovery window decision.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RecoveryDecision {
    /// Event is broadcast; high-risk rights remain withheld.
    WindowOpen(RecoveryEvent),
    /// Event was vetoed and has no effect.
    Vetoed,
    /// Event applies after an unvetoed window.
    Applied(RecoveryEvent),
}

/// Starts or resolves a recovery objection window.  The window must be at least 24 hours.
pub fn evaluate_recovery(
    event: RecoveryEvent,
    now: Timestamp,
    vetoed: bool,
) -> Result<RecoveryDecision, IdentityError> {
    if vetoed {
        return Ok(RecoveryDecision::Vetoed);
    }
    if now >= event.window_ends {
        Ok(RecoveryDecision::Applied(event))
    } else {
        Ok(RecoveryDecision::WindowOpen(event))
    }
}

/// Constructs a recovery event with the bound-checked objection window.
pub fn recovery_event(
    principal: PrincipalId,
    kind: RecoveryEventKind,
    device: Option<DeviceId>,
    org: Option<rtk_types::OrgId>,
    proposed_at: Timestamp,
    window: DurationMs,
) -> Result<RecoveryEvent, IdentityError> {
    if window < DurationMs::from_hours(24) {
        return Err(IdentityError::BoundViolated(
            rtk_types::Param::ControllerObjectionWindow,
        ));
    }
    Ok(RecoveryEvent {
        principal,
        kind,
        device,
        org,
        proposed_at,
        window_ends: proposed_at
            .checked_add(window)
            .ok_or(IdentityError::Invalid("recovery window"))?,
    })
}

/// Whether a right is withheld while the objection window is open.
pub fn right_withheld(decision: &RecoveryDecision, right: RecoveryRight) -> bool {
    let _ = right;
    matches!(decision, RecoveryDecision::WindowOpen(_))
}

/// Exact member-visible text required by §4.6/§20.
pub fn member_visible_text(event: &RecoveryEvent) -> String {
    match event.kind {
        RecoveryEventKind::NewPrincipal => "A new principal was enrolled.".to_owned(),
        RecoveryEventKind::NewDevice => format!(
            "A principal added device {} (approved by a surviving device).",
            event
                .device
                .map_or_else(|| "unknown".to_owned(), |id| id.to_string())
        ),
        RecoveryEventKind::RecoveredWithRecoveryKey => {
            "The principal recovered using a recovery key. No device survived.".to_owned()
        }
        RecoveryEventKind::IdentityReissued => format!(
            "The principal's identity was re-issued by {}. There is no cryptographic continuity.",
            event.org.map_or_else(
                || "the identity authority".to_owned(),
                |org| org.to_string()
            )
        ),
        RecoveryEventKind::ControllerSetReestablished => format!(
            "{}'s controller set was re-established by {} after a contested change.",
            event.principal,
            event.org.map_or_else(
                || "the identity authority".to_owned(),
                |org| org.to_string()
            )
        ),
    }
}

/// Renders the full device-replacement event when the caller knows the approving and removed
/// device references.  Keeping this separate avoids putting a private roster or a member name in
/// the recovery state machine itself.
pub fn new_device_member_visible_text(
    principal_name: &str,
    new_device: DeviceId,
    approving_device: DeviceId,
    removed_device: DeviceId,
) -> String {
    format!(
        "{principal_name} added device {new_device} (approved by {approving_device}) and removed {removed_device}."
    )
}

/// Safe-rejoin input from the endpoint, broker, hardware counter and witnessed checkpoints.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SafeRejoinInput {
    /// Local monotonic generation.
    pub local_generation: u64,
    /// Broker's signed generation.
    pub broker_generation: u64,
    /// Hardware counter, if present.
    pub hardware_counter: Option<u64>,
    /// MLS epoch behind queued handshakes by more than this value.
    pub unexplained_epoch_gap: bool,
    /// Broker record older than independent member checkpoint evidence.
    pub broker_older_than_checkpoint: bool,
    /// Device key revoked or suspected compromised.
    pub key_revoked_or_suspect: bool,
}

/// Safe-rejoin state/result.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SafeRejoinDecision {
    /// Normal operation may continue.
    Normal,
    /// Broker is restored/regressed; no E2/E3 work may start.
    BrokerRegressed,
    /// Local state was restored; zeroize MLS and rejoin with a fresh leaf.
    Restored,
    /// Device admission is required again before rejoining.
    ReadmissionRequired,
}

/// Evaluates the safe-rejoin startup state machine.
pub fn safe_rejoin_decision(input: SafeRejoinInput) -> Result<SafeRejoinDecision, IdentityError> {
    if input.broker_older_than_checkpoint
        && input.local_generation >= input.broker_generation
        && input
            .hardware_counter
            .is_none_or(|counter| counter <= input.local_generation)
    {
        return Err(IdentityError::BrokerRecordRegressed);
    }
    if input.local_generation < input.broker_generation
        || input
            .hardware_counter
            .is_some_and(|counter| counter > input.local_generation)
        || input.unexplained_epoch_gap
    {
        return Ok(if input.key_revoked_or_suspect {
            SafeRejoinDecision::ReadmissionRequired
        } else {
            SafeRejoinDecision::Restored
        });
    }
    Ok(SafeRejoinDecision::Normal)
}

/// Marks a restored E3 attempt without an outcome.  It is never retried.
pub fn restored_attempt_outcome(evidence_complete: bool) -> rtk_types::Outcome {
    if evidence_complete {
        rtk_types::Outcome::OutcomeUnknown { reason: None }
    } else {
        rtk_types::Outcome::OutcomeUnknown {
            reason: Some(rtk_types::UnknownReason::EvidenceGap),
        }
    }
}
