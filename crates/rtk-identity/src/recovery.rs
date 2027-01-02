//! Recovery signer/code use, objection windows and safe-rejoin decisions.

use rtk_crypto::{KeyClass, Rng, StatementClass, VerifyingKey, X25519Public, X25519Secret};
use rtk_proto::{ControllerSignature, Signed, Statement};
use rtk_types::{DeviceId, DurationMs, PrincipalId, Timestamp};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::error::IdentityError;

/// A high-entropy recovery code.  It has no `Debug`, `Display`, or serialization implementation.
pub struct RecoveryCode(Zeroizing<Vec<u8>>);

impl RecoveryCode {
    /// Generates a 128-bit code with the injected RNG.
    pub fn generate(rng: &mut dyn Rng) -> Self {
        let mut bytes = vec![0u8; 16];
        rng.fill_bytes(&mut bytes);
        Self(Zeroizing::new(bytes))
    }

    /// Imports code bytes supplied by a native client. At least 128 bits are required for a
    /// recovery bearer, which is stricter than the general passphrase floor.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, IdentityError> {
        if bytes.len() < 16 {
            return Err(IdentityError::BoundViolated(
                rtk_types::Param::PassphraseEntropy,
            ));
        }
        Ok(Self(Zeroizing::new(bytes.to_vec())))
    }

    fn digest(&self) -> [u8; 32] {
        rtk_crypto::sha256(&self.verifying_key().to_bytes())
    }

    fn seed(&self) -> [u8; 32] {
        let mut material = [0u8; 32];
        rtk_crypto::hkdf_sha256(
            b"ratatoskr-recovery-signer-salt",
            &self.0,
            b"ratatoskr-recovery-signer-v1",
            &mut material,
        )
        .expect("HKDF output length is fixed");
        let seed = material;
        material.zeroize();
        seed
    }

    /// Derives the public Ed25519 recovery-signer key without exposing the secret seed.
    pub fn verifying_key(&self) -> VerifyingKey {
        let mut seed = self.seed();
        let signing = ed25519_dalek::SigningKey::from_bytes(&seed);
        let public = signing.verifying_key().to_bytes();
        seed.zeroize();
        VerifyingKey::from_bytes(&public)
            .expect("Ed25519 signing key always yields a valid public key")
    }

    /// Signs a recovery-authorized statement locally. The recovery code itself never crosses the
    /// API boundary; only the derived signature is returned.
    pub fn sign<T: Statement>(&self, value: &T) -> Result<rtk_crypto::Signature, IdentityError> {
        use ed25519_dalek::Signer;

        if value.statement_class().signer() != KeyClass::RecoverySigner {
            return Err(IdentityError::PolicyDenied);
        }

        let mut seed = self.seed();
        let signing = ed25519_dalek::SigningKey::from_bytes(&seed);
        let message = match rtk_crypto::signed_bytes(value.statement_class(), value) {
            Ok(message) => message,
            Err(_) => {
                seed.zeroize();
                return Err(IdentityError::Invalid("recovery statement encoding"));
            }
        };
        let signature = signing.sign(&message);
        seed.zeroize();
        Ok(rtk_crypto::Signature::from_bytes(&signature.to_bytes()))
    }

    /// The key that opens what is sealed to this code: the wrap of each backup's own key (§7.9,
    /// §4.11). It is derived under a label of its own, so the signer never encrypts, and whoever
    /// holds it can sign nothing.
    pub fn backup_key(&self) -> X25519Secret {
        let mut seed = Zeroizing::new([0u8; 32]);
        rtk_crypto::hkdf_sha256(
            b"ratatoskr-recovery-backup-salt",
            &self.0,
            b"ratatoskr-recovery-backup-v1",
            seed.as_mut(),
        )
        .expect("HKDF output length is fixed");
        X25519Secret::generate(&mut rtk_crypto::SeededRng::from_seed(*seed))
    }

    /// This code's own word that backups of `principal` are sealed to [`Self::backup_key`].
    pub fn bind_backup_key(
        &self,
        principal: PrincipalId,
    ) -> Result<Signed<BackupKeyBinding>, IdentityError> {
        self.named(BackupKeyBinding {
            principal,
            key: self.backup_key().public_key(),
            made_at: None,
            code: None,
        })
    }

    /// What an external recovery key signs so that this code opens the backups of `principal`
    /// (§4.11). The code recovers nothing: it is a backup code of its own.
    pub fn backup_code_grant(&self, principal: PrincipalId, made_at: Timestamp) -> BackupCodeGrant {
        BackupCodeGrant {
            principal,
            key: self.backup_key().public_key(),
            signer: self.verifying_key(),
            made_at,
        }
    }

    /// The word of this backup code for [`Self::backup_key`], with the signature of an external
    /// recovery key on its grant. Without one only the computer it was made on can take it.
    pub fn bind_backup_code(
        &self,
        principal: PrincipalId,
        made_at: Timestamp,
        role: Option<ControllerSignature>,
    ) -> Result<Signed<BackupKeyBinding>, IdentityError> {
        self.named(BackupKeyBinding {
            principal,
            key: self.backup_key().public_key(),
            made_at: Some(made_at),
            code: Some(Box::new(BackupCode {
                signer: self.verifying_key(),
                role,
            })),
        })
    }

    fn named(
        &self,
        statement: BackupKeyBinding,
    ) -> Result<Signed<BackupKeyBinding>, IdentityError> {
        Ok(Signed {
            signature: self.sign(&statement)?,
            statement,
        })
    }

    /// Returns the public identifier derived locally from this code.  The code bytes remain in
    /// the zeroizing container and never cross an API boundary.
    pub fn signer_id(&self) -> RecoverySignerId {
        RecoverySignerId(self.digest())
    }
}

/// What a device asks the person's recovery client for: to hand over from the code in force to a
/// fresh one while the person still has their devices (§4.6, §4.11). None of it is secret, and none
/// of it is trusted: what comes back is checked by its own signature.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodeChangeRequest {
    /// The principal.
    pub principal: PrincipalId,
    /// The device that asks and agrees to the change.
    pub device: DeviceId,
    /// The recovery signer in force, by which the client tells a code that no longer counts.
    pub signer: VerifyingKey,
    /// The first date for it that is behind all that the device holds of the principal. A change of the
    /// code dated no later than the last one never counts.
    pub not_before: Timestamp,
}

/// The recovery signer's word for the key a principal's backups are sealed to (§7.9).
pub const BACKUP_KEY_BINDING: StatementClass = StatementClass::new(
    "ratatoskr.identity.backup-key-binding",
    KeyClass::RecoverySigner,
);

/// What an external recovery key says of a backup code (§4.11).
pub const BACKUP_CODE_GRANT: StatementClass =
    StatementClass::new("ratatoskr.identity.backup-code", KeyClass::Controller);

/// The key a principal's backups are sealed to, named by its recovery signer (§7.9, §4.11).
///
/// Only the holder of the recovery signer can make one, so a device that checks it against the
/// signer in force seals a backup to nobody else, whoever hands it the binding. It ends with the
/// signer: a replaced one names no key any more.
///
/// A recovery code derives the key itself. A recovery key that can only sign names the key of a
/// backup code, which its person has on paper beside it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupKeyBinding {
    /// Whose backups.
    pub principal: PrincipalId,
    /// What they are sealed to.
    pub key: X25519Public,
    /// When a backup code was made. A signer can name one after another, and the older never takes
    /// the place of the newer. A recovery code names only its own key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub made_at: Option<Timestamp>,
    /// Set where the backup code signs for itself, because the recovery signer in force does not.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<Box<BackupCode>>,
}

/// A backup code that signs its own [`BackupKeyBinding`]. It opens backups and recovers nothing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupCode {
    /// The key with which the code signs.
    pub signer: VerifyingKey,
    /// An external recovery key's signature on the [`BackupCodeGrant`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<ControllerSignature>,
}

/// What an external recovery key signs for a backup code (§4.11).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupCodeGrant {
    pub principal: PrincipalId,
    pub key: X25519Public,
    pub signer: VerifyingKey,
    pub made_at: Timestamp,
}

impl BackupKeyBinding {
    /// Whether the external recovery key of `role` granted this backup code. The caller decides
    /// whether the role still counts.
    pub fn granted_by(&self, role: &crate::ExternalRoleBinding) -> Result<bool, IdentityError> {
        let (Some(made_at), Some(code)) = (self.made_at, &self.code) else {
            return Ok(false);
        };
        let Some(signature) = &code.role else {
            return Ok(false);
        };
        if role.principal() != self.principal
            || role.role() != rtk_proto::BindingRole::RecoverySigner
            || made_at < role.validity_start()
            || made_at >= role.expiry()
        {
            return Ok(false);
        }
        crate::controller::verify_material_signature(
            role.key(),
            signature,
            BACKUP_CODE_GRANT,
            &BackupCodeGrant {
                principal: self.principal,
                key: self.key,
                signer: code.signer,
                made_at,
            },
            role.monitored_certificate(),
            None,
        )
    }
}

impl Statement for BackupKeyBinding {
    fn statement_class(&self) -> StatementClass {
        BACKUP_KEY_BINDING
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
    /// Public key derived from the consumed recovery code.
    pub key: VerifyingKey,
    /// Generation; use of a code increments it and invalidates the prior signer.
    pub generation: u64,
}

/// Local single-use recovery-code register.  It stores only digests.
#[derive(Debug, Default)]
pub struct RecoveryCodeStore {
    enrolled: Option<RecoverySignerId>,
    generation: u64,
}

impl RecoveryCodeStore {
    /// Enrolls the current recovery code's public signer identifier into the local authority
    /// record. The code itself never leaves the native client.
    pub fn enroll(&mut self, code: &RecoveryCode) -> RecoverySigner {
        let signer = RecoverySigner {
            id: RecoverySignerId(rtk_crypto::sha256(&code.verifying_key().to_bytes())),
            key: code.verifying_key(),
            generation: self.generation,
        };
        self.enrolled = Some(signer.id);
        signer
    }

    /// Consumes the enrolled code exactly once and rotates to a fresh high-entropy code/signer.
    pub fn consume(
        &mut self,
        code: &RecoveryCode,
        rng: &mut dyn Rng,
    ) -> Result<(RecoverySigner, RecoveryCode), IdentityError> {
        if self.enrolled != Some(code.signer_id()) {
            return Err(IdentityError::NotAdmitted);
        }
        self.generation = self.generation.saturating_add(1);
        let next = RecoveryCode::generate(rng);
        let signer = RecoverySigner {
            id: RecoverySignerId(rtk_crypto::sha256(&next.verifying_key().to_bytes())),
            key: next.verifying_key(),
            generation: self.generation,
        };
        self.enrolled = Some(signer.id);
        Ok((signer, next))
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
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RecoveryEvent {
    /// Principal affected.
    pub principal: PrincipalId,
    /// Event kind.
    pub kind: RecoveryEventKind,
    /// Optional approving/replacing device.
    pub device: Option<DeviceId>,
    /// Surviving device that approved a replacement, when this is a device-loss event.
    pub approving_device: Option<DeviceId>,
    /// Device removed as part of a replacement, when known.
    pub removed_device: Option<DeviceId>,
    /// Organization named in re-issuance/re-establishment text.
    pub org: Option<rtk_types::OrgId>,
    /// Signer-supplied proposal time, retained for display only.
    pub proposed_at: Timestamp,
    /// Broker/KT sequencing time. The objection window is measured from this value.
    pub sequenced_at: Timestamp,
    window_ends: Timestamp,
}

impl RecoveryEvent {
    /// Exact total-loss principal marking for card/label consumers.
    pub fn principal_marking(&self) -> Option<crate::markings::IdentityMarking> {
        (self.kind == RecoveryEventKind::IdentityReissued)
            .then_some(crate::markings::IdentityMarking::ReissuedNoContinuity)
    }
    /// Sequencing-derived objection-window end.
    pub fn window_ends(&self) -> Timestamp {
        self.window_ends
    }

    /// Digest used by a veto statement.
    pub fn digest(&self) -> Result<[u8; 32], IdentityError> {
        rtk_proto::tagged_digest("ratatoskr.recovery-event", self)
            .map_err(|_| IdentityError::Invalid("recovery event digest"))
    }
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

/// Authority named by the recovery loss-case table.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RecoveryAuthority {
    /// A surviving device with local user verification.
    SurvivingDevice(DeviceId),
    /// The enrolled recovery signer.
    RecoverySigner,
    /// Identity-authority re-identification.
    IdentityAuthority,
}

/// Checks the exact authority allowed for each loss case. Content scope remains with the driver,
/// which receives this typed decision before it opens a backup or issues a certificate.
pub fn authorize_recovery(
    case: RecoveryLossCase,
    authority: RecoveryAuthority,
) -> Result<(), IdentityError> {
    let allowed = matches!(
        (case, authority),
        (
            RecoveryLossCase::ReplaceDevice,
            RecoveryAuthority::SurvivingDevice(_)
        ) | (
            RecoveryLossCase::RecoverySigner,
            RecoveryAuthority::RecoverySigner
        ) | (
            RecoveryLossCase::Reissue,
            RecoveryAuthority::IdentityAuthority
        ) | (
            RecoveryLossCase::ControllerSet,
            RecoveryAuthority::IdentityAuthority
        )
    );
    if allowed {
        Ok(())
    } else {
        Err(IdentityError::PolicyDenied)
    }
}

/// Exact member-visible recovery text with the principal and organization names supplied by the
/// authority layer. The decision crate never invents names from opaque IDs.
pub fn member_visible_text_named(
    event: &RecoveryEvent,
    principal_name: &str,
    org_name: Option<&str>,
) -> String {
    match event.kind {
        RecoveryEventKind::NewPrincipal => {
            format!("{principal_name} was enrolled as a new principal.")
        }
        RecoveryEventKind::NewDevice => {
            match (event.device, event.approving_device, event.removed_device) {
                (Some(new_device), Some(approving_device), Some(removed_device)) => format!(
                    "{principal_name} added device {new_device} (approved by {approving_device}) and removed {removed_device}."
                ),
                _ => format!("{principal_name} added a device (approved by a surviving device)."),
            }
        }
        RecoveryEventKind::RecoveredWithRecoveryKey => {
            format!("{principal_name} recovered using a recovery key. No device survived.")
        }
        RecoveryEventKind::IdentityReissued => format!(
            "{principal_name}'s identity was re-issued by {}. There is no cryptographic continuity.",
            org_name.unwrap_or("the identity authority")
        ),
        RecoveryEventKind::ControllerSetReestablished => format!(
            "{principal_name}'s controller set was re-established by {} after a contested change.",
            org_name.unwrap_or("the identity authority")
        ),
    }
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

/// Starts or resolves the objection window of the recovery `event`, which the journal holds first at
/// `announced`. The window must be at least 24 hours.
pub fn evaluate_recovery(
    event: RecoveryEvent,
    announced: crate::JournalPoint,
    now: Timestamp,
    device_vetoes: &[(
        Signed<crate::controller::DeviceControllerVeto>,
        crate::JournalPoint,
    )],
    recovery_vetoes: &[(
        Signed<crate::controller::RecoveryControllerVeto>,
        crate::JournalPoint,
    )],
    device_set: &crate::core::DeviceSet,
) -> Result<RecoveryDecision, IdentityError> {
    let objected = objection_to(
        &event,
        announced,
        now,
        device_vetoes,
        recovery_vetoes,
        device_set,
    )?;
    Ok(decided(event, now, objected.is_some()))
}

/// Where the recovery `event` stands at `now`.
pub(crate) fn decided(event: RecoveryEvent, now: Timestamp, objected: bool) -> RecoveryDecision {
    if objected {
        RecoveryDecision::Vetoed
    } else if now >= event.window_ends {
        RecoveryDecision::Applied(event)
    } else {
        RecoveryDecision::WindowOpen(event)
    }
}

/// Where the first veto is, up to `now`, that counts as an objection to the recovery `event`, which the
/// journal holds first at `announced`. The vetoes are in journal order.
pub(crate) fn objection_to(
    event: &RecoveryEvent,
    announced: crate::JournalPoint,
    now: Timestamp,
    device_vetoes: &[(
        Signed<crate::controller::DeviceControllerVeto>,
        crate::JournalPoint,
    )],
    recovery_vetoes: &[(
        Signed<crate::controller::RecoveryControllerVeto>,
        crate::JournalPoint,
    )],
    device_set: &crate::core::DeviceSet,
) -> Result<Option<crate::JournalPoint>, IdentityError> {
    if device_set.principal() != event.principal {
        return Err(IdentityError::NotAdmitted);
    }
    let (principal, digest) = (event.principal, event.digest()?);
    // It has to stand behind the announcement and to be dated before the window ends. No other date
    // matters: the server's clock may have been set back since the announcement. Only where nothing
    // says where they stand (`JournalPoint::from`) the dates have to.
    let from = match announced.position {
        u64::MAX => event.sequenced_at,
        _ => Timestamp::from_millis(0),
    };
    let window = from..event.window_ends;
    let behind = |at: &crate::JournalPoint| at.position >= announced.position;
    let device_vetoes = &device_vetoes[device_vetoes.partition_point(|(_, at)| !behind(at))..];
    let recovery_vetoes =
        &recovery_vetoes[recovery_vetoes.partition_point(|(_, at)| !behind(at))..];
    let recovered = event
        .device
        .filter(|_| event.kind == RecoveryEventKind::RecoveredWithRecoveryKey);
    let by_device = match recovered {
        Some(recovered) => crate::controller::first_objection(
            principal,
            digest,
            device_vetoes,
            device_set,
            announced,
            recovered,
            now,
            &window,
        ),
        None => crate::controller::first_device_veto(
            principal,
            digest,
            device_vetoes,
            device_set,
            now,
            &window,
        ),
    };
    let by_code = crate::controller::first_recovery_veto(
        principal,
        digest,
        recovery_vetoes,
        device_set,
        now,
        &window,
    );
    Ok((by_device.into_iter().chain(by_code)).min_by_key(|at| at.position))
}

/// Constructs a recovery event with the bound-checked objection window.
pub fn recovery_event(
    principal: PrincipalId,
    kind: RecoveryEventKind,
    device: Option<DeviceId>,
    org: Option<rtk_types::OrgId>,
    proposed_at: Timestamp,
    sequenced_at: Timestamp,
    window: DurationMs,
) -> Result<RecoveryEvent, IdentityError> {
    if proposed_at.is_ahead_of(sequenced_at) {
        return Err(IdentityError::PolicyDenied);
    }
    rtk_types::defaults::Param::ControllerObjectionWindow
        .check(rtk_types::defaults::Value::Duration(window))
        .map_err(|_| IdentityError::BoundViolated(rtk_types::Param::ControllerObjectionWindow))?;
    Ok(RecoveryEvent {
        principal,
        kind,
        device,
        approving_device: None,
        removed_device: None,
        org,
        proposed_at,
        sequenced_at,
        window_ends: sequenced_at
            .max(proposed_at)
            .checked_add(window)
            .ok_or(IdentityError::Invalid("recovery window"))?,
    })
}

/// Constructs the member-visible one-device-loss event with all three device identities bound into
/// the event record.
#[allow(clippy::too_many_arguments)]
pub fn recovery_device_replacement_event(
    principal: PrincipalId,
    new_device: DeviceId,
    approving_device: DeviceId,
    removed_device: DeviceId,
    org: Option<rtk_types::OrgId>,
    proposed_at: Timestamp,
    sequenced_at: Timestamp,
    window: DurationMs,
) -> Result<RecoveryEvent, IdentityError> {
    let mut event = recovery_event(
        principal,
        RecoveryEventKind::NewDevice,
        Some(new_device),
        org,
        proposed_at,
        sequenced_at,
        window,
    )?;
    event.approving_device = Some(approving_device);
    event.removed_device = Some(removed_device);
    Ok(event)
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
    /// Endpoint MLS epoch.
    pub local_epoch: u64,
    /// Broker/member MLS epoch.
    pub broker_epoch: u64,
    /// Number of queued handshakes that can explain an epoch gap.
    pub queued_handshakes: u64,
    /// Independent member checkpoint generation, if available.
    pub checkpoint_generation: Option<u64>,
    /// Authenticated device-key admission status.
    pub key_status: KeyAdmissionStatus,
}

/// Authenticated status of the device key during safe rejoin.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum KeyAdmissionStatus {
    /// The current device certificate remains valid.
    Active,
    /// The device was revoked.
    Revoked,
    /// The device is in a suspect range.
    Suspect,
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
    let unexplained_epoch_gap =
        input.broker_epoch > input.local_epoch.saturating_add(input.queued_handshakes);
    let key_revoked_or_suspect = !matches!(input.key_status, KeyAdmissionStatus::Active);
    if input.local_generation >= input.broker_generation
        && input
            .hardware_counter
            .is_none_or(|counter| counter <= input.local_generation)
        && !unexplained_epoch_gap
        && (input
            .hardware_counter
            .is_some_and(|counter| input.broker_generation < counter)
            || input
                .checkpoint_generation
                .is_some_and(|checkpoint| input.broker_generation < checkpoint))
    {
        return Ok(SafeRejoinDecision::BrokerRegressed);
    }
    if input.local_generation < input.broker_generation
        || input
            .hardware_counter
            .is_some_and(|counter| counter > input.local_generation)
        || unexplained_epoch_gap
    {
        return Ok(if key_revoked_or_suspect {
            SafeRejoinDecision::ReadmissionRequired
        } else {
            SafeRejoinDecision::Restored
        });
    }
    Ok(SafeRejoinDecision::Normal)
}

/// §4.11. Authorization of a fresh code by the change threshold, independently of the old code.
pub const CONTROLLER_HANDOVER: StatementClass = StatementClass::new(
    "ratatoskr.identity.controller-recovery-handover",
    KeyClass::Controller,
);

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControllerHandover {
    /// A statement issued after journal replay covers a closed window,
    /// a contested re-establishment or a replacement after recovery.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<Box<Signed<crate::ControllerStatus>>>,
    /// Signed external controller grants used for this handover.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub grants: Vec<ControllerGrant>,
    /// Starting at the set in the credential, in version order.
    pub changes: Vec<rtk_proto::SignedControllerStatement>,
    pub set: rtk_proto::ControllerSet,
    pub signatures: Vec<(rtk_proto::ControllerKeyId, rtk_proto::ControllerSignature)>,
}

/// The two signatures on an external key and the controllers' grant (§4.11).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControllerGrant {
    pub authorization: crate::SignedControllerStatement,
    pub evidence: crate::BindingEvidence,
    /// Absent when the enrolled set made the grant.
    pub status: Option<Box<Signed<crate::ControllerStatus>>>,
}

impl ControllerGrant {
    pub fn role(&self) -> Result<rtk_proto::CredentialRole, IdentityError> {
        let crate::ControllerStatementBody::RoleBinding(binding) =
            &self.authorization.statement.body
        else {
            return Err(IdentityError::PolicyDenied);
        };
        if binding.role != crate::BindingRole::Controller {
            return Err(IdentityError::PolicyDenied);
        }
        Ok(rtk_proto::CredentialRole {
            key: binding
                .key
                .id()
                .map_err(|_| IdentityError::SignatureInvalid)?,
            role: binding.role,
            valid_from: binding.validity_start,
            expires: binding.expiry,
        })
    }
}

impl ControllerHandover {
    /// A candidate for a device to countersign. Never take a set from this object on faith.
    pub fn propose(
        request: &CodeChangeRequest,
        state: &crate::IdentityState,
        next: &RecoveryCode,
        controllers: &[&rtk_crypto::SigningKey],
    ) -> Result<Signed<crate::RecoveryKeyRotation>, IdentityError> {
        let (proof, statement) = Self::prepare(request, state, next, controllers)?;
        proof.finish(statement, next, state)
    }

    /// A local agent signs only (set, bare rotation) under CONTROLLER_HANDOVER.
    pub fn prepare(
        request: &CodeChangeRequest,
        state: &crate::IdentityState,
        next: &RecoveryCode,
        controllers: &[&rtk_crypto::SigningKey],
    ) -> Result<(Self, crate::RecoveryKeyRotation), IdentityError> {
        let set = state
            .controller_set
            .clone()
            .ok_or(IdentityError::NotAdmitted)?;
        if !Self::current(state, &set) {
            return Err(IdentityError::PolicyDenied);
        }
        let status = state.controller_status.clone().filter(|status| {
            status.statement.set == set && state.history.first().is_some_and(|h| h.set != set)
        });
        // A deadline or an authority recovery has no immediate threshold
        // proof. Wait for its signed outcome before offering a new code.
        if status.is_none()
            && state
                .history
                .iter()
                .skip(1)
                .any(|version| version.point.position == 0)
        {
            return Err(IdentityError::PolicyInputStale);
        }
        let changes = state
            .statements
            .iter()
            .filter(|r| {
                status.is_none()
                    && matches!(r.state, crate::StatementState::Applied { .. })
                    && matches!(
                        r.statement.statement.body,
                        rtk_proto::ControllerStatementBody::ControllerChange { .. }
                    )
            })
            .map(|r| r.statement.clone())
            .collect();
        let statement = crate::RecoveryKeyRotation {
            role: None,
            controllers: None,
            principal: request.principal,
            new_key: next.verifying_key(),
            backup_key: Some(Box::new(next.bind_backup_key(request.principal)?)),
            old_key: Some(request.signer),
            rotated_at: request.not_before,
        };
        let mut signatures = Vec::new();
        for key in controllers {
            let material = crate::KeyMaterial::Ed25519(key.verifying_key());
            if set.keys().contains(&material) {
                let id = material.id().map_err(|_| IdentityError::SignatureInvalid)?;
                let signature = key
                    .sign(CONTROLLER_HANDOVER, &(&set, &statement))
                    .map_err(|_| IdentityError::SignatureInvalid)?;
                signatures.push((id, rtk_proto::ControllerSignature::Ed25519(signature)));
            }
        }
        Ok((
            Self {
                status,
                grants: Vec::new(),
                changes,
                set,
                signatures,
            },
            statement,
        ))
    }

    /// Verify all contributions before signing possession of the fresh code.
    pub fn finish(
        self,
        mut statement: crate::RecoveryKeyRotation,
        next: &RecoveryCode,
        state: &crate::IdentityState,
    ) -> Result<Signed<crate::RecoveryKeyRotation>, IdentityError> {
        if statement.new_key != next.verifying_key()
            || statement.controllers.is_some()
            || !Self::current(state, &self.set)
        {
            return Err(IdentityError::PolicyDenied);
        }
        for (id, _) in &self.signatures {
            if !self.set.keys().iter().any(|key| {
                matches!(key, crate::KeyMaterial::Ed25519(_)) && key.id().ok().as_ref() == Some(id)
            }) && !self
                .grants
                .iter()
                .any(|grant| grant.role().is_ok_and(|role| role.key == *id))
            {
                return Err(IdentityError::PolicyDenied);
            }
        }
        self.threshold(&statement, &state.bindings, statement.rotated_at)?;
        statement.controllers = Some(Box::new(self));
        Ok(Signed {
            signature: next.sign(&statement)?,
            statement,
        })
    }

    pub fn current(state: &crate::IdentityState, set: &rtk_proto::ControllerSet) -> bool {
        state.controller_set.as_ref() == Some(set)
            && !state.contested()
            && state.contested_recovery().is_none()
            && !state.pending().any(|record| {
                matches!(
                    record.statement.statement.body,
                    rtk_proto::ControllerStatementBody::ControllerChange { .. }
                )
            })
    }

    fn threshold(
        &self,
        statement: &crate::RecoveryKeyRotation,
        bindings: &[crate::ExternalRoleBinding],
        at: Timestamp,
    ) -> Result<(), IdentityError> {
        let count = crate::controller::count_controller_proof(
            &self.set,
            statement.principal,
            CONTROLLER_HANDOVER,
            &(&self.set, statement),
            &self.signatures,
            bindings,
            at,
            at.into(),
            at,
            rtk_types::defaults::KT_MAX_STALENESS,
            None,
        )?;
        if count < usize::from(self.set.change_threshold()) {
            return Err(IdentityError::PolicyDenied);
        }
        Ok(())
    }

    pub(crate) fn bindings(
        &self,
        owner: PrincipalId,
        enrolled: &crate::ControllerSet,
        root: Option<&crate::OrgRoot>,
    ) -> Result<Vec<crate::ExternalRoleBinding>, IdentityError> {
        if self.grants.len() > self.set.keys().len() {
            return Err(IdentityError::PolicyDenied);
        }
        self.grants
            .iter()
            .map(|grant| {
                let role = grant.role()?;
                if grant.authorization.statement.principal != owner
                    || !self.signatures.iter().any(|(id, _)| *id == role.key)
                {
                    return Err(IdentityError::PolicyDenied);
                }
                let set = match &grant.status {
                    None => enrolled,
                    Some(status) => {
                        &crate::ControllerStatus::verify(
                            status,
                            owner,
                            root.ok_or(IdentityError::PolicyInputStale)?,
                            grant.authorization.statement.signed_at,
                        )?
                        .set
                    }
                };
                crate::RecoveryRoleUse::verified_grant(
                    &grant.authorization,
                    &grant.evidence,
                    set,
                    crate::BindingRole::Controller,
                )
            })
            .collect()
    }

    /// Evaluate the grant at receipt time, also after an earlier revocation.
    pub(crate) fn effective(
        &self,
        rotation: &crate::RecoveryKeyRotation,
        state: &crate::IdentityState,
        at: Timestamp,
    ) -> bool {
        let mut bare = rotation.clone();
        bare.controllers = None;
        Self::current(state, &self.set)
            && self.grants.iter().all(|grant| {
                state.statements.iter().any(|record| {
                    record.statement == grant.authorization
                        && matches!(record.state, crate::StatementState::Applied { .. })
                })
            })
            && self.threshold(&bare, &state.bindings, at).is_ok()
    }

    pub(crate) fn verify(
        &self,
        rotation: &crate::RecoveryKeyRotation,
        enrolled: &rtk_proto::ControllerSet,
        root: Option<&crate::OrgRoot>,
        devices: &[VerifyingKey],
    ) -> Result<(), IdentityError> {
        let bindings = self.bindings(rotation.principal, enrolled, root)?;
        let mut set = if let Some(status) = &self.status {
            if !self.changes.is_empty() {
                return Err(IdentityError::PolicyDenied);
            }
            crate::ControllerStatus::verify(
                status,
                rotation.principal,
                root.ok_or(IdentityError::PolicyInputStale)?,
                rotation.rotated_at,
            )?
            .set
            .clone()
        } else {
            enrolled.clone()
        };
        for signed in &self.changes {
            let at = signed.statement.signed_at;
            let rtk_proto::ControllerStatementBody::ControllerChange {
                base_version,
                change,
                ..
            } = &signed.statement.body
            else {
                return Err(IdentityError::PolicyDenied);
            };
            if signed.statement.principal != rotation.principal || *base_version != set.version() {
                return Err(IdentityError::PolicyDenied);
            }
            let count = crate::valid_controller_signature_count(
                &set,
                signed,
                &[],
                at,
                at,
                at,
                DurationMs::from_millis(0),
                None,
            )?;
            if !crate::effective_without_window(&set, &signed.statement.body, count) {
                return Err(IdentityError::PolicyDenied);
            }
            set = crate::apply_controller_change(&set, change, devices)?;
        }
        if set != self.set || rotation.old_key.is_none() {
            return Err(IdentityError::PolicyDenied);
        }
        let mut bare = rotation.clone();
        bare.controllers = None;
        self.threshold(&bare, &bindings, rotation.rotated_at)
    }
}
