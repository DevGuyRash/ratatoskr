//! Tier-1, sans-I/O identity decisions for Ratatoskr.
//!
//! This crate owns PRD §4 (principals, devices, enrollment, admission, workspace identity,
//! rotation, recovery, revocation, session proof and BYOK), §12.9/F1 (controller keys, sets,
//! statement classes, thresholds and objection windows), §13.9/F4 (handles and join requests),
//! §18.6 (foreign authority and org-root rotation), and D1's pairing gate.  All decisions take
//! an explicit [`rtk_types::Timestamp`] and, where generation is needed, an injected
//! [`rtk_crypto::Rng`]; this crate never reads a clock, draws randomness implicitly, performs
//! I/O, or derives MLS key material.
//!
//! Downstream crates should use [`Principal`]/[`DeviceSet`] for authenticated identity state,
//! [`EnrollmentTicket`] and [`VerifiedJoinConsent`] for enrollment/join gates,
//! [`validate_add_commit`] for checks (a)–(f), [`evaluate_controller_change`] for F1 threshold
//! and objection decisions, [`HandleNamespace`] for F4 handles, [`safe_rejoin_decision`] for
//! restore state, and [`pairing`] for the explicit D1 refusal.
//!
//! Wire records are the types from `rtk-proto` (re-exported below), so callers never maintain a
//! second principal, device-certificate or controller-statement representation.
//!
//! # Security properties
//!
//! Admission rejects before the caller can derive Welcome/MLS material; stale or insufficient KT
//! evidence fails closed; controller and device signatures use disjoint `StatementClass` values;
//! recovery codes and enrollment tokens are zeroized and are never serializable; and handle
//! collisions use the single `handle-unavailable` outcome without naming the colliding handle.
//!
//! PRD: §4, §12.9, §13.9, §18.6, §25 D1/F1/F4.
#![forbid(unsafe_code)]

mod admission;
mod auth;
mod controller;
mod core;
mod enrollment;
mod error;
mod handles;
mod join;
mod org;
mod pairing;
mod recovery;
mod rotation;
mod workspace;

pub use admission::{
    AdmissionAccepted, AdmissionReject, AdmissionRequest, CurrentExpansion, ExpansionEvent,
    ExpansionPolicy, GrowthKind, KtAdmissionEvidence, MembershipLock, PreSendDecision,
    SendSnapshot, SpaceLabel, SpaceVerificationState, confirm_expansion, pre_send_check,
    validate_add_commit, validate_add_commit_checked,
};
pub use auth::{
    ReplayWindow, SessionClass, SessionPath, SessionProofInput, check_loopback_request,
    establish_session, stolen_bearer_outcome,
};
pub use controller::{
    ControllerEvaluation, ControllerKeyInfo, ControllerTemplate, FloorRight, PendingChange,
    StatementEvaluation, StatementKind, StatementRisk, apply_controller_change,
    check_template_floor, controller_key_class_allowed, controller_set_class,
    default_org_managed_set, evaluate_controller_change, evaluate_high_risk_statement,
    objection_window_end, pending_key_can_sign, require_human_separation, statement_kind,
    statement_risk, valid_controller_signature_count,
};
pub use core::{
    DEVICE_SET_REMOVAL, Device, DeviceSet, DeviceSetEntry, DeviceSetRemoval, Principal,
    verify_custodian_key_certificate, verify_principal_credential,
};
pub use enrollment::{
    DeviceLinkRequest, ENROLLMENT_PROOF, EnrollmentClaim, EnrollmentMode, EnrollmentProof,
    EnrollmentTicket, EnrollmentToken, HumanEnrollmentPlan, TicketIssuer, prepare_human_enrollment,
    validate_device_link,
};
pub use error::{AdmissionCheck, IdentityError};
pub use handles::{
    BindingState, ExternalRoleBinding, Handle, HandleForward, HandleNamespace, HandleResolution,
    HandleStatus, IdentityAttestation, RenameEvent, RenameInitiator, SuccessorAttestation,
    normalize_handle,
};
pub use join::{JoinState, VerifiedJoinConsent, WelcomeAuthorization, sign_join_consent};
pub use org::{
    ForeignAdmissionStatus, ForeignAuthorityStore, IdentityAuthorityKeyCertificate, OrgRoot,
    SignedOrgRootRotation, check_external_binding_lifetime, foreign_scope_allowed,
};
pub use pairing::{PairingUnavailable, pairing, pairing_capability_offered, require_pairing};
pub use recovery::{
    RecoveryCode, RecoveryCodeStore, RecoveryDecision, RecoveryEvent, RecoveryEventKind,
    RecoveryLossCase, RecoveryRight, RecoverySigner, RecoverySignerId, SafeRejoinDecision,
    SafeRejoinInput, evaluate_recovery, member_visible_text, new_device_member_visible_text,
    recovery_event, restored_attempt_outcome, right_withheld, safe_rejoin_decision,
};
pub use rotation::{
    CustodianKeyRotation, DEVICE_KEY_ROTATION, DeviceKeyRotation, KeyRole, MaterialKind,
    PRINCIPAL_KEY_ROTATION, PrincipalKeyRotation, ReissuedIdentity, RevocationEffects,
    RevocationRecord, RevocationTarget, StatementStatus, check_token_lifetime, classify_statement,
    require_role, revocation_effects, role_allowed, verify_openpgp_binding_evidence,
};
pub use workspace::{
    DeviceSessionRegistry, WorkspaceIdentity, WorkspaceLoad, generation_decision,
    resolve_identity_path,
};

// Re-export the canonical wire records downstream identity consumers need.  The identity crate
// validates them; it does not fork their encoding or signature representation.
pub use rtk_crypto::{KeyClass, Signature, SigningKey, StatementClass, VerifyingKey};
pub use rtk_proto::{
    Admitter, BindingRole, ControllerSet, ControllerSetChange, ControllerSignature,
    ControllerStatement, ControllerStatementBody, CustodianKeyCertificate, DeviceCertificate,
    JoinConsent, KeyMaterial, KeyPackageRef, PrincipalCredential, PrincipalKind, Signed,
    SignedControllerStatement,
};
