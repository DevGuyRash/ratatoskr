//! Tier-1, sans-I/O identity decisions for Ratatoskr.
//!
//! This crate owns PRD §4 (principals, devices, enrollment, admission, workspace identity,
//! rotation, recovery, revocation and BYOK role decisions), §12.9/F1 (controller keys, sets,
//! statement classes, thresholds and objection windows), §13.9/F4 (handles and join requests),
//! §18.6 (org-root rotation), and D1's pairing gate. All decisions take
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
mod agent_tickets;
pub use agent_tickets::{
    AgentFamilies, AgentTicketRefusal, AgentTicketRequest, AgentTicketRules, MayAddAgents,
    OpenTicket, OpenTickets, OpenTicketsRequest,
};
mod controller;
mod controller_recovery;
pub mod controller_trace;
mod core;
mod enrollment;
mod error;
mod external;
mod fido_recovery;
mod handles;
pub mod history;
mod join;
mod journal;
mod known;
mod markings;
mod objections;
mod openpgp;
mod org;
mod pairing;
mod recertification;
mod recovery;
mod recovery_role;
pub use recovery_role::{RECOVERY_MANDATE, RecoveryAction, RecoveryMandate, RecoveryRoleUse};
mod renewal;
mod rotation;
mod separation;
mod settlement;
mod successor;
mod workspace;

pub use admission::{
    AdmissionAccepted, AdmissionRequest, AdmissionRight, AgentExpansionApproval,
    AuthorizedCustodianKey, CommitterAdmission, EndpointAdmissionPolicy, ExpansionPolicy,
    KtAdmissionEvidence, KtCustodianEvidence, MembershipLock, PreSendDecision, SendSnapshot,
    SpaceLabel, authorize_custodian_sealing, confirm_expansion, confirm_expansion_by_policy,
    custodian_certificate_digest, pre_send_check, validate_add_commit,
};
pub use controller::{
    ControllerEvaluation, ControllerKeyInfo, ControllerSetHistory, DEVICE_CONTROLLER_VETO,
    DeviceControllerVeto, IDENTITY_AUTHORITY_CONTROLLER_VETO, IdentityAuthorityVeto, PendingChange,
    RECOVERY_CONTROLLER_VETO, RecoveryControllerVeto, StatementEvaluation, StatementRisk,
    apply_controller_change, check_template_floor, controller_set_class, default_org_managed_set,
    effective_without_window, evaluate_controller_change, evaluate_high_risk_statement,
    external_binding_is_live, objection_window_end, require_human_separation, revert_suspect_range,
    statement_risk, valid_controller_signature_count, valid_controller_signers,
    verify_listed_presence, verify_presence,
};
pub use controller_recovery::{CONTROLLER_RECOVERY, ControllerRecovery, RecoveredControllers};
pub use core::{
    DEVICE_SET_RECOVERY_KEY_ROTATION, DEVICE_SET_RECOVERY_REMOVAL, DEVICE_SET_REMOVAL, Device,
    DeviceSet, DeviceSetEntry, DeviceSetEntryKind, DeviceSetRecoveryRemoval, DeviceSetRemoval,
    JournalPoint, Principal, RECOVERY_SIGNER_KEY_ROTATION, RecoveryBinding, RecoveryKeyRotation,
    RemovalGround, verify_custodian_key_certificate, verify_principal_credential,
};
pub use enrollment::{
    DEVICE_LINK_OFFER, DeviceAdmissionProof, DeviceLinkRequest, DeviceProof, ENROLLMENT_PROOF,
    EnrollmentAuthentication, EnrollmentClaim, EnrollmentMode, EnrollmentProof, EnrollmentTicket,
    EnrollmentTicketId, EnrollmentToken, FIRST_DEVICE_AUTHENTICATION, FirstDeviceAuthentication,
    FirstDeviceCeremony, HumanEnrollmentPlan, LinkApproval, LinkEvidence, LinkInvitation,
    LinkOffer, PrincipalStatus, RecoveryAdmission, RecoveryProof, RecoveryRequest,
    RecoverySignerBinding, TICKET_CLAIM_CONTEXT, TICKET_GRANT_CONTEXT, TicketClaim, TicketGrant,
    TicketIssuer, TicketPresentation, link_comparison, link_transcript, prepare_human_enrollment,
    validate_device_link, verify_link_offer,
};
pub use error::{AdmissionCheck, IdentityError};
pub use external::*;
pub use fido_recovery::*;
pub use handles::{
    AttestationSignature, Authorized, BindingState, DEVICE_ROLE_BINDING_AUTHORIZATION,
    ExternalRoleBinding, Handle, HandleForward, HandleNamespace, HandleResolution, HandleStatus,
    IdentityAttestation, RECOVERY_ROLE_BINDING_AUTHORIZATION, RenameEvent, RenameInitiator,
    normalize_handle,
};
pub use join::{JoinState, VerifiedJoinConsent, WelcomeAuthorization, sign_join_consent};
pub use journal::{
    AnnouncementSigner, BindingRevocationRecord, DeviceSetChange, EXPULSION, Expulsion,
    IdentityContext, IdentityEvent, IdentityRecord, IdentityState, JournaledIdentity,
    RECOVERY_ANNOUNCEMENT_AUTHORITY, RECOVERY_ANNOUNCEMENT_DEVICE, RecordedIdentity,
    RecoveryAnnouncement, RecoveryContest, RecoveryRecord, RecoveryState, RevocationState,
    SpentCode, StatementRecord, StatementState, replay_custody, replay_identity,
    replay_observed_identity, replay_recoveries,
};
pub use markings::*;
pub use objections::{ContestedDevices, JournalIndex, Objections};
pub use openpgp::OpenPgpCert;
pub use org::{
    IdentityAuthorityKeyCertificate, ORG_NAMESPACE, OrgNamespace, OrgRoot, OrgRootRotation,
    OrgRootStatement, OrgSigners, RootCompromiseStatement, SignedOrgRootRotation,
    check_external_binding_lifetime,
};
pub use pairing::pairing;
pub use recertification::{
    CarriedDecision, IdentitySequenced, recertified, same_statement as same_decision,
};
pub use recovery::{
    BACKUP_CODE_GRANT, BACKUP_KEY_BINDING, BackupCode, BackupCodeGrant, BackupKeyBinding,
    CONTROLLER_HANDOVER, CodeChangeRequest, ControllerGrant, ControllerHandover,
    KeyAdmissionStatus, RecoveryAuthority, RecoveryCode, RecoveryCodeStore, RecoveryDecision,
    RecoveryEvent, RecoveryEventKind, RecoveryLossCase, RecoverySigner, RecoverySignerId,
    SafeRejoinDecision, SafeRejoinInput, authorize_recovery, evaluate_recovery,
    member_visible_text_named, recovery_device_replacement_event, recovery_event,
    safe_rejoin_decision,
};
pub use renewal::{
    CREDENTIAL_LIFETIME, CredentialRenewal, RENEWAL_LEAD, overlong, renewal_due, renews, replaces,
    to_renew, window_differs,
};
pub use rotation::{
    DEVICE_KEY_ROTATION, DeviceKeyRotation, KeyRole, MaterialKind, RevocationEffects,
    RevocationRecord, RevocationTarget, StatementStatus, classify_statement, require_role,
    revocation_effects, role_allowed, rotation_text, verify_openpgp_binding_evidence,
};
pub use separation::{
    AGENTS_APART, AgentsApart, CONTROLLER_HOLDING, ControllerHolding, ControllerStatus,
    CustodyBasis, CustodyRecords, DEVICE_CLASSES, DEVICE_CUSTODIAN, DEVICE_STANDING, DeviceClasses,
    DeviceCustodian, DeviceStanding, HostMark, KeyCustodyClass, NAMED_DEVICE, NamedDevice,
    ORG_CONTROLLER_CUSTODY, OrgControllerCustody, OrgHolder, SettledReveal, SignedOrgCustody,
    controller_custody, render_device_removal,
};
pub use settlement::{RecoverySettlement, SettlementProof, SettlementRequest};
pub use successor::*;
pub use workspace::{WorkspaceIdentity, WorkspaceLoad, resolve_identity_path};

// Re-export the canonical wire records downstream identity consumers need.  The identity crate
// validates them; it does not fork their encoding or signature representation.
pub use rtk_crypto::{KeyClass, Signature, SigningKey, StatementClass, VerifyingKey};
pub use rtk_proto::{
    Admitter, BindingRole, ControllerSet, ControllerSetChange, ControllerSignature,
    ControllerStatement, ControllerStatementBody, CustodianKeyCertificate, DeviceCertificate,
    JoinConsent, KeyMaterial, KeyPackageRef, PrincipalCredential, PrincipalKind, Signed,
    SignedControllerStatement,
};

#[cfg(test)]
mod invariants {
    use std::collections::BTreeSet;

    #[test]
    fn identity_statement_tags_are_unique() {
        let classes = [
            crate::admission::ADMISSION_AUTHORIZATION,
            crate::controller::IDENTITY_AUTHORITY_CONTROLLER_VETO,
            crate::controller::DEVICE_CONTROLLER_VETO,
            crate::controller::RECOVERY_CONTROLLER_VETO,
            crate::core::DEVICE_SET_REMOVAL,
            crate::core::DEVICE_SET_RECOVERY_REMOVAL,
            crate::core::DEVICE_SET_RECOVERY_KEY_ROTATION,
            crate::core::RECOVERY_SIGNER_KEY_ROTATION,
            crate::recovery::BACKUP_KEY_BINDING,
            crate::recovery::CONTROLLER_HANDOVER,
            crate::recovery_role::RECOVERY_MANDATE,
            crate::enrollment::ENROLLMENT_PROOF,
            crate::enrollment::DEVICE_LINK_OFFER,
            crate::external::BINDING_REVOCATION,
            crate::external::DEVICE_BINDING_REVOCATION,
            crate::external::RECOVERY_BINDING_REVOCATION,
            crate::external::REIDENTIFIED_BINDING_REVOCATION,
            crate::external::BINDING_STATUS,
            crate::handles::IDENTITY_ATTESTATION,
            crate::journal::RECOVERY_ANNOUNCEMENT_DEVICE,
            crate::journal::RECOVERY_ANNOUNCEMENT_AUTHORITY,
            crate::journal::EXPULSION,
            crate::handles::DEVICE_ROLE_BINDING_AUTHORIZATION,
            crate::handles::RECOVERY_ROLE_BINDING_AUTHORIZATION,
            crate::org::ORG_ROOT_ROTATION,
            crate::org::ORG_ROOT_ROTATION_NEW,
            crate::org::ORG_ROOT_ROTATION_SIGNER,
            crate::org::IDENTITY_AUTHORITY_KEY,
            crate::org::ORG_ROOT_COMPROMISE,
            crate::rotation::DEVICE_KEY_ROTATION,
            crate::org::ORG_NAMESPACE,
            crate::successor::SUCCESSOR_FROM,
            crate::successor::SUCCESSOR_TO,
        ];
        let tags = classes
            .into_iter()
            .map(|class| class.tag())
            .collect::<BTreeSet<_>>();
        assert_eq!(tags.len(), classes.len());
    }
}
