//! Pure policy decisions for roles, grants, capability delegation, consent, links, templates,
//! approvals and enforcement classes.
//!
//! This crate implements the policy portions of PRD §6.4/§6.9/§6.15, §12, §13.2/§13.5–§13.6,
//! §14.1/§14.9, §23.4 (signed withdrawal), §25 F1/F3 and the §4.10 capability-token contract.
//! It is tier 1: every decision takes an explicit [`rtk_types::Timestamp`] and any randomness
//! through [`rtk_crypto::Rng`].
//! No function reads a clock, performs I/O, or draws OS randomness.
//!
//! Downstream crates use [`effective_authority`] at every boundary, [`OperationRegistry`] for the
//! one operation registry, [`verify_capability`] and [`CapabilityIssuer`] for Biscuit tokens,
//! [`evaluate_consent`] for the order-independent consent lattice, [`evaluate_link`] for the
//! §13.6 verdict table, [`TemplateDocument`] for signed space templates, and [`enforcement_map`]
//! for the normative X0–X2 map.
#![forbid(unsafe_code)]

mod approval;
mod authority;
mod consent;
mod enforcement;
mod error;
mod links;
mod operation;
mod roles;
mod statement;
mod templates;
mod token;
mod withdrawal;

pub use approval::{
    ApprovalContext, ApprovalDecision, ApprovalProfile, ApprovalRequirement, CeremonyRequired,
    ceremony_required, evaluate_approval, require_human_separation,
};
pub use authority::{
    AuthorityConjunct, AuthorityInput, AuthorizationDecision, Boundary, Constraint, Delegate,
    GrantTarget, InheritedConstraints, MandatoryRestrictions, MemberDeclaration, OperationRequest,
    ROLE_DOCUMENT, ReadGrant, Right, RoleDocument, ScopedGrant, SpaceMinimums,
    check_request_sender, effective_authority, proposal_digest, proposal_id,
};
/// The holder key [`CapabilityToken::attenuate_to`] takes, and its algorithm.
pub use biscuit_auth::{PrivateKey, builder::Algorithm};
pub use consent::{
    AgentConsentPolicy, BridgeConsent, BrokerConsentFilter, ConsentProjection, ConsentResult,
    ConsentWorld, DerivativeExportDecision, DerivativeKind, ProjectionStore, PublishedConsent,
    RuleRef, agent_opt_in_bounded, combine_executor_results, default_consent, denial_rule,
    evaluate_consent, evaluate_derivative_export, evaluate_derivative_export_kind,
    evaluate_private_consent, evaluate_published_consent, evaluate_within_space_derivative,
    format_subject as format_consent_subject, loosenings, merge_narrowings, org_reissue, org_role,
    reference_agent_manifest, renew_allow_rule, restrictions_of, revert_consent_to_floor,
    rule_live as consent_rule_live, ruled_consent, validate_agent_bridge_opt_in,
    validate_narrowing, withdraws,
};
pub use enforcement::{
    Assurance, DERIVATIVE_ENFORCEMENT, EnforcementMapRow, EnforcementReport, EnforcementStatus,
    SEALED_MODERATION, SENDER_PRIVACY_STATEMENT, enforcement_map, enforcement_status,
    permits_contained_secret, permits_s2, template_floor_right,
};
pub use error::{LinkForbiddenReason, PolicyError};
pub use links::{
    GatewayDeclaration, JoinDecision, JoinLabel, JoinPolicy, LINKED_CEILING, LinkDecision,
    LinkRequest, LinkVerb, LinkVerdict, RetrievalMode, evaluate_join_policy, evaluate_link,
    gateway_bearer_allowed, guest_may_send, guest_rights, link_grants_allowed, link_rights_ceiling,
    listed_space_join_mode,
};
pub use operation::{OperationDescriptor, OperationRegistry};
pub use roles::{
    InFlightAuthority, MAX_ROLE_REASON, ReplacementAuthority, RoleChangeEffect, RoleEditKind,
    RoleEditRecord, RoleState, apply_role_edit_verified, replace_authority, role_edit_record,
};
pub use statement::{files_after_burn, render_key, render_statement, render_statement_body};
pub use templates::{
    ControllerProfile, ORG_TEMPLATE, RELEASE_TEMPLATE, SpaceTemplate, TemplateDocument,
    TemplateFloor, TemplatePolicy, TemplatePreview, TemplatePublisher, validate_template_floor,
};
pub use token::{
    Attenuation, BearerClass, CapabilityClaims, CapabilityIssuer, CapabilityRoot, CapabilityToken,
    MAX_FACTS, MAX_ITERATIONS, MAX_STEPS, MAX_TIME, MAX_TOKEN_BYTES, TokenVerification,
    capability_constraints, capability_expiry, sensitive_lifetime, verify_capability,
    verify_capability_within,
};
pub use withdrawal::{
    ADAPTER_PREFIX, CAPABILITY_WITHDRAWAL, CapabilityWithdrawal, MAX_WITHDRAWAL_REASON,
    MAX_WITHDRAWALS, Withdrawals, adapter_capability,
};
