//! Tier-0 contracts shared by every Ratatoskr crate: identifiers, data-model and
//! classification enums, the typed outcome vocabulary, time values, the bounds registry, the
//! capability registry, and the non-secret secret handle.
//!
//! PRD sections implemented: §3.9 (security bounds and operational defaults), §6.1 (kinds),
//! §6.2 (axes), §6.3 (header enums), §6.5 (typed outcomes; with P8), §10.2 (effect classes
//! and E3 stance), §11.1 (wake levels), §12.5/§12.6/§12.9/§7.11/§17.1/§17.4/§13.5 (class
//! enums), §13.9 (128-bit identifiers), §23.2 (evidence status), §23.4 (capability
//! identifiers and kinds), §25 C1 (operational defaults), §25 C2 (`Q_L`).
//!
//! Public API for downstream crates:
//! - **Outcomes:** [`Outcome`] (exact PRD strings through `Display`/`FromStr`/serde) and the
//!   [`HasOutcome`] trait every public error type implements.
//! - **Identifiers:** [`PrincipalId`], [`DeviceId`], [`OrgId`], [`SpaceId`], [`ThreadId`],
//!   [`RequestId`], [`SecretHandleId`], [`LinkId`], [`RegistrationId`], [`AttemptId`],
//!   [`ProposalId`], [`LineageId`],
//!   [`IntroductionId`] (128-bit), [`BrokerId`], [`EffectId`], [`HeaderDigest`] (256-bit),
//!   [`Seq`], [`Generation`], [`MessageRef`]. Built from bytes the caller supplies; text form
//!   `<prefix>:<base32>`.
//! - **Time:** [`Timestamp`] (ms since the Unix epoch), [`DurationMs`], and [`Received`] with [`Uptime`]
//!   for the age of what another machine dated.
//! - **Data model:** [`Kind`]/[`ExtensionKind`], [`OpClass`], [`EffectClass`], [`E3Stance`],
//!   [`WakeLevel`], [`Discoverability`], [`Confidentiality`], [`BurnTrigger`]/[`BurnClass`],
//!   [`RetentionClass`].
//! - **Classes:** [`EnforcementClass`] (X0–X2), [`CustodianClass`] (SC-1–SC-3),
//!   [`ControllerSeparation`] (CC-1–CC-3), [`DelegateClass`] (D1, D2, D3, GD), [`WakeTier`]
//!   (A–G), [`ReachClass`] (R0–R3), [`LinkLevel`] (L0–L3), [`MraClass`] (MRA-1–MRA-5),
//!   [`UseClass`], [`ClientClass`], [`KeyCustody`] with its [`OperatingParty`], [`SecretKind`],
//!   [`ConfidentialityLabel`], [`EvidenceStatus`], [`Contradiction`], and why confinement is missing: [`X2Withheld`],
//!   [`SandboxLayer`].
//! - **Bounds registry:** [`defaults`]: [`Param`] with [`Param::spec`] and [`Param::check`]
//!   (yields `bound-violated:⟨parameter⟩`), typed default constants such as
//!   [`defaults::KT_MAX_STALENESS`], and, for the rows whose bound needs context and which
//!   `Param::check` therefore always refuses, [`defaults::check_q_l`], [`defaults::l_cap`],
//!   [`defaults::check_v_quorum`], [`defaults::check_dedup_retention`].
//! - **Capability registry:** [`capabilities`]: [`CapabilityId`], [`CapabilityKind`],
//!   [`capabilities::CapabilityDef`] (read-only; only the registry defines entries),
//!   [`capabilities::lookup`], [`capabilities::check_required`].
//! - **Secrets:** [`SecretHandle`] and [`HandleUse`]. The secret value type is not here.
#![forbid(unsafe_code)]

pub(crate) mod macros;

pub mod capabilities;
mod classes;
pub mod defaults;
pub mod operational;
pub use operational::{ClosingWindows, OperationalDefaults, RateLimit};
pub mod security_bounds;
pub use security_bounds::{CUSTODIAN_BOUNDS, SecurityBounds};
mod error;
mod ids;
mod model;
mod outcome;
mod quiet_hours;
mod secret_handle;
mod time;

pub use capabilities::{CapabilityId, CapabilityKind};
pub use classes::{
    ClientClass, ConfidentialityLabel, Contradiction, ControllerSeparation, CryptoProfile,
    CustodianClass, DelegateClass, EnforcementClass, EvidenceStatus, KeyCustody, LinkLevel,
    MraClass, OperatingParty, ReachClass, SandboxLayer, SecretKind, UseClass, WakeTier, X2Withheld,
};
pub use defaults::Param;
pub use error::ParseError;
pub use ids::{
    ActivationId, AttemptId, BrokerId, BrokerKey, DeviceId, EffectId, Generation, HeaderDigest,
    IntroductionId, LineageId, LinkId, MessageRef, OrgId, PrincipalId, ProposalId, RegistrationId,
    RequestId, SecretHandleId, Seq, SpaceId, ThreadId,
};
pub use model::{
    BurnClass, BurnTrigger, Confidentiality, Discoverability, E3Stance, EffectClass, ExtensionKind,
    Kind, OpClass, RetentionClass, WakeLevel,
};
pub use outcome::{
    HasOutcome, MeterAxis, Outcome, RuleId, SecretUseDeniedReason, UnknownReason, WakeReason,
};
pub use quiet_hours::QuietHours;
pub use secret_handle::{HandleUse, REVEAL_EQUIVALENT_LABEL, SECRET_END_NOTICE, SecretHandle};
pub use time::{DurationMs, Received, Timestamp, Uptime};
