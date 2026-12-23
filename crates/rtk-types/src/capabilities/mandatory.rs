//! Mandatory-security capabilities (§23.4): they cannot be negotiated away.

use super::CapabilityDef;
use super::CapabilityKind::MandatorySecurity;
use crate::defaults::Param;

/// Every §3.9 security bound, in registry order.
const SECURITY_BOUNDS: &[Param] = &[
    Param::KtMaxStaleness,
    Param::KtWitnessK,
    Param::CapabilityTokenLifetime,
    Param::CapabilityTokenLifetimeSensitive,
    Param::RevocationFeedFreshness,
    Param::ConsentFreshness,
    Param::BurnSyncMaxStaleness,
    Param::MailSignatureWindow,
    Param::DedupRetention,
    Param::ControllerObjectionWindow,
    Param::ExternalKeyRoleBindingLifetime,
    Param::ExternalKeyStatusPolling,
    Param::PassphraseEntropy,
    Param::Argon2idMemory,
    Param::Argon2idPasses,
    Param::SecretUseRate,
    Param::TwinGateReissue,
    Param::TwinComparisonCoverage,
    Param::UnevidencedLiveValuesPerSlot,
    Param::OrpMonitorCadence,
    Param::ResidualSecurityMargin,
    Param::NTry,
    Param::NImport,
    Param::VQuorum,
    Param::QL,
    Param::GateMintedAuthorityLifetime,
];

pub(super) const ENTRIES: &[CapabilityDef] = &[
    CapabilityDef {
        id: "core.signature-binding",
        kind: MandatorySecurity,
        semantics: "Every message's device signature and header-to-ciphertext binding are verified before any other step (§6.4 step 1).",
        bounds: &[],
        withdrawn: false,
    },
    CapabilityDef {
        id: "core.admission-validation",
        kind: MandatorySecurity,
        semantics: "Endpoints validate every added device under checks (a) to (f) of §4.3, including membership locks and key custody, before encrypting to it.",
        bounds: &[Param::KtMaxStaleness, Param::KtWitnessK],
        withdrawn: false,
    },
    CapabilityDef {
        id: "core.verification-states",
        kind: MandatorySecurity,
        semantics: "Endpoints keep the verified, unchecked, stale, and contradicted verification states and respond to forks as §7.7 states.",
        bounds: &[],
        withdrawn: false,
    },
    CapabilityDef {
        id: "core.typed-outcomes",
        kind: MandatorySecurity,
        semantics: "Every denial, downgrade, fallback, and unknown is reported as a typed outcome, never as success (§6.5, P8).",
        bounds: &[],
        withdrawn: false,
    },
    CapabilityDef {
        id: "core.secret-handle-gate",
        kind: MandatorySecurity,
        semantics: "The dispatch gate replaces every secret envelope with its handle before anything is injected (§6.4 step 6).",
        bounds: &[],
        withdrawn: false,
    },
    CapabilityDef {
        id: "journal.evidence",
        kind: MandatorySecurity,
        semantics: "Every E2 and E3 attempt is journaled in an independent execution-evidence journal before the external call (§10.3).",
        bounds: &[Param::DedupRetention],
        withdrawn: false,
    },
    CapabilityDef {
        id: "journal.authority.first",
        kind: MandatorySecurity,
        semantics: "An authority event commits exactly when durable in the independent authority journal; the primary store is derived from it (§19).",
        bounds: &[],
        withdrawn: false,
    },
    CapabilityDef {
        id: "controller.set",
        kind: MandatorySecurity,
        semantics: "Controller statements and controller-set changes are verified against the set's thresholds and objection window (§12.9).",
        bounds: &[Param::ControllerObjectionWindow],
        withdrawn: false,
    },
    CapabilityDef {
        id: "core.security-bounds",
        kind: MandatorySecurity,
        semantics: "Every §3.9 security bound is enforced: a looser configuration makes the dependent guarantee unavailable and operations that need it fail with bound-violated (§3.9).",
        bounds: SECURITY_BOUNDS,
        withdrawn: false,
    },
];
