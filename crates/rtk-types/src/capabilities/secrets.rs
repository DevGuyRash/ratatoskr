//! Sealed secrets (§7.11). Bound-use adapters register as `secret.adapter.<id>`.

use super::CapabilityDef;
use super::CapabilityKind::Optional;
use crate::defaults::Param;

macro_rules! adapter {
    ($id:literal) => {
        CapabilityDef {
            id: concat!("secret.adapter.", $id),
            kind: Optional,
            semantics: concat!(
                "Bound use through the ",
                $id,
                " adapter under its operation grammar and reflection declaration (§7.11, §22.3)."
            ),
            bounds: &[],
            withdrawn: false,
        }
    };
}

pub(super) const ENTRIES: &[CapabilityDef] = &[
    CapabilityDef {
        id: "secret.s1",
        kind: Optional,
        semantics: "S1 carry: an envelope sealed to the final user's custodian key that the carrier can deliver but never open (§7.11).",
        bounds: &[],
        withdrawn: false,
    },
    CapabilityDef {
        id: "secret.s2.bound",
        kind: Optional,
        semantics: "S2 use by reference through bound-use adapters, with opacity by MRA class and charged-channel accounting under Q_L per live lineage (§7.11).",
        bounds: &[
            Param::RevocationFeedFreshness,
            Param::ResidualSecurityMargin,
            Param::QL,
            Param::NTry,
            Param::NImport,
            Param::TwinGateReissue,
            Param::TwinComparisonCoverage,
            Param::UnevidencedLiveValuesPerSlot,
            Param::OrpMonitorCadence,
            Param::VQuorum,
            Param::GateMintedAuthorityLifetime,
        ],
        withdrawn: false,
    },
    CapabilityDef {
        id: "secret.s2.contained",
        kind: Optional,
        semantics: "S2 use by reference in a contained form at an allowed destination: containment enforced, reveal-equivalent against an agent that tries, a rate required (§7.11).",
        bounds: &[Param::RevocationFeedFreshness, Param::SecretUseRate],
        withdrawn: false,
    },
    CapabilityDef {
        id: "secret.budget.partitioned",
        kind: Optional,
        semantics: "Partitioned secret budgets: per-custodian slices, spendable offline only while the revocation feed is fresh (§7.11, §5.1).",
        bounds: &[Param::RevocationFeedFreshness],
        withdrawn: false,
    },
    CapabilityDef {
        id: "secret.budget.sequenced",
        kind: Optional,
        semantics: "Sequenced secret budgets: one ledger spent through a spend register under the space's total order; never spent offline (§7.11).",
        bounds: &[],
        withdrawn: false,
    },
    CapabilityDef {
        id: "secret.s2",
        kind: Optional,
        semantics: "Withdrawn: the earlier S2 semantics, superseded by secret.s2.bound and secret.s2.contained (§23.4).",
        bounds: &[],
        withdrawn: true,
    },
    adapter!("acme-http"),
    adapter!("age-decrypt"),
    adapter!("anthropic"),
    adapter!("assertion-exchange"),
    adapter!("aws-sigv4"),
    adapter!("bridge-platform"),
    adapter!("crates-io"),
    adapter!("git-commit"),
    adapter!("git-http"),
    adapter!("github-actions"),
    adapter!("hpke-decrypt"),
    adapter!("jwt"),
    adapter!("npm"),
    adapter!("oci"),
    adapter!("openai"),
    adapter!("openpgp-decrypt"),
    adapter!("postgres"),
    adapter!("pypi"),
    adapter!("shlink"),
    adapter!("ssh"),
    adapter!("sshsig"),
    adapter!("webhook-v1"),
    adapter!("webhook-v1a"),
    adapter!("webhook-verify"),
];
