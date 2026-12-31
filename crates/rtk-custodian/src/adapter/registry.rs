//! The installed adapter registry: review state and evidence status per adapter (§22.3), the
//! opacity gate, and the §25 E1 build-and-review queue with each entry's label.
use super::BoundAdapter;
use super::schema::{AdapterManifest, ReviewState, generated_http_adapters};
use rtk_types::EvidenceStatus;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Arc;

/// §25 E1: the normative first-wave queue of bound-use adapters, in order. Any adapter that
/// passes review may be admitted out of queue order.
pub const QUEUE: [(u8, &str); 8] = [
    (1, "AWS SigV4 re-signer (S3 grammar first)"),
    (2, "SSH and git over SSH"),
    (
        3,
        "GCP and Azure through one RFC 7523 assertion-exchange adapter",
    ),
    (4, "PostgreSQL (SCRAM-SHA-256)"),
    (
        5,
        "git over HTTPS (one smart-HTTP grammar for every forge, GitHub first)",
    ),
    (
        6,
        "npm, PyPI, OCI distribution and crates.io (install and publish granted separately)",
    ),
    (7, "CI runners (GitHub Actions first)"),
    (
        8,
        "CA-pinning, non-TLS and off-network tools (routed per the §17.5 table)",
    ),
];

/// Whether an adapter is in this build.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AdapterStatus {
    /// Built and installed.
    Built,
    /// Not built in this build: credential-bearing tools for it fall back to audited
    /// pass-through with the reveal-equivalent label (§17.5).
    NotBuilt,
}

/// One adapter's evidence as the registry reports it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdapterEvidence {
    /// `secret.adapter.<id>`, or the queue entry's description when not built.
    pub id: String,
    /// The E1 queue position (0: outside the queue).
    pub queue: u8,
    /// Built or not.
    pub status: AdapterStatus,
    /// Its evidence status: `unreviewed` until an independent review is recorded.
    pub evidence: EvidenceStatus,
    /// Whether its uses may carry an opacity claim (only a reviewed adapter's).
    pub opacity_claim: bool,
    /// The label its uses show.
    pub label: String,
}

/// The label a built adapter's uses carry for its review state (§25 E1-10, §22.3).
pub fn review_label(review: ReviewState) -> &'static str {
    match review {
        ReviewState::Unreviewed => {
            "unreviewed: the grammar is enforced, but uses stay labeled reveal-equivalent (MRA-4) and need the creator's signed acknowledgment until an independent review is recorded"
        }
        ReviewState::Reviewed => "reviewed: opacity at each operation's MRA class",
    }
}

/// Exact review record key for this build, including source, schema, dependencies
/// and features. An independent review names it, and counts for that build alone (§22.4).
pub fn review_identity(adapter: &str) -> String {
    format!(
        "{adapter}@{}",
        data_encoding::HEXLOWER.encode(&super::schema::REVIEW_BUILD_DIGEST)
    )
}

/// The manifest of an adapter compiled into this build (`secret.adapter.<id>`), or `None` when
/// this build does not include it (§23.4: an absent optional capability).
pub fn built(id: &str) -> Option<&'static AdapterManifest> {
    Registry::compiled()
        .get(id)
        .map(|adapter| adapter.manifest())
}

/// The protocols a destination of `adapter`'s `operation` may name (§7.11, §17.6). Mail, SSH and
/// PostgreSQL have no HTTPS form; each names its own, and all of them authenticate the server.
/// `platform` is the platform a bridge credential's creator fixed.
pub fn protocols(
    adapter: &str,
    operation: &str,
    platform: Option<&str>,
) -> &'static [rtk_net::Protocol] {
    use rtk_net::Protocol;
    match (adapter, operation, platform) {
        ("ssh", ..) => &[Protocol::Ssh],
        ("postgres", ..) => &[Protocol::Postgres],
        ("bridge-platform", "send" | "notify", Some("email")) => &[Protocol::Smtps, Protocol::Smtp],
        ("bridge-platform", "receive", Some("email")) => &[Protocol::Imaps, Protocol::Imap],
        _ => &[Protocol::Https],
    }
}

/// What a policy's own adapter operations show a secret can do, beside what its creator declared:
/// the floor its custodian must meet follows it (§25 F2), at sealing as at every use.
pub fn observed_capabilities(
    policy: &rtk_secrets::policy::UsePolicy,
) -> rtk_secrets::custody::CapabilityEvidence {
    let mut evidence = policy.evidence.clone();
    observe_operations(&policy.uses, &mut evidence);
    evidence
}

pub(crate) fn observe_operations(
    uses: &[rtk_secrets::policy::UseClause],
    evidence: &mut rtk_secrets::custody::CapabilityEvidence,
) {
    use rtk_secrets::custody::CryptoOutput;
    for clause in uses {
        let rtk_secrets::policy::UseForm::Bound {
            adapter, operation, ..
        } = &clause.form
        else {
            continue;
        };
        evidence.policy_mints |= adapter == "assertion-exchange";
        // Declared as any other kind, the key would evade its floor (§25 F2).
        #[cfg(feature = "adapter-platform")]
        if adapter == "bridge-platform"
            && super::platform::github::is_app_key(operation, &clause.parameters)
        {
            evidence.recognized_kind = Some(rtk_types::SecretKind::SigningKey);
        }
        evidence.policy_decrypts |= built(adapter)
            .and_then(|manifest| manifest.operation(operation).ok())
            .is_some_and(|operation| {
                matches!(
                    operation.output,
                    Some(CryptoOutput::Decryption | CryptoOutput::PublicDecryption)
                )
            });
    }
}

/// The adapters compiled into this build.
pub(crate) struct Registry {
    adapters: BTreeMap<&'static str, Arc<dyn BoundAdapter>>,
    reviews: super::review::Reviews,
}

impl Registry {
    /// The compiled adapters, with the deployment's recorded independent reviews (§22.4).
    pub(crate) fn with_reviews(reviews: super::review::Reviews) -> Self {
        Self {
            reviews,
            ..Self::compiled()
        }
    }

    /// Whether an adapter's uses may be admitted at their reviewed class and labeled opaque:
    /// only once an independent review is recorded for it.
    pub(crate) fn reviewed(&self, manifest: &AdapterManifest) -> bool {
        self.reviews.adapter(manifest.id)
    }

    pub(crate) fn reviews(&self) -> &super::review::Reviews {
        &self.reviews
    }

    /// The class a use may be granted at: its operation's own once the adapter's review is
    /// recorded, MRA-3 for a reviewed contained surface, and the reveal-equivalent class until
    /// then (§7.11, §25 E1). A comparable read without a twin is MRA-3.
    pub(crate) fn admissible_class(
        &self,
        clause: &rtk_secrets::policy::UseClause,
    ) -> rtk_types::UseClass {
        use rtk_secrets::policy::UseForm;
        use rtk_types::{MraClass, UseClass};
        match &clause.form {
            _ if clause.twin.is_some() => clause.class,
            UseForm::Bound {
                adapter, operation, ..
            } => UseClass::Mediated(
                self.get(adapter)
                    .map(|adapter| adapter.manifest())
                    .filter(|manifest| self.reviewed(manifest))
                    .and_then(|manifest| manifest.operation(operation).ok())
                    .map_or(MraClass::Mra4, |operation| match operation.class {
                        MraClass::Mra2 => MraClass::Mra3,
                        class => class,
                    }),
            ),
            UseForm::Contained { .. } if self.reviews.surface(clause) => {
                UseClass::Mediated(MraClass::Mra3)
            }
            _ => clause.class,
        }
    }

    pub(crate) fn review_state(&self, manifest: &AdapterManifest) -> ReviewState {
        if self.reviewed(manifest) {
            ReviewState::Reviewed
        } else {
            ReviewState::Unreviewed
        }
    }

    pub(crate) fn compiled() -> Self {
        #[allow(unused_mut)]
        let mut all: Vec<Arc<dyn BoundAdapter>> = generated_http_adapters();
        #[cfg(feature = "adapter-http")]
        all.push(Arc::new(super::shlink::Adapter));
        #[cfg(feature = "adapter-platform")]
        all.push(Arc::new(super::platform::Adapter));
        #[cfg(feature = "adapter-crypto")]
        all.extend(super::crypto::adapters());
        #[cfg(feature = "adapter-decrypt")]
        all.extend(super::decrypt::adapters());
        #[cfg(feature = "adapter-cloud")]
        all.push(Arc::new(super::cloud::Adapter));
        #[cfg(feature = "adapter-aws")]
        all.push(Arc::new(super::aws::Adapter));
        #[cfg(feature = "adapter-llm")]
        all.extend(super::llm::adapters());
        #[cfg(feature = "adapter-git")]
        all.push(Arc::new(super::git::Adapter));
        #[cfg(feature = "adapter-registry")]
        all.extend(super::packages::adapters());
        #[cfg(feature = "adapter-ssh")]
        all.push(Arc::new(super::ssh::Adapter));
        #[cfg(feature = "adapter-pkcs11")]
        all.push(Arc::new(super::pkcs11::Adapter));
        #[cfg(feature = "adapter-ci")]
        all.push(Arc::new(super::ci::Adapter));
        #[cfg(feature = "adapter-postgres")]
        all.push(Arc::new(super::postgres::Adapter));
        Self {
            adapters: all.into_iter().map(|a| (a.manifest().id, a)).collect(),
            reviews: Default::default(),
        }
    }

    pub(crate) fn get(&self, id: &str) -> Option<&Arc<dyn BoundAdapter>> {
        self.adapters.get(id)
    }

    pub(crate) fn manifests(&self) -> impl Iterator<Item = &'static AdapterManifest> + '_ {
        self.adapters.values().map(|a| a.manifest())
    }

    /// Every built adapter and every queue entry not yet built, queue entries first in order.
    pub(crate) fn evidence(&self) -> Vec<AdapterEvidence> {
        let mut out = Vec::new();
        for (position, description) in QUEUE {
            let built: Vec<_> = self.manifests().filter(|m| m.queue == position).collect();
            if built.is_empty() {
                out.push(AdapterEvidence {
                    id: description.to_owned(),
                    queue: position,
                    status: AdapterStatus::NotBuilt,
                    evidence: EvidenceStatus::Unimplemented,
                    opacity_claim: false,
                    label: "not built in this build: tools fall back to audited pass-through, labeled reveal-equivalent".to_owned(),
                });
            }
            for m in built {
                out.push(self.built(m));
            }
        }
        for m in self.manifests().filter(|m| m.queue == 0 || m.queue > 8) {
            out.push(self.built(m));
        }
        out
    }

    fn built(&self, m: &'static AdapterManifest) -> AdapterEvidence {
        let review = self.review_state(m);
        let contained_only = m
            .operations
            .iter()
            .all(|op| op.class == rtk_types::MraClass::Mra4);
        AdapterEvidence {
            id: format!("secret.adapter.{}", m.id),
            queue: m.queue,
            status: AdapterStatus::Built,
            evidence: match review {
                ReviewState::Unreviewed => EvidenceStatus::Unreviewed,
                ReviewState::Reviewed => EvidenceStatus::Reviewed,
            },
            opacity_claim: review == ReviewState::Reviewed && !contained_only,
            label: if contained_only {
                format!(
                    "MRA-4, reveal-equivalent: {}; {}",
                    rtk_secrets::labels::PASS_THROUGH,
                    review_label(review)
                )
            } else {
                review_label(review).to_owned()
            },
        }
    }
}
