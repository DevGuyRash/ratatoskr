//! PRD §7.11 MRA-2, §22.4, §25 D3. The release threshold accepts the
//! independent review of a specific operation, issuer, origin and adapter build.
//! Trust is compiled into the reviewed sources. Signatures must be detached
//! from those sources so that they do not change the digest they sign.
use super::{built, review_identity};
use rtk_kt::{ReleaseArtifact, ReleaseSignature, ReleaseSignerSet};
use rtk_secrets::policy::{Destination, UseClause, UseForm};
use rtk_types::{EffectClass, MraClass};
use serde::{Deserialize, Serialize};

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Review {
    pub build: String,
    pub operation: String,
    pub origin: String,
    pub token_url: String,
    pub reviewer: String,
    pub date: String,
    pub open_findings: Vec<String>,
    pub independent_issuance: bool,
    pub identical_scope: bool,
    pub identity_blind: bool,
    pub projection_reviewed: bool,
}

impl Review {
    pub fn artifact(&self) -> crate::Result<ReleaseArtifact> {
        Ok(ReleaseArtifact {
            version: 1,
            digest: rtk_proto::tagged_digest("ratatoskr.secret.twin-review/1", self)?,
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Acceptance {
    pub review: Review,
    pub signatures: Vec<ReleaseSignature>,
}

impl Acceptance {
    pub fn verifies(
        &self,
        signers: &ReleaseSignerSet,
        log: &str,
        adapter: &str,
        operation: &str,
        origin: &str,
    ) -> bool {
        let r = &self.review;
        let Some(op) = built(adapter).and_then(|a| a.operation(operation).ok()) else {
            return false;
        };
        op.safe_idempotent
            && op.predicate.is_none()
            && op.effect == EffectClass::E1
            && op.class == MraClass::Mra2
            && r.build == review_identity(adapter)
            && r.operation == operation
            && r.origin == origin
            && !r.reviewer.trim().is_empty()
            && !r.date.trim().is_empty()
            && r.open_findings.is_empty()
            && r.independent_issuance
            && r.identical_scope
            && r.identity_blind
            && r.projection_reviewed
            && rtk_net::Origin::parse(origin)
                .is_ok_and(|o| o.as_str() == origin && origin.starts_with("https://"))
            && rtk_net::Destination::parse(&r.token_url)
                .is_ok_and(|d| d.url() == r.token_url && r.token_url.starts_with("https://"))
            && !log.is_empty()
            && r.artifact()
                .is_ok_and(|a| signers.verify_release(log, &a, &self.signatures).is_ok())
    }
}

#[derive(Deserialize)]
pub(super) struct Trust {
    pub signers: ReleaseSignerSet,
    pub log: String,
}

/// Who may accept a review for a release. A release without that set accepts none.
pub(super) fn trust() -> Option<Trust> {
    serde_json::from_str(include_str!("twin-signers.json")).ok()
}

fn accepted(adapter: &str, operation: &str, origin: &str, issuer: Option<&str>) -> bool {
    let Some(trust) = trust() else {
        return false;
    };
    let Ok(records) =
        serde_json::from_str::<Vec<Acceptance>>(include_str!("../../twin-reviews.json"))
    else {
        return false;
    };
    records.iter().any(|record| {
        issuer.is_none_or(|url| url == record.review.token_url)
            && record.verifies(&trust.signers, &trust.log, adapter, operation, origin)
    })
}

/// The daemon can propose only an operation already listed in this build.
pub fn available(adapter: &str, operation: &str, origin: &str) -> bool {
    accepted(adapter, operation, origin, None)
}

/// Check the proposal's exact issuer as well as the read destination.
pub fn listed_issuer(clause: &UseClause, issuer: &str) -> bool {
    matches!((&clause.form,&clause.destination),(UseForm::Bound{adapter,operation,..},Destination::Origin{origin,..}) if accepted(adapter,operation,origin,Some(issuer)))
}

impl crate::Custodian {
    pub(crate) fn twin_reviewed(&self, clause: &UseClause, issuer: Option<&str>) -> bool {
        let (
            UseForm::Bound {
                adapter, operation, ..
            },
            Destination::Origin { origin, .. },
        ) = (&clause.form, &clause.destination)
        else {
            return false;
        };
        #[cfg(feature = "adapter-reference")]
        if adapter == "acme-http"
            && operation == "get_order"
            && let Some(test) = self.inner.test_read.get()
        {
            return test.origin == *origin && issuer.is_none_or(|url| url == test.token_url);
        }
        accepted(adapter, operation, origin, issuer)
    }

    /// Appendix G's loopback stand-in alone, absent in shipped builds. This never
    /// installs a release root or permits an operation of any production adapter.
    #[cfg(feature = "adapter-reference")]
    pub fn accept_reference_review(
        &self,
        record: Acceptance,
        signers: &ReleaseSignerSet,
    ) -> crate::Result<()> {
        let origin = &record.review.origin;
        if !origin.starts_with("https://localhost:")
            || record.review.token_url != format!("{origin}/token")
            || !record.verifies(signers, "fixture/log", "acme-http", "get_order", origin)
        {
            return Err(rtk_types::Outcome::CapabilityAbsent.into());
        }
        self.inner
            .test_read
            .set(record.review)
            .map_err(|_| crate::Error::policy("duplicate fixture review"))
    }
}
