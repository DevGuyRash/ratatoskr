//! PRD §22.3, §22.4. An adapter's uses are admitted in the class its manifest declares only once
//! somebody independent reviewed exactly this build of it. The release threshold accepts such a
//! review with its signatures, which stay outside the reviewed sources: they do not change the
//! build they sign.
use super::review_identity;
use rtk_kt::{ReleaseArtifact, ReleaseSignature, ReleaseSignerSet};
use serde::{Deserialize, Serialize};

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BuildReview {
    /// The exact [`review_identity`] that was read.
    pub build: String,
    pub reviewer: String,
    pub date: String,
    pub open_findings: Vec<String>,
}

impl BuildReview {
    pub fn artifact(&self) -> crate::Result<ReleaseArtifact> {
        Ok(ReleaseArtifact {
            version: 1,
            digest: rtk_proto::tagged_digest("ratatoskr.secret.adapter-review/1", self)?,
        })
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcceptedReview {
    pub review: BuildReview,
    pub signatures: Vec<ReleaseSignature>,
}

impl AcceptedReview {
    /// Whether it says, under the threshold of `signers`, that this build of `adapter` was
    /// reviewed and nothing was left open.
    pub fn verifies(&self, signers: &ReleaseSignerSet, log: &str, adapter: &str) -> bool {
        let review = &self.review;
        review.build == review_identity(adapter)
            && !review.reviewer.trim().is_empty()
            && !review.date.trim().is_empty()
            && review.open_findings.is_empty()
            && !log.is_empty()
            && review.artifact().is_ok_and(|artifact| {
                signers
                    .verify_release(log, &artifact, &self.signatures)
                    .is_ok()
            })
    }
}

/// Whether this release carries an accepted review of this build of `adapter`.
pub(super) fn recorded(adapter: &str) -> bool {
    static RECORDS: std::sync::LazyLock<Vec<AcceptedReview>> = std::sync::LazyLock::new(|| {
        serde_json::from_str(include_str!("../../adapter-reviews.json")).unwrap_or_default()
    });
    !RECORDS.is_empty()
        && super::twin_review::trust().is_some_and(|trust| {
            RECORDS
                .iter()
                .any(|record| record.verifies(&trust.signers, &trust.log, adapter))
        })
}
