//! The frontend ceremony binding (decision B3, §7.8, §20.1).
//!
//! A frontend that links this library completes a ceremony only when its own release verifies
//! through release transparency: a k-of-n threshold signature of the release signers, inclusion
//! in the release log under a checkpoint co-signed by enough independent witnesses, and no
//! rollback without a signed downgrade statement (`rtk-kt`'s release verification). Until that
//! verification and a reviewed usability record hold for this running frontend, [`Endpoint::confirm_proposal`] answers
//! `ceremony-required` and signs nothing; a confirmation it does sign binds the digest of the
//! rendering this library produced.

use rtk_env::log::{Step, note};
use rtk_kt::{ReleaseSignerSet, ReleaseUpdate, TransparencyPublicKey, WitnessPolicy};
use rtk_proto::Proposal;
use rtk_types::{DurationMs, Outcome, Timestamp};
use serde::{Deserialize, Serialize};

use crate::endpoint::{Ctx, Endpoint};
use crate::error::{Result, SdkError};
use crate::store::kind;
use std::sync::atomic::Ordering;

/// The release trust a frontend's installer pinned (§7.8): its release signers, the release
/// log's origin and key, and the witness policy its checkpoints must meet.
#[derive(Clone, Debug)]
pub struct ReleaseTrust {
    /// The release signer set and its threshold.
    pub signers: ReleaseSignerSet,
    /// The release log's origin line.
    pub origin: String,
    /// The release log's key.
    pub log_key: TransparencyPublicKey,
    /// The independent witnesses a release-log checkpoint needs.
    pub witnesses: WitnessPolicy,
    /// How old a release-log checkpoint may be.
    pub max_staleness: DurationMs,
    /// Independently supplied running configuration and the frontend's signed evidence.
    /// Without this pair the release can verify but cannot authorize a ceremony.
    pub ceremony: Option<(String, crate::build_evidence::EvidenceManifest)>,
}

/// The verified release this endpoint runs as a ceremony client.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedRelease {
    /// The release version.
    pub version: u64,
    /// The release artifact's digest.
    pub digest: [u8; 32],
    /// When it was verified.
    pub verified_at: Timestamp,
}

const CLIENT_RELEASE: &[u8] = b"ceremony-client-release";

/// The binding check of [`Endpoint::confirm_proposal`]: this endpoint is a verified conforming
/// ceremony client, or the decision stays `ceremony-required`.
pub(crate) fn require_conforming_client(ctx: &Ctx<'_>, proposal: &Proposal) -> Result<()> {
    crate::withdrawal::require_named(ctx.tx, "ceremony.frontend")?;
    if !ctx.inner.ceremony_client.load(Ordering::Acquire) {
        return Err(SdkError::CeremonyRequired(proposal.id));
    }
    Ok(())
}

/// Whether this endpoint's own client release was verified through release transparency.
pub(crate) fn release_verified(tx: &crate::store::Tx<'_>) -> Result<bool> {
    tx.exists(kind::SINGLETON, CLIENT_RELEASE)
}

impl Endpoint {
    /// Verify the release this frontend runs through release transparency and record it.
    /// Only a matching reviewed frontend may then confirm proposals (§20.1). `installed` is the version the
    /// installer last accepted; an older release needs its signed downgrade statement.
    pub async fn verify_client_release(
        &self,
        trust: ReleaseTrust,
        update: ReleaseUpdate,
        installed: u64,
    ) -> Result<VerifiedRelease> {
        self.run(move |ctx| {
            ctx.inner.ceremony_client.store(false, Ordering::Release);
            rtk_kt::verify_release_update(
                &update,
                installed,
                &trust.signers,
                &trust.witnesses,
                None,
                ctx.now,
                trust.max_staleness,
                &trust.origin,
                &trust.log_key,
            )
            .map_err(|error| {
                note!(
                    Refused,
                    Step::Policy,
                    "client release did not verify",
                    installed,
                    offered = update.artifact.version,
                    outcome = rtk_types::HasOutcome::outcome(&error)
                );
                SdkError::Outcome(Outcome::SignatureInvalid)
            })?;
            let verified = VerifiedRelease {
                version: update.artifact.version,
                digest: update.artifact.digest,
                verified_at: ctx.now,
            };
            ctx.tx.put(kind::SINGLETON, CLIENT_RELEASE, &verified)?;
            let conforms = trust.ceremony.is_some_and(|(config, manifest)| {
                manifest
                    .verify_threshold(
                        &trust.signers.keys,
                        usize::from(trust.signers.threshold),
                        &verified.digest,
                        &config,
                    )
                    .is_ok_and(|checked| {
                        rtk_labels::require_capability("ceremony.frontend", Some(&checked)).is_ok()
                    })
            });
            ctx.inner.ceremony_client.store(conforms, Ordering::Release);
            Ok(verified)
        })
        .await
    }

    /// The release this endpoint verified as a ceremony client, if any.
    pub async fn client_release(&self) -> Result<Option<VerifiedRelease>> {
        self.run(|ctx| ctx.tx.get(kind::SINGLETON, CLIENT_RELEASE))
            .await
    }
}
