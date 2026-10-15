//! Live pinned org trust (§18.6, §4.1).
//!
//! An org's root is pinned at installation ([`TrustAnchors::org_roots`]). It rotates only with
//! a signature from the old root plus a threshold of the org's signers, and a root declared
//! compromised stays compromised until it is re-pinned out of band. This endpoint persists the
//! live state of each pinned root and every credential, admission and identity check reads it
//! here: while a root is compromised, its identity-authority certificates verify as
//! `policy-input-stale`, so every space with members from that org treats their admissions as
//! stale. An operator re-pins by changing the installed anchor; a live state derived from a
//! different installed key is then discarded.
//!
//! Rotation and compromise statements are self-authenticating against the pinned root, so any
//! member may relay them: [`Endpoint::relay_org_root`] applies one and seals it into every
//! space this endpoint belongs to, and members apply it on receipt.

use rtk_crypto::VerifyingKey;
use rtk_identity::{
    IdentityAuthorityKeyCertificate, OrgRoot, RootCompromiseStatement, SignedOrgRootRotation,
};
use rtk_proto::{ControlPayload, Payload, Signed};
use rtk_types::{OrgId, Outcome, Timestamp};
use serde::{Deserialize, Serialize};

use crate::endpoint::{Ctx, TrustAnchors};
use crate::store::{Tx, kind};
use crate::{Endpoint, Result, SdkError};

/// The domain control name of a relayed org-root statement.
pub(crate) const ORG_ROOT_CONTROL: &str = "rtk-sdk.org-root";
const ROOT_LIMITS: rtk_codec::Limits = rtk_codec::Limits {
    max_size: 64 * 1024,
    max_depth: 16,
    max_seq_len: 64,
};

/// A self-authenticating change to an org's pinned root.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[allow(clippy::large_enum_variant)]
pub enum OrgRootStatement {
    /// A rotation signed by the old root and a threshold of the org's signers, with the
    /// root-certified authority certificates of those signers.
    Rotation {
        /// The rotation.
        rotation: SignedOrgRootRotation,
        /// The signers' identity-authority certificates under the old root.
        signers: Vec<IdentityAuthorityKeyCertificate>,
        /// The org's online keys re-certified under the new root.
        authorities: Vec<IdentityAuthorityKeyCertificate>,
    },
    /// A compromise declaration signed by the root itself.
    Compromise(Signed<RootCompromiseStatement>),
}

impl OrgRootStatement {
    fn org(&self) -> OrgId {
        match self {
            Self::Rotation { rotation, .. } => rotation.org,
            Self::Compromise(statement) => statement.statement.org,
        }
    }
}

/// The live state of a pinned root and the installed key it was derived from.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct LiveRoot {
    installed: VerifyingKey,
    root: OrgRoot,
}

fn installed(trust: &TrustAnchors, org: OrgId) -> Result<&OrgRoot> {
    trust
        .org_roots
        .iter()
        .find(|root| root.org() == org)
        .ok_or(SdkError::Outcome(Outcome::NotAdmitted))
}

/// The live pinned root of `org`, read from this endpoint's store or its installed anchors.
pub(crate) fn root_in(tx: &Tx<'_>, trust: &TrustAnchors, org: OrgId) -> Result<OrgRoot> {
    let pinned = installed(trust, org)?;
    match tx.get::<LiveRoot>(kind::ORG_ROOT, org.as_bytes())? {
        Some(live) if live.installed == pinned.key() => Ok(live.root),
        // Re-pinned out of band: the operator's new anchor replaces the old live state.
        _ => Ok(pinned.clone()),
    }
}

/// The live pinned root of `org`.
pub(crate) fn root(ctx: &Ctx<'_>, org: OrgId) -> Result<OrgRoot> {
    root_in(ctx.tx, &ctx.inner.trust, org)
}

/// Verify a principal credential under the live pinned root of its org. An identity-authority
/// key the org re-certified under a rotated root verifies through its new certificate; any
/// credential of an org whose root is compromised is `policy-input-stale` until it is re-pinned.
pub(crate) fn verify_credential(
    tx: &Tx<'_>,
    trust: &TrustAnchors,
    credential: &Signed<rtk_proto::PrincipalCredential>,
    authority: &IdentityAuthorityKeyCertificate,
    now: Timestamp,
) -> Result<rtk_proto::PrincipalCredential> {
    let root = root_in(tx, trust, credential.statement.org)?;
    let authority = root
        .authority(&authority.key)
        .cloned()
        .unwrap_or_else(|| authority.clone());
    Ok(rtk_identity::verify_principal_credential(
        credential, &authority, &root, now,
    )?)
}

/// Apply a rotation or compromise statement to the live root; `true` when it changed it.
fn apply(ctx: &Ctx<'_>, statement: &OrgRootStatement) -> Result<bool> {
    let org = statement.org();
    let installed_key = installed(&ctx.inner.trust, org)?.key();
    let mut live = root(ctx, org)?;
    let before = live.clone();
    match statement {
        OrgRootStatement::Rotation {
            rotation,
            signers,
            authorities,
        } => {
            if signers.len() > 32 || authorities.len() > 32 {
                return Err(Outcome::Malformed.into());
            }
            if rotation.generation <= live.generation() {
                // Already applied, or older than the state held here.
                return Ok(false);
            }
            for signer in signers {
                live.pin_identity_authority(signer.clone(), ctx.now)?;
            }
            live.apply_rotation(rotation, ctx.now)?;
            for authority in authorities {
                live.pin_identity_authority(authority.clone(), ctx.now)?;
            }
        }
        OrgRootStatement::Compromise(compromise) => {
            live.apply_compromise(compromise)?;
        }
    }
    if live == before {
        return Ok(false);
    }
    tracing::warn!(target: "rtk_sdk", %org, compromised = live.is_compromised(), "org root changed");
    ctx.tx.put(
        kind::ORG_ROOT,
        org.as_bytes(),
        &LiveRoot {
            installed: installed_key,
            root: live,
        },
    )?;
    Ok(true)
}

/// A relayed org-root statement received in a space.
pub(crate) fn receive(ctx: &Ctx<'_>, bytes: &[u8]) -> Result<()> {
    let statement: OrgRootStatement = rtk_codec::from_slice_with_limits(bytes, ROOT_LIMITS)?;
    // A statement for an org this endpoint does not pin concerns no admission it makes.
    if installed(&ctx.inner.trust, statement.org()).is_err() {
        return Ok(());
    }
    apply(ctx, &statement)?;
    Ok(())
}

impl Endpoint {
    /// Apply an org-root rotation or compromise to this endpoint's live pinned trust and relay
    /// it into every space this endpoint belongs to (§18.6). A rotation needs the old root's
    /// signature and its org's signer threshold; a compromise makes the org's admissions stale
    /// until the operator re-pins the root out of band.
    pub async fn relay_org_root(&self, statement: OrgRootStatement) -> Result<bool> {
        self.run_changed(move |ctx| {
            let changed = apply(ctx, &statement)?;
            if changed {
                let body = rtk_codec::to_vec(&statement)?;
                for record in crate::space::all(ctx.tx)? {
                    if !record.is_operational() {
                        continue;
                    }
                    crate::outbox::queue(
                        ctx,
                        crate::Compose::new(
                            record.space,
                            record.main_thread,
                            Payload::Control(ControlPayload::Domain {
                                name: ORG_ROOT_CONTROL.into(),
                                body: body.clone(),
                            }),
                        ),
                    )?;
                }
            }
            Ok(changed)
        })
        .await
    }

    /// The live pinned root of `org`: its key, generation and whether it is compromised.
    pub async fn org_root(&self, org: OrgId) -> Result<OrgRoot> {
        self.run(move |ctx| root(ctx, org)).await
    }

    /// When the live root of `org` was declared compromised, if it was.
    pub async fn org_root_compromised_since(&self, org: OrgId) -> Result<Option<Timestamp>> {
        self.run(move |ctx| Ok(root(ctx, org)?.compromised_since()))
            .await
    }
}
