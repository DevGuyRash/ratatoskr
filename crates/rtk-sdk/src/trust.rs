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
//! space this endpoint belongs to, and members apply it on receipt. A rotation is kept, because
//! what the org signed before it still has to be told from what the org never signed, and because
//! a space that has not seen it needs it before a document signed under the new root
//! ([`tell`]).

use rtk_crypto::VerifyingKey;
use rtk_identity::{
    IdentityAuthorityKeyCertificate, OrgRoot, RootCompromiseStatement, SignedOrgRootRotation,
};
use rtk_proto::Signed;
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
    /// The rotations that led from the installed root to this one, oldest first.
    rotations: Vec<OrgRootStatement>,
}

fn installed(trust: &TrustAnchors, org: OrgId) -> Result<&OrgRoot> {
    trust
        .org_roots
        .iter()
        .find(|root| root.org() == org)
        .ok_or(SdkError::Outcome(Outcome::NotAdmitted))
}

fn live(tx: &Tx<'_>, trust: &TrustAnchors, org: OrgId) -> Result<LiveRoot> {
    let pinned = installed(trust, org)?;
    match tx.get::<LiveRoot>(kind::ORG_ROOT, org.as_bytes())? {
        Some(live) if live.installed == pinned.key() => Ok(live),
        // Re-pinned out of band: the operator's new anchor replaces the old live state.
        _ => Ok(LiveRoot {
            installed: pinned.key(),
            root: pinned.clone(),
            rotations: Vec::new(),
        }),
    }
}

/// The live pinned root of `org`, read from this endpoint's store or its installed anchors.
pub(crate) fn root_in(tx: &Tx<'_>, trust: &TrustAnchors, org: OrgId) -> Result<OrgRoot> {
    Ok(live(tx, trust, org)?.root)
}

/// Which root of an org signed a document, as far as this endpoint can tell.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SignedBy {
    /// The live one.
    Live,
    /// One the org has rotated away from since.
    Earlier,
    /// None that this endpoint knows. The org may have a root it was not told of.
    Unknown,
}
/// Which root of `org` made `signed`. An org this endpoint pins no root for has none it knows.
pub(crate) fn signed_by<T: rtk_proto::Statement + Serialize>(
    tx: &Tx<'_>,
    trust: &TrustAnchors,
    org: OrgId,
    signed: &Signed<T>,
) -> Result<SignedBy> {
    if installed(trust, org).is_err() {
        return Ok(SignedBy::Unknown);
    }
    let live = live(tx, trust, org)?;
    if signed.verify(&live.root.key()).is_ok() {
        return Ok(SignedBy::Live);
    }
    let earlier = live.rotations.iter().any(|statement| {
        matches!(statement, OrgRootStatement::Rotation { rotation, .. }
            if signed.verify(&rotation.old_root).is_ok())
    });
    Ok(if earlier {
        SignedBy::Earlier
    } else {
        SignedBy::Unknown
    })
}

/// The root generation of an org this endpoint has told a space of, by space and org.
const TOLD: &str = "org-root-told";
fn told_key(space: rtk_types::SpaceId, org: OrgId) -> Vec<u8> {
    [space.as_bytes().as_slice(), org.as_bytes()].concat()
}
/// Sequence in `space` the rotations of `org` it has not seen from here: every member then knows
/// the live root before it reads a document signed under it.
pub(crate) fn tell(ctx: &mut Ctx<'_>, space: rtk_types::SpaceId, org: OrgId) -> Result<()> {
    let live = live(ctx.tx, &ctx.inner.trust, org)?;
    let key = told_key(space, org);
    let told: u64 = ctx.tx.get(TOLD, &key)?.unwrap_or(0);
    let thread = crate::space::load(ctx.tx, space)?.main_thread;
    for statement in &live.rotations {
        if !matches!(statement, OrgRootStatement::Rotation { rotation, .. }
            if rotation.generation > told)
        {
            continue;
        }
        let payload = rtk_proto::Payload::Control(rtk_proto::ControlPayload::Domain {
            name: ORG_ROOT_CONTROL.into(),
            body: rtk_codec::to_vec(statement)?,
        });
        crate::outbox::queue(ctx, crate::Compose::new(space, thread, payload))?;
    }
    ctx.tx.put(TOLD, &key, &live.root.generation())
}

/// The rotations of every org this endpoint pins, for a newcomer that may not have heard of them.
pub(crate) fn rotations(tx: &Tx<'_>, trust: &TrustAnchors) -> Result<Vec<OrgRootStatement>> {
    let mut statements = Vec::new();
    for root in &trust.org_roots {
        statements.extend(live(tx, trust, root.org())?.rotations);
    }
    Ok(statements)
}

/// This device joined `space`, whose members know `statements`. Follow those it can check, and tell
/// them of what it knows beyond.
pub(crate) fn follow(
    ctx: &mut Ctx<'_>,
    space: rtk_types::SpaceId,
    statements: &[OrgRootStatement],
) -> Result<()> {
    for statement in statements {
        let bytes = rtk_codec::to_vec(statement)?;
        if let Err(outcome) = crate::receive::verdict(receive(ctx, space, &bytes))? {
            tracing::debug!(target: "rtk_sdk", %outcome, "a handed org root was not followed");
        }
    }
    let orgs: Vec<_> = ctx.inner.trust.org_roots.iter().map(OrgRoot::org).collect();
    for org in orgs {
        tell(ctx, space, org)?;
    }
    Ok(())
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
    let LiveRoot {
        installed,
        root: mut live,
        mut rotations,
    } = live(ctx.tx, &ctx.inner.trust, org)?;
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
            rotations.push(statement.clone());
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
            installed,
            root: live,
            rotations,
        },
    )?;
    Ok(true)
}

/// A relayed org-root statement received in a space.
pub(crate) fn receive(ctx: &Ctx<'_>, space: rtk_types::SpaceId, bytes: &[u8]) -> Result<()> {
    let statement: OrgRootStatement = rtk_codec::from_slice_with_limits(bytes, ROOT_LIMITS)?;
    // A statement for an org this endpoint does not pin concerns no admission it makes.
    if installed(&ctx.inner.trust, statement.org()).is_err() {
        return Ok(());
    }
    let org = statement.org();
    if apply(ctx, &statement)? && matches!(statement, OrgRootStatement::Rotation { .. }) {
        ctx.tx
            .put(TOLD, &told_key(space, org), &root(ctx, org)?.generation())?;
    }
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
            if !changed {
                return Ok(false);
            }
            // What waited for a root this endpoint did not know.
            crate::receive::retry_waiting(ctx)?;
            if matches!(statement, OrgRootStatement::Compromise(_)) {
                crate::identity_journal::broadcast(
                    ctx,
                    ORG_ROOT_CONTROL,
                    &rtk_codec::to_vec(&statement)?,
                )?;
                return Ok(true);
            }
            for record in crate::space::all(ctx.tx)? {
                if record.is_operational() {
                    tell(ctx, record.space, statement.org())?;
                }
            }
            Ok(true)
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
