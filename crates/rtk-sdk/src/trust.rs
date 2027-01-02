//! Live pinned org trust (§18.6, §4.1).
//!
//! An org's root is pinned at installation ([`TrustAnchors::org_roots`], and
//! [`Endpoint::trust_partners`] for the orgs of an administrator's list). It rotates only with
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

use rtk_broker::wire::{AuthorityAck, OrgRootRead, OrgRootSubmit, OrgRoots};
use rtk_crypto::VerifyingKey;
use rtk_env::log::{Step, note};
pub use rtk_identity::OrgRootStatement;
use rtk_identity::{IdentityAuthorityKeyCertificate, OrgRoot};
use rtk_proto::Signed;
use rtk_types::{HasOutcome, OrgId, Outcome, Timestamp};
use serde::{Deserialize, Serialize};

use crate::endpoint::{Ctx, TrustAnchors};
use crate::store::{Tx, kind};
use crate::{BrokerClient, Endpoint, Result, SdkError};

/// The domain control name of a relayed org-root statement.
pub(crate) const ORG_ROOT_CONTROL: &str = "rtk-sdk.org-root";
const ROOT_LIMITS: rtk_codec::Limits = rtk_codec::Limits {
    max_size: 64 * 1024,
    max_depth: 16,
    max_seq_len: 64,
};

const REQUEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// The live state of a pinned root and the installed key it was derived from.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct LiveRoot {
    installed: VerifyingKey,
    root: OrgRoot,
    /// The rotations that led from the installed root to this one, oldest first.
    rotations: Vec<OrgRootStatement>,
}

/// The root a broker says it stands on, where that is another than this endpoint's (§18.6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RootDifference {
    /// The org.
    pub org: OrgId,
    /// The broker's root.
    pub root: VerifyingKey,
    /// Its generation.
    pub generation: u64,
    /// Whether the broker is the one that was not told: of a later root, or that this one is
    /// compromised. Otherwise this endpoint was not.
    pub broker_behind: bool,
}

/// A verified successor whose effective date fell within the suspect range.
const COVERED: &str = "org-root-covered-rotation";
/// What the broker last said of the root it stands on, by org: key, generation, compromised.
const AT_BROKER: &str = "org-root-at-broker";
type AtBroker = (VerifyingKey, u64, bool);

/// Where `held`, what the broker says, differs from the live root here. A broker that knows of a
/// rotation hands it on, so after following what it holds the two agree, unless one of them was
/// left out of a change made by hand or the broker withholds one.
fn difference(root: &OrgRoot, held: &AtBroker) -> Option<RootDifference> {
    let (key, generation, compromised) = *held;
    if key == root.key() && compromised == root.is_compromised() {
        return None;
    }
    Some(RootDifference {
        org: root.org(),
        root: key,
        generation,
        broker_behind: generation < root.generation()
            || generation == root.generation() && (root.is_compromised() || !compromised),
    })
}

/// The root pinned for `org`: with this endpoint's own trust, or by the installed list of partners.
fn installed(tx: &Tx<'_>, trust: &TrustAnchors, org: OrgId) -> Result<OrgRoot> {
    match trust.org_roots.iter().find(|root| root.org() == org) {
        Some(root) => Ok(root.clone()),
        None => crate::partner::root(tx, org)?.ok_or(SdkError::Outcome(Outcome::NotAdmitted)),
    }
}

/// Whether this endpoint pins a root for `org`.
pub(crate) fn pins(tx: &Tx<'_>, trust: &TrustAnchors, org: OrgId) -> Result<bool> {
    Ok(trust.org_roots.iter().any(|root| root.org() == org)
        || crate::partner::find(tx, org)?.is_some())
}

fn live(tx: &Tx<'_>, trust: &TrustAnchors, org: OrgId) -> Result<LiveRoot> {
    let pinned = installed(tx, trust, org)?;
    match tx.get::<LiveRoot>(kind::ORG_ROOT, org.as_bytes())? {
        Some(live) if live.installed == pinned.key() => Ok(live),
        // Re-pinned out of band: the operator's new anchor replaces the old live state.
        _ => Ok(LiveRoot {
            installed: pinned.key(),
            root: pinned,
            rotations: Vec::new(),
        }),
    }
}

/// The live pinned root of `org`, read from this endpoint's store or its installed anchors.
pub(crate) fn root_in(tx: &Tx<'_>, trust: &TrustAnchors, org: OrgId) -> Result<OrgRoot> {
    Ok(live(tx, trust, org)?.root)
}

/// Which root of an org stands behind a document, as far as this endpoint can tell.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SignedBy {
    /// The live one.
    Live,
    /// One the org has rotated away from since.
    Earlier,
    /// One pinned here before somebody pinned another by hand, which is what a stolen root asks
    /// for: nothing it signed counts any more, and what is kept of it is no damage.
    Replaced,
    /// None that this endpoint knows. The org may have a root it was not told of.
    Unknown,
}
/// The roots of an org that signed what this endpoint keeps, by org ([`keep_under`]).
const KEPT_UNDER: &str = "org-roots-kept-under";
/// Remember that this endpoint keeps a document under the live root of `org`.
pub(crate) fn keep_under(ctx: &Ctx<'_>, org: OrgId) -> Result<()> {
    let key = root(ctx, org)?.key();
    let mut keys: Vec<VerifyingKey> = ctx.tx.get(KEPT_UNDER, org.as_bytes())?.unwrap_or_default();
    if keys.contains(&key) {
        return Ok(());
    }
    keys.push(key);
    ctx.tx.put(KEPT_UNDER, org.as_bytes(), &keys)
}
/// Which root of `org` one of the two recognizes: `in_force` is asked about the root in force, `by`
/// about the ones before it. An org this endpoint pins no root for has none it knows.
fn recognized(
    tx: &Tx<'_>,
    trust: &TrustAnchors,
    org: OrgId,
    in_force: impl FnOnce(OrgRoot) -> bool,
    by: impl Fn(&VerifyingKey) -> bool,
) -> Result<SignedBy> {
    if !pins(tx, trust, org)? {
        return Ok(SignedBy::Unknown);
    }
    let live = live(tx, trust, org)?;
    if in_force(live.root) {
        return Ok(SignedBy::Live);
    }
    if live.rotations.iter().any(|statement| {
        matches!(statement, OrgRootStatement::Rotation { rotation, .. }
            if by(&rotation.rotation.old_root))
    }) {
        return Ok(SignedBy::Earlier);
    }
    let kept: Vec<VerifyingKey> = tx.get(KEPT_UNDER, org.as_bytes())?.unwrap_or_default();
    Ok(if kept.iter().any(by) {
        SignedBy::Replaced
    } else {
        SignedBy::Unknown
    })
}
/// Which root of `org` made `signed`.
pub(crate) fn signed_by<T: rtk_proto::Statement + Serialize>(
    tx: &Tx<'_>,
    trust: &TrustAnchors,
    org: OrgId,
    signed: &Signed<T>,
) -> Result<SignedBy> {
    let by = |key: &VerifyingKey| signed.verify(key).is_ok();
    recognized(tx, trust, org, |root| by(&root.key()), by)
}
/// Which root of its org made `certificate`, valid at `at`. A key the live root certified again
/// counts as its own. Whether the root is compromised is not asked: that decides what is admitted,
/// not what the org said before.
pub(crate) fn certified_by(
    tx: &Tx<'_>,
    trust: &TrustAnchors,
    certificate: &IdentityAuthorityKeyCertificate,
    at: Timestamp,
) -> Result<SignedBy> {
    let org = certificate.org;
    let in_force = |root: OrgRoot| {
        let root = root.for_history();
        root.certified(certificate).verify(&root, at).is_ok()
    };
    let by = |key: &VerifyingKey| certificate.verify(&OrgRoot::new(org, *key), at).is_ok();
    recognized(tx, trust, org, in_force, by)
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
            if rotation.rotation.generation > told)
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

/// The orgs whose roots concern `space`: this endpoint's own, and the partners with a member there.
/// Which other partners an org has is nobody else's business.
fn concerned(ctx: &mut Ctx<'_>, space: rtk_types::SpaceId) -> Result<Vec<OrgId>> {
    let partners = crate::partner::orgs_in(ctx, space)?;
    let own = ctx.inner.trust.org_roots.iter().map(OrgRoot::org);
    Ok(own.chain(partners).collect())
}

/// The rotations of every org in the post-Add roster, for a newcomer that may not have heard of
/// them.
pub(crate) fn rotations(
    ctx: &Ctx<'_>,
    roster: &[rtk_proto::DeviceCertificate],
) -> Result<Vec<OrgRootStatement>> {
    let mut statements = Vec::new();
    let partners = crate::partner::orgs_of(ctx.tx, roster, crate::partner::orgs(ctx.tx)?)?;
    let own = ctx.inner.trust.org_roots.iter().map(OrgRoot::org);
    for org in own.chain(partners) {
        statements.extend(live(ctx.tx, &ctx.inner.trust, org)?.rotations);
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
            note!(
                Refused,
                Step::Admission,
                "a handed org root was not followed",
                space,
                org = statement.org(),
                outcome
            );
        }
    }
    for org in concerned(ctx, space)? {
        tell(ctx, space, org)?;
    }
    Ok(())
}

/// The live pinned root of `org`.
pub(crate) fn root(ctx: &Ctx<'_>, org: OrgId) -> Result<OrgRoot> {
    root_in(ctx.tx, &ctx.inner.trust, org)
}

/// The last moment `authority` certifies anything at.
pub(crate) fn last_valid(authority: &IdentityAuthorityKeyCertificate) -> Timestamp {
    Timestamp::from_millis(authority.expiry.as_millis().saturating_sub(1))
}

impl LiveRoot {
    /// The roots of the org's succession this endpoint followed, the live one first, for reading
    /// what each said while it was in force.
    fn succession(&self) -> impl Iterator<Item = OrgRoot> {
        let live = self.root.clone().for_history();
        let earlier = self
            .rotations
            .iter()
            .rev()
            .filter_map(|statement| match statement {
                OrgRootStatement::Rotation { rotation } => Some(live.before(rotation)),
                OrgRootStatement::Compromise(_) => None,
            })
            .collect::<Vec<_>>();
        std::iter::once(live).chain(earlier)
    }
}

/// The root of `org` behind `authority`, for reading what that key signed while it was valid: the
/// live one, also where it certified the key again and while it is compromised (§18.6), or the one
/// that was in force before a rotation. The live one for a certificate no root here made, which
/// then fails to verify.
pub(crate) fn root_behind(
    tx: &Tx<'_>,
    trust: &TrustAnchors,
    org: OrgId,
    authority: &IdentityAuthorityKeyCertificate,
) -> Result<OrgRoot> {
    let live = live(tx, trust, org)?;
    let behind = live.succession().find(|root| {
        let certificate = root.certified(authority);
        certificate.verify(root, certificate.issued_at).is_ok()
    });
    Ok(behind.unwrap_or_else(|| live.root.for_history()))
}

/// A signed document can predate a later certificate for the same authority key.
/// Prefer the root which signed the certificate carried with the document.
pub(crate) fn issuing_root(
    tx: &Tx<'_>,
    trust: &TrustAnchors,
    org: OrgId,
    authority: &IdentityAuthorityKeyCertificate,
) -> Result<OrgRoot> {
    let live = live(tx, trust, org)?;
    if live.root.is_compromised() {
        return Err(Outcome::PolicyInputStale.into());
    }
    let made = live
        .succession()
        .find(|root| authority.verify(root, authority.issued_at).is_ok());
    Ok(made.unwrap_or(live.root))
}

/// Verify the credential of somebody who left, for reading what they signed: at the last moment it
/// and the certificate of its authority were both valid, under whichever root of the org's
/// succession made that certificate. It admits nobody.
///
/// While the org's root is compromised nothing is read this way either: whoever holds the root can
/// make an authority and, with it, a signer who was never there.
pub(crate) fn verify_departed(
    tx: &Tx<'_>,
    trust: &TrustAnchors,
    credential: &Signed<rtk_proto::PrincipalCredential>,
    authority: &IdentityAuthorityKeyCertificate,
    now: Timestamp,
) -> Result<rtk_proto::PrincipalCredential> {
    let root = issuing_root(tx, trust, credential.statement.org, authority)?;
    let authority = root.certified(authority);
    let ends = credential.statement.expiry.as_millis().saturating_sub(1);
    let at = now
        .min(last_valid(authority))
        .min(Timestamp::from_millis(ends));
    crate::partner::check_home(trust, &credential.statement)?;
    Ok(rtk_identity::verify_principal_credential(
        credential, authority, &root, at,
    )?)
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
    crate::partner::check_home(trust, &credential.statement)?;
    Ok(rtk_identity::verify_principal_credential(
        credential,
        root.certified(authority),
        &root,
        now,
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
    if let Some((_, generation, _)) = live.covered_rotation(statement, ctx.now) {
        ctx.tx.put(COVERED, org.as_bytes(), statement)?;
        rtk_env::log::note!(
            Warn,
            rtk_env::log::Step::Admission,
            "signed root rotation falls within the declared compromise. Admissions stay stale until an independent pin",
            org,
            generation
        );
        return Ok(false);
    }
    if !live.apply(statement, ctx.now)? {
        return Ok(false);
    }
    if matches!(statement, OrgRootStatement::Rotation { .. }) {
        ctx.tx.delete(COVERED, org.as_bytes())?;
        rotations.push(statement.clone());
    }
    note!(
        Warn,
        Step::Admission,
        "org root changed",
        org,
        generation = live.generation(),
        compromised = live.is_compromised()
    );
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
    if !pins(ctx.tx, &ctx.inner.trust, statement.org())? {
        return Ok(());
    }
    apply(ctx, &statement)?;
    // The space knows this rotation, whether or not it was news here. Only one this endpoint
    // followed itself, or that ended in the root it pins, proves that the space has it.
    let OrgRootStatement::Rotation { rotation } = &statement else {
        return Ok(());
    };
    let org = statement.org();
    let live = live(ctx.tx, &ctx.inner.trust, org)?;
    let key = told_key(space, org);
    let told: u64 = ctx.tx.get(TOLD, &key)?.unwrap_or(0);
    if (live.rotations.contains(&statement) || live.root.ends_here(&statement))
        && rotation.rotation.generation > told
    {
        ctx.tx.put(TOLD, &key, &rotation.rotation.generation)?;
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
                if record.is_operational()
                    && concerned(ctx, record.space)?.contains(&statement.org())
                {
                    tell(ctx, record.space, statement.org())?;
                }
            }
            Ok(true)
        })
        .await
    }

    /// Bring a statement about an org's root to the broker, which gives it to every device of the
    /// org that asks, and to this endpoint and its spaces, which need no broker's consent to
    /// follow it. Repeating it changes nothing.
    pub async fn publish_org_root(
        &self,
        client: &BrokerClient,
        statement: OrgRootStatement,
    ) -> Result<bool> {
        // Nothing this endpoint would not follow itself goes further.
        let checked = statement.clone();
        self.run(move |ctx| {
            root(ctx, checked.org())?.apply(&checked, ctx.now)?;
            Ok(())
        })
        .await?;
        let answer: Result<AuthorityAck> = client
            .request(
                &OrgRootSubmit {
                    statement: statement.clone(),
                },
                REQUEST_TIMEOUT,
            )
            .await;
        let changed = self.relay_org_root(statement).await?;
        answer?;
        Ok(changed)
    }

    /// Restore the founder's offline succession at its installed anchor (§18.6).
    /// Keep any further steps already verified by the running endpoint.
    pub async fn remember_installed_rotations(
        &self,
        org: OrgId,
        mut path: Vec<OrgRootStatement>,
    ) -> Result<()> {
        self.run(move |ctx| {
            let mut cursor=installed(ctx.tx,&ctx.inner.trust,org)?;
            for step in path.iter().rev(){
                let OrgRootStatement::Rotation{rotation}=step else { return Err(Outcome::PolicyDenied.into()) };
                if !cursor.ends_here(step){return Err(Outcome::PolicyDenied.into());}
                cursor=cursor.before(rotation);
            }
            let mut held=live(ctx.tx,&ctx.inner.trust,org)?;
            if !held.rotations.starts_with(&path) {
                let generation=installed(ctx.tx,&ctx.inner.trust,org)?.generation();
                path.extend(held.rotations.into_iter().filter(|s|matches!(s,OrgRootStatement::Rotation{rotation} if rotation.rotation.generation>generation)));
                held.rotations=path;
                ctx.tx.put(kind::ORG_ROOT,org.as_bytes(),&held)?;
            }
            Ok(())
        }).await
    }

    /// Follow what the broker holds about the roots pinned here. Each statement proves itself;
    /// one that does not apply to a root as it is pinned here is passed over. Returns the orgs the
    /// broker says it does not serve: nothing was learned about their roots.
    pub async fn sync_org_roots(&self, client: &BrokerClient) -> Result<Vec<OrgId>> {
        self.sync_org_roots_with(client, &[]).await
    }

    /// A founder also supplies the approved rotations it installed offline.
    /// A running broker needs successors in order. One already pinned ahead
    /// needs its predecessors in reverse order, each ending at a known root.
    /// The broker's claimed generation only chooses the delivery order.
    pub async fn sync_org_roots_with(
        &self,
        client: &BrokerClient,
        installed: &[OrgRootStatement],
    ) -> Result<Vec<OrgId>> {
        let mut unserved = Vec::new();
        let orgs: Vec<OrgId> = self
            .inner
            .trust
            .org_roots
            .iter()
            .map(OrgRoot::org)
            .collect();
        for org in orgs {
            let mut held: OrgRoots =
                match client.request(&OrgRootRead { org }, REQUEST_TIMEOUT).await {
                    Ok(held) => held,
                    // Another broker's org.
                    Err(SdkError::Outcome(Outcome::NotAdmitted)) => {
                        unserved.push(org);
                        continue;
                    }
                    Err(error) => return Err(error),
                };
            if !installed.is_empty() {
                let mut earlier = Vec::new();
                let mut later = Vec::new();
                for statement in installed {
                    let OrgRootStatement::Rotation { rotation } = statement else {
                        continue;
                    };
                    if rotation.rotation.org != org || held.statements.contains(statement) {
                        continue;
                    }
                    if rotation.rotation.generation <= held.generation {
                        earlier.push(statement);
                    } else {
                        later.push(statement);
                    }
                }
                if !earlier.is_empty() || !later.is_empty() {
                    for step in earlier.into_iter().rev() {
                        if let Err(error) = self.publish_org_root(client, step.clone()).await {
                            note!(
                                Warn,
                                Step::Admission,
                                "the broker did not keep an earlier root rotation; members still on that root may need to repin",
                                org,
                                outcome = error.outcome()
                            );
                        }
                    }
                    for step in later {
                        self.publish_org_root(client, step.clone()).await?;
                    }
                    held = client
                        .request(&OrgRootRead { org }, REQUEST_TIMEOUT)
                        .await?;
                }
            }
            for statement in held.statements {
                if statement.org() != org {
                    continue;
                }
                if let Err(error) = self.relay_org_root(statement).await {
                    note!(
                        Refused,
                        Step::Admission,
                        "passed over an org-root statement of the broker",
                        org,
                        outcome = error.outcome()
                    );
                }
            }
            let said: AtBroker = (held.root, held.generation, held.compromised);
            self.run(move |ctx| {
                if ctx.tx.get::<AtBroker>(AT_BROKER, org.as_bytes())? == Some(said) {
                    return Ok(());
                }
                if let Some(other) = difference(&root(ctx, org)?, &said) {
                    note!(
                        Warn,
                        Step::Admission,
                        "the broker stands on another root of the org",
                        org,
                        generation = other.generation,
                        broker_behind = other.broker_behind
                    );
                }
                ctx.tx.put(AT_BROKER, org.as_bytes(), &said)
            })
            .await?;
        }
        Ok(unserved)
    }

    /// The orgs whose root is another at the broker than here, as of the last
    /// [`Self::sync_org_roots`]. That there is none proves nothing about a broker that lies.
    pub async fn org_root_differences(&self) -> Result<Vec<RootDifference>> {
        self.run(|ctx| {
            let trust = &ctx.inner.trust;
            let mut differences = Vec::new();
            for pinned in &trust.org_roots {
                let org = pinned.org();
                if let Some(said) = ctx.tx.get::<AtBroker>(AT_BROKER, org.as_bytes())? {
                    differences.extend(difference(&root(ctx, org)?, &said));
                }
            }
            Ok(differences)
        })
        .await
    }

    /// The live pinned root of `org`: its key, generation and whether it is compromised.
    pub async fn org_root(&self, org: OrgId) -> Result<OrgRoot> {
        self.run(move |ctx| root(ctx, org)).await
    }

    /// The current pin and its signed chain for an independently pinned custodian (§18.6).
    pub async fn org_root_with_rotations(
        &self,
        org: OrgId,
    ) -> Result<(OrgRoot, Vec<OrgRootStatement>)> {
        self.run(move |ctx| {
            let held = live(ctx.tx, &ctx.inner.trust, org)?;
            Ok((held.root, held.rotations))
        })
        .await
    }

    /// A verified rotation seen in a space or during synchronization
    /// that still requires an independent pin under the live declaration.
    pub async fn covered_rotation(
        &self,
        org: OrgId,
    ) -> Result<Option<(Timestamp, u64, Timestamp)>> {
        self.run(move |ctx| {
            let Some(statement) = ctx.tx.get::<OrgRootStatement>(COVERED, org.as_bytes())? else {
                return Ok(None);
            };
            Ok(root(ctx, org)?.covered_rotation(&statement, ctx.now))
        })
        .await
    }

    /// When the live root of `org` was declared compromised, if it was.
    pub async fn org_root_compromised_since(&self, org: OrgId) -> Result<Option<Timestamp>> {
        self.run(move |ctx| Ok(root(ctx, org)?.compromised_since()))
            .await
    }
}
