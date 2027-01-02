//! The live roots of the orgs this broker serves (PRD §18.6, §4.1).
//!
//! The operator pins each org's root, its generation and its signers in a [`TrustAnchor`]. A
//! rotation signed by that root and the threshold of those signers, or a compromise the root
//! itself declares, reaches the broker as an [`OrgRootStatement`] over any authenticated session.
//! It proves itself against the pinned root, is an authority event of the org's scope, and is
//! handed to every device that asks, so a member that shares no space with whoever published it
//! still learns of it. From its commit on, every credential, certificate and authority signature
//! is checked under the live root for admission. A revocation may identify
//! an earlier credential through a rotation followed from this very pin.
//!
//! While a root is compromised, whoever holds it can certify an authority of its own, so nothing
//! new is accepted in the org's name: a principal already in this broker's transparency log keeps
//! its sessions, and everyone else is `policy-input-stale`. Only a new anchor, pinned out of band,
//! ends that.
//!
//! Every statement kept took the root's own signature, and a rotation its signers' too, so their
//! number is the org's own doing: one for each rotation and one compromise for each root. None is
//! ever dropped, but a declaration gives way to one of the same root with an earlier date. Without
//! one of them this broker would stand on an earlier root again, or forget that a root was stolen.

use crate::authority::{ack, scope_lease};
use crate::context::Shared;
use crate::error::{BrokerError, BrokerResult};
use crate::wire::{AuthorityAck, OrgRootSubmit, OrgRoots, TrustAnchor, decode};
use rtk_env::log::{Step, note};
use rtk_identity::{IdentityAuthorityKeyCertificate, OrgRoot, OrgRootStatement};
use rtk_proto::{AuthorityEvent, DedupKey, Scope};
use rtk_store::{ApplyTxn, JournalApplier, JournalStore, PrimaryStore, StoreError};
use rtk_types::{OrgId, Outcome, Timestamp};
use std::sync::Arc;

pub(crate) fn key(org: OrgId) -> DedupKey {
    crate::wire::state_key("org-root", org.as_bytes())
}

/// A pinned org as its statements left it.
#[derive(Clone)]
pub(crate) struct OrgTrust {
    root: OrgRoot,
    // Only the forward path authenticated from the operator's pin. In
    // particular a manual replacement cannot resurrect the abandoned root.
    earlier: Vec<(OrgRoot, Timestamp)>,
    authorities: Vec<IdentityAuthorityKeyCertificate>,
    /// Since when the root is declared compromised, if it is.
    compromised: Option<Timestamp>,
}

impl OrgTrust {
    /// The anchor alone, before any statement.
    fn pinned(anchor: &TrustAnchor) -> BrokerResult<Self> {
        Ok(Self {
            root: anchor.org_root().map_err(|_| {
                BrokerError::Failed("its pinned trust does not verify under its pinned root")
            })?,
            earlier: Vec::new(),
            authorities: anchor.authorities.clone(),
            compromised: None,
        })
    }

    /// The trust `statements` lead to from `anchor`. Each was checked when this broker took it, so a
    /// rotation is followed at its own date: a clock that was set back since takes none away.
    ///
    /// The operator may have pinned a root past some of them, or over all: those change nothing.
    /// Statements that lead on from the anchor and cannot be followed are an error, because the
    /// root this would stop at is one the org gave up.
    fn rebuilt(anchor: &TrustAnchor, statements: &[OrgRootStatement]) -> BrokerResult<Self> {
        let mut trust = Self::pinned(anchor)?;
        loop {
            let root = trust.root.clone();
            // Wherever it is kept: one that came before the rotation to its root counts as well.
            for statement in statements {
                if let OrgRootStatement::Compromise(declared) = statement
                    && declared.statement.root == root.key()
                {
                    trust.apply(statement, declared.statement.compromised_since)?;
                }
            }
            let mut onward = statements
                .iter()
                .filter_map(|statement| match statement {
                    OrgRootStatement::Rotation { rotation }
                        if rotation.rotation.old_root == root.key()
                            && rotation.rotation.generation > root.generation() =>
                    {
                        Some((statement, rotation.rotation.issued_at))
                    }
                    _ => None,
                })
                .peekable();
            if onward.peek().is_none() {
                break;
            }
            // One of them may be an invention that names other signers.
            if !onward.any(|(statement, at)| matches!(trust.apply(statement, at), Ok(true))) {
                return Err(BrokerError::Failed(
                    "a rotation of the pinned root that this server knows cannot be followed; pin the organization's present root",
                ));
            }
        }
        let generation = trust.root.generation();
        // Where they name another root for this generation, the operator pinned over them.
        let over = statements.iter().any(|statement| match statement {
            OrgRootStatement::Rotation { rotation } => {
                let rotation = &rotation.rotation;
                (rotation.generation == generation && rotation.new_root != trust.root.key())
                    || generation.checked_add(1) == Some(rotation.generation)
            }
            OrgRootStatement::Compromise(_) => false,
        });
        if !over
            && statements
                .iter()
                .filter_map(leads_to)
                .any(|to| to > generation)
        {
            return Err(BrokerError::Failed(
                "the pinned root is older than the rotations this server knows, and one between them is missing; pin the organization's present root",
            ));
        }
        Ok(trust)
    }

    /// Whether `statement` changed the root. One about a root this anchor does not lead to, as
    /// after the operator pinned another, is refused.
    fn apply(&mut self, statement: &OrgRootStatement, now: Timestamp) -> BrokerResult<bool> {
        let mut root = self.root.clone();
        let refused = |_| BrokerError::refused(Outcome::PolicyDenied);
        match statement {
            // Kept beside the root, so what was accepted before it can still be checked.
            OrgRootStatement::Compromise(declared) => {
                root.apply(statement, now).map_err(refused)?;
                // The earliest date the root itself gave counts: one declared too late would leave
                // out what the thief did first.
                let since = declared.statement.compromised_since;
                let news = self.compromised.is_none_or(|held| since < held);
                if news {
                    self.compromised = Some(since);
                }
                Ok(news)
            }
            OrgRootStatement::Rotation { rotation } => {
                if self
                    .compromised
                    .is_some_and(|since| rotation.rotation.issued_at >= since)
                {
                    return Err(BrokerError::refused(Outcome::PolicyInputStale));
                }
                if !root.apply(statement, now).map_err(refused)? {
                    return Ok(false);
                }
                self.compromised = None;
                self.authorities = root.authorities().cloned().collect();
                self.earlier
                    .push((self.root.clone(), rotation.rotation.issued_at));
                self.root = root;
                Ok(true)
            }
        }
    }

    /// Add the certificates of `renewals` that renew one in force and that the root in force
    /// signed (§4.1): what a replaced root had renewed counts no more, and a compromised one
    /// extends nothing.
    fn renew(&mut self, renewals: Vec<IdentityAuthorityKeyCertificate>) {
        if self.compromised.is_some() {
            return;
        }
        for later in renewals {
            if self.authorities.iter().any(|held| later.renews(held))
                && later.verify(&self.root, later.issued_at).is_ok()
            {
                self.authorities.push(later);
            }
        }
    }

    /// Only for identifying the subject of a withdrawal from the currently
    /// authenticated home. A retired key grants no new access (§18.6).
    pub(crate) fn revocation_roots(&self, issued: Timestamp) -> impl Iterator<Item = &OrgRoot> {
        let mut start = Timestamp::UNIX_EPOCH;
        self.earlier.iter().filter_map(move |(root, end)| {
            let valid = self.compromised.is_none() && issued >= start && issued <= *end;
            start = *end;
            valid.then_some(root)
        })
    }

    /// The org's online keys, as certified now.
    pub(crate) fn authorities(&self) -> &[IdentityAuthorityKeyCertificate] {
        &self.authorities
    }

    /// The root and online keys anything new is checked under.
    pub(crate) fn current(&self) -> BrokerResult<(&OrgRoot, &[IdentityAuthorityKeyCertificate])> {
        if self.compromised.is_some() {
            return Err(BrokerError::refused(Outcome::PolicyInputStale));
        }
        Ok((&self.root, &self.authorities))
    }

    /// The same, for checking again what `known` says this broker accepted before.
    pub(crate) fn known(
        &self,
        known: bool,
    ) -> BrokerResult<(&OrgRoot, &[IdentityAuthorityKeyCertificate])> {
        if known {
            Ok((&self.root, &self.authorities))
        } else {
            self.current()
        }
    }
}

/// Keep a bounded number of alternatives authorized by the pinned quorum.
/// The predecessor quorum is authenticated even when the signer set changed.
const ALTERNATIVES: usize = 4;

/// The generation `statement` leads to, if it is a rotation.
fn leads_to(statement: &OrgRootStatement) -> Option<u64> {
    match statement {
        OrgRootStatement::Rotation { rotation } => Some(rotation.rotation.generation),
        OrgRootStatement::Compromise(_) => None,
    }
}

/// Whether `statement` is a rotation on the way to `root`, continuing `held` backwards: a broker
/// pinned past a rotation before it saw it still hands it on, because members pin the roots before.
fn led_to(root: &OrgRoot, held: &[OrgRootStatement], statement: &OrgRootStatement) -> bool {
    let Some(generation) = leads_to(statement) else {
        return false;
    };
    let of = |generation| {
        held.iter()
            .filter(move |held| leads_to(held) == Some(generation))
    };
    if of(generation).count() >= ALTERNATIVES {
        return false;
    }
    // The roots that lead to the one in force, one generation back at a time. Each generation keeps
    // few rotations, so there are few roots.
    let mut roots = vec![root.clone()];
    let mut at = root.generation();
    while at > generation && !roots.is_empty() {
        let mut before: Vec<OrgRoot> = Vec::new();
        for last in of(at) {
            let OrgRootStatement::Rotation { rotation } = last else {
                continue;
            };
            if let Some(root) = roots.iter().find(|root| root.ends_here(last))
                && before
                    .iter()
                    .all(|known| known.key() != rotation.rotation.old_root)
            {
                before.push(root.before(rotation));
            }
        }
        roots = before;
        at -= 1;
    }
    roots.iter().any(|root| root.ends_here(statement))
}

async fn statements<P, J>(shared: &Shared<P, J>, org: OrgId) -> BrokerResult<Vec<OrgRootStatement>>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    Ok(shared
        .journals
        .authority_state(Scope::Org(org), key(org))
        .await?
        .map(|bytes| decode(&bytes))
        .transpose()?
        .unwrap_or_default())
}

/// Root-certified extensions carried in session proofs (§4.1). They do not
/// change the root and must never enter the succession sent to clients.
#[derive(serde::Serialize, serde::Deserialize)]
pub(crate) struct Renewal {
    pub(crate) renewal: IdentityAuthorityKeyCertificate,
}

pub(crate) fn renewal_key(org: OrgId) -> DedupKey {
    crate::wire::state_key("authority-renewals", org.as_bytes())
}

pub(crate) async fn record_renewal<P, J>(
    shared: &Shared<P, J>,
    renewal: IdentityAuthorityKeyCertificate,
) -> BrokerResult<()>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let org = renewal.org;
    let scope = Scope::Org(org);
    let lock = shared.scope_lock(scope);
    let _serial = lock.lock().await;
    let lease = scope_lease(shared, scope).await?;
    let current = trust(shared, org).await?;
    let (root, authorities) = current.current()?;
    if renewal.verify(root, shared.now()).is_err()
        || !authorities.iter().any(|held| held.key == renewal.key)
        || authorities
            .iter()
            .any(|held| held.key == renewal.key && !renewal.renews(held))
    {
        return Ok(());
    }
    let body = crate::wire::encode(&Renewal { renewal })?;
    let id = crate::wire::state_key("authority-renewal", &body);
    shared
        .journals
        .commit_authority_body(lease, scope, id, body, |_| Box::pin(async { Ok(()) }))
        .await?;
    note!(
        Info,
        Step::Broker,
        "recorded a root-signed extension for a pinned online authority",
        org
    );
    Ok(())
}

/// The live trust in `org`; `not-admitted` where the operator pinned none.
pub(crate) async fn trust<P, J>(shared: &Shared<P, J>, org: OrgId) -> BrokerResult<OrgTrust>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let anchor = shared
        .anchor(org)
        .cloned()
        .ok_or_else(|| BrokerError::refused(Outcome::NotAdmitted))?;
    let statements = statements(shared, org).await?;
    let renewals = shared
        .journals
        .authority_state(Scope::Org(org), renewal_key(org))
        .await?
        .map(|bytes| decode::<Vec<IdentityAuthorityKeyCertificate>>(&bytes))
        .transpose()?
        .unwrap_or_default();
    crate::space::run_compute(shared, move || {
        let mut trust = OrgTrust::rebuilt(&anchor, &statements)?;
        trust.renew(renewals.clone());
        Ok(trust)
    })
    .await
}

/// Rebuild the trust in every pinned org before anybody is served, so that a server which cannot
/// says why and does not start.
pub(crate) async fn check<P, J>(shared: &Shared<P, J>) -> BrokerResult<()>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    // Without its journals the broker admits nobody on this trust, and says so itself.
    if shared.journals.mode() != crate::ServingMode::Serving {
        return Ok(());
    }
    for anchor in &shared.trust {
        trust(shared, anchor.org).await.map_err(|error| {
            BrokerError::Config(format!("the root of organization {}: {error}", anchor.org))
        })?;
    }
    Ok(())
}

/// Take a rotation or compromise of a pinned org's root.
pub(crate) async fn submit<P, J>(
    shared: &Arc<Shared<P, J>>,
    submit: OrgRootSubmit,
) -> BrokerResult<AuthorityAck>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    shared.journals.require_not_fail_closed()?;
    let org = submit.statement.org();
    let scope = Scope::Org(org);
    let lock = shared.scope_lock(scope);
    let _serial = lock.lock().await;
    let live = trust(shared, org).await?;
    let held = statements(shared, org).await?;
    if held
        .iter()
        .any(|held| says_the_same(held, &submit.statement))
    {
        return Ok(AuthorityAck {
            position: shared.journals.authority.head(scope).await?.position,
            deduplicated: true,
        });
    }
    let statement = submit.statement.clone();
    let now = shared.now();
    let kept = held.clone();
    let changes = move || {
        let known = led_to(&live.root, &kept, &statement);
        Ok(known || live.clone().apply(&statement, now)?)
    };
    if !crate::space::run_compute(shared, changes).await? {
        note!(
            Warn,
            Step::Broker,
            "root statement does not extend the authenticated succession",
            org,
            outcome = Outcome::CasConflict
        );
        // The root is past it already.
        return Err(BrokerError::refused(Outcome::CasConflict));
    }
    let event = AuthorityEvent::OrgRoot {
        org,
        statement: rtk_codec::to_vec(&submit.statement)?,
    };
    let lease = scope_lease(shared, scope).await?;
    let outcome = shared
        .journals
        .commit_authority_data(
            lease,
            &event,
            event.dedup_key()?,
            Default::default(),
            // Another node of this deployment may have committed since the check above: the
            // statement must follow exactly what it was checked against.
            move |tx| {
                Box::pin(async move {
                    let current: Vec<OrgRootStatement> = stored(tx, org).await?;
                    if current == held {
                        Ok(())
                    } else {
                        Err(StoreError::Refused(Outcome::CasConflict))
                    }
                })
            },
        )
        .await?;
    if let Some(federation) = &shared.federation {
        federation.judge_unproven();
    }
    note!(
        Info,
        Step::Broker,
        "committed verified organization root statement",
        org
    );
    Ok(ack(&outcome))
}

/// Whether two statements say the same, whoever signed either: a rotation is what it changes, not
/// which of its signers' signatures came along.
fn says_the_same(held: &OrgRootStatement, new: &OrgRootStatement) -> bool {
    match (held, new) {
        (
            OrgRootStatement::Rotation { rotation: held },
            OrgRootStatement::Rotation { rotation },
        ) => held.rotation == rotation.rotation,
        _ => held == new,
    }
}

async fn stored<T: ApplyTxn>(tx: &mut T, org: OrgId) -> Result<Vec<OrgRootStatement>, StoreError> {
    tx.get(key(org))
        .await?
        .map(|bytes| decode(&bytes).map_err(|e| StoreError::Invalid(e.to_string())))
        .transpose()
        .map(Option::unwrap_or_default)
}

/// Apply a committed statement. Rotations are kept in the order they happened, so that whoever
/// reads them can follow one after another. A declaration takes the place of the one about the same
/// root, which it dates earlier.
pub(crate) async fn apply<T: ApplyTxn>(
    tx: &mut T,
    org: OrgId,
    statement: &[u8],
) -> Result<(), StoreError> {
    let invalid = |e: rtk_codec::Error| StoreError::Invalid(e.to_string());
    let mut kept = stored(tx, org).await?;
    let statement: OrgRootStatement = rtk_codec::from_slice(statement).map_err(invalid)?;
    if let OrgRootStatement::Compromise(declared) = &statement {
        kept.retain(|held| {
            !matches!(held, OrgRootStatement::Compromise(held)
                if held.statement.root == declared.statement.root)
        });
    }
    let later = |held: &OrgRootStatement| match (leads_to(held), leads_to(&statement)) {
        (Some(held), Some(new)) => held > new,
        _ => false,
    };
    let at = kept.iter().position(later).unwrap_or(kept.len());
    kept.insert(at, statement);
    tx.put(key(org), rtk_codec::to_vec(&kept).map_err(invalid)?)
        .await
}

/// Every statement held for a pinned org, oldest first, each of which proves itself, and the root
/// this broker stands on.
pub(crate) async fn read<P, J>(shared: &Shared<P, J>, org: OrgId) -> BrokerResult<OrgRoots>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let trust = trust(shared, org).await?;
    Ok(OrgRoots {
        statements: statements(shared, org).await?,
        root: trust.root.key(),
        generation: trust.root.generation(),
        compromised: trust.compromised.is_some(),
    })
}
