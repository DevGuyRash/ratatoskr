//! The live roots of the orgs this broker serves (PRD §18.6, §4.1).
//!
//! The operator pins each org's root, its generation and its signers in a [`TrustAnchor`]. A
//! rotation signed by that root and the threshold of those signers, or a compromise the root
//! itself declares, reaches the broker as an [`OrgRootStatement`] over any authenticated session.
//! It proves itself against the pinned root, is an authority event of the org's scope, and is
//! handed to every device that asks, so a member that shares no space with whoever published it
//! still learns of it. From its commit on, every credential, certificate and authority signature
//! is checked under the live root.
//!
//! While a root is compromised, whoever holds it can certify an authority of its own, so nothing
//! new is accepted in the org's name: a principal already in this broker's transparency log keeps
//! its sessions, and everyone else is `policy-input-stale`. Only a new anchor, pinned out of band,
//! ends that.

use crate::authority::{ack, scope_lease};
use crate::context::Shared;
use crate::error::{BrokerError, BrokerResult};
use crate::wire::{AuthorityAck, OrgRootSubmit, OrgRoots, TrustAnchor, decode};
use rtk_identity::{IdentityAuthorityKeyCertificate, OrgRoot, OrgRootStatement};
use rtk_proto::{AuthorityEvent, DedupKey, Scope};
use rtk_store::{ApplyTxn, JournalApplier, JournalStore, PrimaryStore, StoreError};
use rtk_types::{OrgId, Outcome, Timestamp};
use std::sync::Arc;

/// How many statements a broker keeps for an org. A client that is further behind has to be
/// pinned again.
const KEPT: usize = 32;

pub(crate) fn key(org: OrgId) -> DedupKey {
    crate::wire::state_key("org-root", org.as_bytes())
}

/// A pinned org as its statements left it.
#[derive(Clone)]
pub(crate) struct OrgTrust {
    root: OrgRoot,
    authorities: Vec<IdentityAuthorityKeyCertificate>,
    compromised: bool,
}

impl OrgTrust {
    /// The anchor alone, before any statement.
    fn pinned(anchor: &TrustAnchor) -> BrokerResult<Self> {
        Ok(Self {
            root: anchor
                .org_root()
                .map_err(|_| BrokerError::refused(Outcome::NotAdmitted))?,
            authorities: anchor.authorities.clone(),
            compromised: false,
        })
    }

    /// Whether `statement` changed the root. One about a root this anchor does not lead to, as
    /// after the operator pinned another, is refused.
    fn apply(&mut self, statement: &OrgRootStatement, now: Timestamp) -> BrokerResult<bool> {
        let mut root = self.root.clone();
        let refused = |_| BrokerError::refused(Outcome::PolicyDenied);
        match statement {
            // Kept beside the root, so what was accepted before it can still be checked.
            OrgRootStatement::Compromise(_) => {
                root.apply(statement, now).map_err(refused)?;
                Ok(!std::mem::replace(&mut self.compromised, true))
            }
            OrgRootStatement::Rotation { .. } => {
                if self.compromised || !root.apply(statement, now).map_err(refused)? {
                    return if self.compromised {
                        Err(BrokerError::refused(Outcome::PolicyInputStale))
                    } else {
                        Ok(false)
                    };
                }
                self.authorities = root.authorities().cloned().collect();
                self.root = root;
                Ok(true)
            }
        }
    }

    /// Add the certificates of `renewals` that renew one in force and that the root in force
    /// signed (§4.1): what a replaced root had renewed counts no more, and a compromised one
    /// extends nothing.
    fn renew(&mut self, renewals: Vec<IdentityAuthorityKeyCertificate>) {
        if self.compromised {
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

    /// The org's online keys, as certified now.
    pub(crate) fn authorities(&self) -> &[IdentityAuthorityKeyCertificate] {
        &self.authorities
    }

    /// The root and online keys anything new is checked under.
    pub(crate) fn current(&self) -> BrokerResult<(&OrgRoot, &[IdentityAuthorityKeyCertificate])> {
        if self.compromised {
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
    let renewals = shared.renewals(org);
    let now = shared.now();
    crate::space::run_compute(shared, move || {
        let mut trust = OrgTrust::pinned(&anchor)?;
        for statement in &statements {
            // One of a root the operator has since pinned past, or over, no longer applies.
            let _ = trust.apply(statement, now);
        }
        trust.renew(renewals.clone());
        Ok(trust)
    })
    .await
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
    if held.contains(&submit.statement) {
        return Ok(AuthorityAck {
            position: shared.journals.authority.head(scope).await?.position,
            deduplicated: true,
        });
    }
    let statement = submit.statement.clone();
    let now = shared.now();
    // A broker pinned to the new root before it saw the rotation still hands it on: the members
    // pin the root before.
    let changes = move || {
        let known = live.root.ends_here(&statement);
        Ok(known || live.clone().apply(&statement, now)?)
    };
    if !crate::space::run_compute(shared, changes).await? {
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
    Ok(ack(&outcome))
}

async fn stored<T: ApplyTxn>(tx: &mut T, org: OrgId) -> Result<Vec<OrgRootStatement>, StoreError> {
    tx.get(key(org))
        .await?
        .map(|bytes| decode(&bytes).map_err(|e| StoreError::Invalid(e.to_string())))
        .transpose()
        .map(Option::unwrap_or_default)
}

/// Apply a committed statement.
pub(crate) async fn apply<T: ApplyTxn>(
    tx: &mut T,
    org: OrgId,
    statement: &[u8],
) -> Result<(), StoreError> {
    let invalid = |e: rtk_codec::Error| StoreError::Invalid(e.to_string());
    let mut kept = stored(tx, org).await?;
    kept.push(rtk_codec::from_slice(statement).map_err(invalid)?);
    let excess = kept.len().saturating_sub(KEPT);
    kept.drain(..excess);
    tx.put(key(org), rtk_codec::to_vec(&kept).map_err(invalid)?)
        .await
}

/// Every statement held for a pinned org, oldest first. All of it proves itself.
pub(crate) async fn read<P, J>(shared: &Shared<P, J>, org: OrgId) -> BrokerResult<OrgRoots>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    shared
        .anchor(org)
        .ok_or_else(|| BrokerError::refused(Outcome::NotAdmitted))?;
    Ok(OrgRoots {
        statements: statements(shared, org).await?,
    })
}
