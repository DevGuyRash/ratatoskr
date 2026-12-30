//! The handles of an org whose identity authority is this endpoint's daemon (PRD §13.9, §25 F4).
//!
//! The rules of a namespace are [`rtk_identity::HandleNamespace`]'s: a name is given once, a
//! confusable one never, and a retired one stays retired. This module keeps what was given, in
//! order, and replays it through them. The log carries the binding to everybody else.

use rtk_identity::{HandleNamespace, RenameInitiator, normalize_handle};
use rtk_types::{Outcome, PrincipalId};
use serde::{Deserialize, Serialize};

use crate::store::kind;
use crate::{Endpoint, Result, SdkError};

const GIVEN: &[u8] = b"org-handles";

/// One change of the namespace.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Given {
    /// No principal for a private reservation.
    principal: Option<PrincipalId>,
    handle: String,
    /// The principal's handle until then, which nobody gets again.
    instead_of: Option<String>,
    forward_until: Option<rtk_types::Timestamp>,
}

impl Endpoint {
    /// Controller set after the issuing authority has read the member's identity journal.
    pub async fn handle_controllers(
        &self,
        principal: PrincipalId,
    ) -> Result<rtk_proto::ControllerSet> {
        self.run(move |ctx| {
            if principal == ctx.principal()? {
                return crate::governance::current_controller_set(ctx);
            }
            let state = crate::identity_journal::settle_peer(ctx, principal)?;
            state
                .controller_set
                .ok_or(SdkError::Outcome(Outcome::PolicyDenied))
        })
        .await
    }

    /// At the org's identity authority: give `principal` the name `raw`, instead of `from` when it
    /// had that. Returns the normalized handle. Repeating a change that was made succeeds, so that
    /// its publication can be repeated.
    pub async fn give_handle(
        &self,
        principal: PrincipalId,
        raw: String,
        from: Option<(String, Option<rtk_types::Timestamp>)>,
    ) -> Result<String> {
        self.record_handle(Some(principal), raw, from).await
    }

    /// Keep an unused spelling and its skeleton out of circulation. No KT publication.
    pub async fn reserve_handle(&self, raw: String) -> Result<String> {
        self.record_handle(None, raw, None).await
    }

    async fn record_handle(
        &self,
        principal: Option<PrincipalId>,
        raw: String,
        from: Option<(String, Option<rtk_types::Timestamp>)>,
    ) -> Result<String> {
        self.run(move |ctx| {
            let org = ctx.identity()?.credential.statement.org;
            let root = crate::trust::root(ctx, org)?;
            let mut namespace = HandleNamespace::new(
                root.namespace()
                    .ok_or(SdkError::Outcome(Outcome::TargetUnavailable))?,
                &root,
            )?;
            let mut given: Vec<Given> = ctx.tx.get(kind::SINGLETON, GIVEN)?.unwrap_or_default();
            for change in &given {
                apply(&mut namespace, change)?;
            }
            let normalized = |raw: &str| Ok::<_, SdkError>(normalize_handle(raw)?.as_str());
            let change = Given {
                principal,
                handle: normalized(&raw)?,
                instead_of: from.as_ref().map(|(old, _)| normalized(old)).transpose()?,
                forward_until: from.and_then(|(_, until)| until),
            };
            if given.contains(&change) {
                return Ok(change.handle);
            }
            // One name at a time: another one replaces it.
            let holds = principal.is_some_and(|principal| {
                given.iter().any(|held| {
                    held.principal == Some(principal)
                        && namespace.resolve(&held.handle, ctx.now)
                            == rtk_identity::HandleResolution::Principal(principal)
                })
            });
            if holds && change.instead_of.is_none() {
                return Err(Outcome::HandleUnavailable.into());
            }
            apply(&mut namespace, &change)?;
            let handle = change.handle.clone();
            given.push(change);
            ctx.tx.put(kind::SINGLETON, GIVEN, &given)?;
            Ok(handle)
        })
        .await
    }
}

fn apply(namespace: &mut HandleNamespace<'_>, change: &Given) -> Result<()> {
    let Some(principal) = change.principal else {
        namespace.reserve(&change.handle)?;
        return Ok(());
    };
    match &change.instead_of {
        None => {
            namespace.issue(&change.handle, principal)?;
        }
        Some(old) => {
            namespace.rename(
                old,
                &change.handle,
                principal,
                RenameInitiator::Organization,
            )?;
        }
    }
    Ok(())
}
