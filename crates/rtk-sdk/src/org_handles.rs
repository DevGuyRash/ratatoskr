//! The handles of an org whose identity authority is this endpoint's daemon, and the exact-match
//! lookup of any handle in the key-transparency log (PRD §13.9, §25 F4).
//!
//! The rules of a namespace are [`rtk_identity::HandleNamespace`]'s: a name is given once, a
//! confusable one never, and a retired one stays retired. This module keeps what was given, in
//! order, and replays it through them. The log carries the binding to everybody else.

use rtk_identity::{HandleNamespace, RenameInitiator, normalize_handle};
use rtk_types::{Outcome, PrincipalId};
use serde::{Deserialize, Serialize};

use crate::store::kind;
use crate::{Endpoint, KtSource, Result, SdkError};

const GIVEN: &[u8] = b"org-handles";

/// One change of the namespace.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Given {
    principal: PrincipalId,
    handle: String,
    /// The principal's handle until then, which nobody gets again.
    instead_of: Option<String>,
}

impl Endpoint {
    /// At the org's identity authority: give `principal` the name `raw`, instead of `from` when it
    /// had that. Returns the normalized handle. Repeating a change that was made succeeds, so that
    /// its publication can be repeated.
    pub async fn give_handle(
        &self,
        principal: PrincipalId,
        raw: String,
        from: Option<String>,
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
                instead_of: from.as_deref().map(normalized).transpose()?,
            };
            if given.contains(&change) {
                return Ok(change.handle);
            }
            // One name at a time: another one replaces it.
            let holds = given.iter().any(|held| {
                held.principal == principal
                    && namespace.resolve(&held.handle, ctx.now)
                        == rtk_identity::HandleResolution::Principal(principal)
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

    /// The principal the log binds to exactly `raw`, read through `source` and verified against
    /// the pinned log and witnesses. The name's domain has to be the one its org's root signed, so
    /// nobody is found under another org's name.
    pub async fn resolve_handle(&self, source: &KtSource, raw: &str) -> Result<PrincipalId> {
        let handle = normalize_handle(raw)?;
        let identifier = rtk_kt::LookupIdentifier::Handle(handle.as_str());
        let proof =
            crate::transparency::fetch_identified(&source.network, &source.broker, &identifier)
                .await?;
        self.run(move |ctx| {
            let trust = &ctx.inner.trust.kt;
            let freshness = rtk_kt::evaluate_freshness(
                &proof.checkpoint,
                None,
                &[],
                &trust.witnesses,
                ctx.now,
                rtk_types::defaults::KT_MAX_STALENESS,
                &trust.origin,
                &trust.log_key,
            )?;
            if freshness.require_fresh(ctx.now)?.head() != &proof.lookup.head
                || proof.lookup.identifier != identifier
            {
                return Err(Outcome::PolicyInputStale.into());
            }
            let entry = rtk_kt::verify_lookup(&proof.lookup, trust.vrf)?;
            for credential in &entry.credentials {
                if credential.principal_id == entry.principal
                    && crate::trust::root(ctx, credential.org)?.namespace()
                        == Some(handle.org.as_str())
                {
                    return Ok(entry.principal);
                }
            }
            Err(Outcome::PolicyDenied.into())
        })
        .await
    }
}

fn apply(namespace: &mut HandleNamespace<'_>, change: &Given) -> Result<()> {
    match &change.instead_of {
        None => {
            namespace.issue(&change.handle, change.principal)?;
        }
        Some(old) => {
            namespace.rename(
                old,
                &change.handle,
                change.principal,
                RenameInitiator::Organization,
            )?;
        }
    }
    Ok(())
}
