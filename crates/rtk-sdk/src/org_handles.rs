//! The handles of an org whose identity authority is this endpoint's daemon (PRD §13.9, §25 F4).
//!
//! The rules of a namespace are [`rtk_identity::HandleNamespace`]'s: a name is given once, a
//! confusable one never, and a retired one stays retired. This module keeps what was given, in
//! order, and replays it through them. The log carries the binding to everybody else.

use rtk_codec::present;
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
    #[serde(default, skip_serializing_if = "Option::is_none", with = "present")]
    principal: Option<PrincipalId>,
    handle: String,
    /// The principal's handle until then, which nobody gets again.
    instead_of: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    forward_until: Option<rtk_types::Timestamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    successor: Option<PrincipalId>,
}

impl Endpoint {
    /// The last handle this operator assigned to each principal, including renames.
    pub async fn org_handles(&self) -> Result<std::collections::BTreeMap<PrincipalId, String>> {
        self.run(|ctx| {
            let given: Vec<Given> = ctx.tx.get(kind::SINGLETON, GIVEN)?.unwrap_or_default();
            Ok(given
                .into_iter()
                .filter_map(|change| Some((change.principal?, change.handle)))
                .collect())
        })
        .await
    }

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
        self.record_handle(Some(principal), raw, from, None).await
    }

    /// Keep an unused spelling and its skeleton out of circulation. No KT publication.
    pub async fn reserve_handle(&self, raw: String) -> Result<String> {
        self.record_handle(None, raw, None, None).await
    }

    /// The old issuer permanently retires a name when publishing the authorized forward.
    pub async fn retire_for_successor(
        &self,
        statement: &rtk_identity::SuccessorAttestation,
    ) -> Result<()> {
        self.record_handle(
            Some(statement.from_principal),
            statement.from_handle.clone(),
            Some((statement.from_handle.clone(), statement.forward_until)),
            Some(statement.to_principal),
        )
        .await
        .map(drop)
    }

    async fn record_handle(
        &self,
        principal: Option<PrincipalId>,
        raw: String,
        from: Option<(String, Option<rtk_types::Timestamp>)>,
        successor: Option<PrincipalId>,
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
                successor,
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
        Some(old) if change.successor.is_some() => {
            if namespace.resolve(old, rtk_types::Timestamp::UNIX_EPOCH)
                != rtk_identity::HandleResolution::Principal(principal)
            {
                return Err(Outcome::PolicyDenied.into());
            }
            namespace.retire(old)?;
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

/// A change of name in a space. It grants no rights and changes no membership.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandleChange {
    pub principal: PrincipalId,
    pub from: String,
    pub to: String,
    pub initiator: String,
    pub at: rtk_types::Timestamp,
}

const CHANGES: &str = "member-handle-changes";

/// Keep the authenticated history when the proof arrives. Its checkpoint aging out
/// later does not erase events or make an old name usable for addressing.
pub(crate) fn remember(
    tx: &crate::store::Tx<'_>,
    entry: &rtk_kt::KtEntry,
    namespace: &str,
    now: rtk_types::Timestamp,
) -> Result<()> {
    for attribute in &entry.attributes {
        let rtk_kt::KtAttribute::HandleRename {
            from,
            to,
            at,
            organization_initiated,
        } = attribute
        else {
            continue;
        };
        if *at > now
            || ![from, to].into_iter().all(|name| {
                normalize_handle(name)
                    .is_ok_and(|handle| handle.org == namespace && handle.as_str() == *name)
            })
        {
            continue;
        }
        let key = [entry.principal.as_bytes().as_slice(), from.as_bytes()].concat();
        if !tx.exists(CHANGES, &key)? {
            tx.put(
                CHANGES,
                &key,
                &HandleChange {
                    principal: entry.principal,
                    from: from.clone(),
                    to: to.clone(),
                    at: *at,
                    initiator: if *organization_initiated {
                        format!("renamed by {namespace}")
                    } else {
                        "requested by the principal".to_owned()
                    },
                },
            )?;
        }
    }
    Ok(())
}

/// Read each current member's events once, however many devices they have.
pub(crate) fn changes(
    ctx: &crate::endpoint::Ctx<'_>,
    record: &crate::space::SpaceRecord,
    roster: &[rtk_proto::DeviceCertificate],
) -> Result<Vec<HandleChange>> {
    let mut events: Vec<_> = ctx
        .tx
        .scan::<HandleChange>(LOCAL_EVENTS, record.space.as_bytes())?
        .into_iter()
        .map(|(_, event)| event)
        .collect();
    let members: std::collections::BTreeSet<_> = roster.iter().map(|m| m.principal).collect();
    for principal in members {
        for (_, change) in ctx.tx.scan::<HandleChange>(CHANGES, principal.as_bytes())? {
            if change.at >= record.opened_at {
                events.push(change);
            }
        }
    }
    events.sort_by_key(|change| change.at);
    Ok(events)
}

impl Endpoint {
    /// The home log, selected by the normalized domain, must name both the
    /// principal and its current controller set. Use the principal lookup since
    /// a handle lookup may predate a controller rotation.
    pub async fn successor_identity(
        &self,
        source: &crate::KtSource,
        state: &std::path::Path,
        name: &str,
        principal: PrincipalId,
        allow_retired: bool,
    ) -> Result<SuccessorIdentity> {
        let handle = normalize_handle(name)?;
        let (org, source) = match self.partner_of_domain(handle.org.clone()).await? {
            Some(pair) => pair,
            None => (
                self.identity().await?.credential.statement.org,
                source.clone(),
            ),
        };
        let root = self.org_root(org).await?;
        if root.namespace() != Some(handle.org.as_str()) || root.is_compromised() {
            return Err(Outcome::PolicyDenied.into());
        }
        let fetcher = crate::public_fetch::PublicFetcher::new(
            source.network,
            state.to_owned(),
            self.inner.clock.clone(),
        )?
        .held_to(self.security_bounds().await?);
        let request = crate::kt_lookup_request(principal)?;
        let proof = crate::transparency::public_lookup(&fetcher, &source.broker, request)
            .await?
            .ok_or(SdkError::Outcome(Outcome::TargetUnavailable))?;
        self.run(move |ctx| {
            let log = crate::partner::log_of(ctx.tx, &ctx.inner.trust, org)?;
            if proof.lookup.identifier != rtk_kt::LookupIdentifier::Principal(principal) {
                return Err(Outcome::SignatureInvalid.into());
            }
            let (entry, head) = log.lookup_with_head(ctx, &proof)?;
            let [credential] = entry.credentials.as_slice() else { return Err(Outcome::PolicyDenied.into()) };
            if credential.org != org || credential.expiry <= ctx.now || entry.devices.is_empty()
                || !entry.attributes.iter().any(|a| matches!(a, rtk_kt::KtAttribute::Handle(b)
                    if b.handle == handle.as_str() && b.principal == principal && (allow_retired || b.status == rtk_kt::HandleStatus::Active))) {
                return Err(Outcome::PolicyDenied.into());
            }
            Ok(SuccessorIdentity {
                roles: entry.attributes.iter().filter_map(|a| match a {
                    rtk_kt::KtAttribute::ExternalKeyRole(binding) if binding.role == rtk_proto::BindingRole::Controller.kt_name() => Some(binding.clone()),
                    _ => None,
                }).collect(),
                head,
                credential: rtk_proto::PrincipalCredential {
                handle: Some(handle.as_str()),
                controller_set: entry.controller_set.clone(),
                ..credential.clone()
            }})
        }).await
    }
}

/// Current controller set and role records read together from one verified principal lookup.
pub struct SuccessorIdentity {
    credential: rtk_proto::PrincipalCredential,
    roles: Vec<rtk_kt::ExternalKeyRoleBinding>,
    head: rtk_kt::FreshHead,
}

impl SuccessorIdentity {
    pub fn credential(&self) -> &rtk_proto::PrincipalCredential {
        &self.credential
    }
}

impl Endpoint {
    pub fn successor_complete(
        &self,
        proof: &rtk_identity::SignedSuccessorAttestation,
        from: &SuccessorIdentity,
        to: &SuccessorIdentity,
    ) -> Result<bool> {
        let now = self.now();
        from.head.require_current(now)?;
        to.head.require_current(now)?;
        Ok(proof.complete_at_heads(
            &from.credential,
            &to.credential,
            now,
            |principal, id| {
                let side = if principal == from.credential.principal_id {
                    from
                } else {
                    to
                };
                side.roles.iter().any(|role| {
                    role.key_fingerprint.as_slice() == id.as_bytes()
                        && role.expires_at.is_some()
                        && rtk_kt::verify_role_binding(role, side.head.head().size, now).is_ok()
                })
            },
            Some(self.inner.webauthn()),
        )?)
    }
}

/// Names of installations without a domain have no public home log. A device
/// reports only its own local name in a sealed space message (§25 F4).
pub(crate) const LOCAL_RENAME_CONTROL: &str = "rtk-sdk.local-rename";
const LOCAL_EVENTS: &str = "local-handle-events";

impl Endpoint {
    /// Queue local changes from the journaled issuer exactly once per space here.
    pub async fn share_local_renames(&self, entry: rtk_kt::KtEntry) -> Result<()> {
        self.run_changed(move |ctx| {
            let me = ctx.principal()?;
            if me != entry.principal {
                return Err(Outcome::PolicyDenied.into());
            }
            for attribute in &entry.attributes {
                let rtk_kt::KtAttribute::HandleRename { from, to, at, .. } = attribute else {
                    continue;
                };
                for record in crate::space::all(ctx.tx)? {
                    if !record.is_operational() || record.opened_at > *at {
                        continue;
                    }
                    let key = [
                        record.space.as_bytes().as_slice(),
                        me.as_bytes(),
                        from.as_bytes(),
                    ]
                    .concat();
                    if ctx.tx.exists(LOCAL_EVENTS, &key)? {
                        continue;
                    }
                    let body = rtk_codec::to_vec(&(from, to, at))?;
                    crate::outbox::queue(
                        ctx,
                        crate::Compose::new(
                            record.space,
                            record.main_thread,
                            rtk_proto::Payload::Control(rtk_proto::ControlPayload::Domain {
                                name: LOCAL_RENAME_CONTROL.into(),
                                body: body.clone(),
                            }),
                        ),
                    )?;
                    receive_local(ctx, record.space, me, &body)?;
                }
            }
            Ok(())
        })
        .await
    }
}

pub(crate) fn receive_local(
    ctx: &crate::endpoint::Ctx<'_>,
    space: rtk_types::SpaceId,
    principal: PrincipalId,
    body: &[u8],
) -> Result<()> {
    let (from, to, at): (String, String, rtk_types::Timestamp) = rtk_codec::from_slice(body)?;
    if from == to
        || ![&from, &to].into_iter().all(|raw| {
            normalize_handle(raw)
                .is_ok_and(|name| name.org == "local.invalid" && name.as_str() == *raw)
        })
    {
        return Err(Outcome::Malformed.into());
    }
    let key = [
        space.as_bytes().as_slice(),
        principal.as_bytes(),
        from.as_bytes(),
    ]
    .concat();
    if ctx.tx.exists(LOCAL_EVENTS, &key)? {
        return Ok(());
    }
    ctx.tx.put(
        LOCAL_EVENTS,
        &key,
        &HandleChange {
            principal,
            from,
            to,
            at,
            initiator: "reported by the principal’s local installation".into(),
        },
    )
}
