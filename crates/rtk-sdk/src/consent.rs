//! The recipient's consent at this endpoint (§12.9): one way to evaluate this principal's
//! manifest (and its operator's F3 policy for an agent) for an action by a sender in a space,
//! with the facts the endpoint holds about both. Consent only narrows: it never adds a right.

use rtk_policy::ConsentResult;
use rtk_proto::{ConsentAction, ConsentManifest, Signed};
use rtk_types::{Outcome, PrincipalId, SpaceId, ThreadId};
use serde::{Deserialize, Serialize};

use crate::endpoint::Ctx;
use crate::error::{NotifyRefused, Result, SdkError};
use crate::facts;
use crate::space::SpaceRecord;
use crate::store::kind;

pub(crate) const PUBLISHED_CONTROL: &str = "rtk-sdk.contact-consent";
pub(crate) const PUBLISHED: &str = "published-contact-consent";
/// The actions a space projection speaks about: how its members reach the publisher (§12.9).
const PUBLISHED_ACTIONS: [ConsentAction; 5] = [
    ConsentAction::Contact,
    ConsentAction::Dispatch,
    ConsentAction::Wake,
    ConsentAction::Mention,
    ConsentAction::ReplyNotification,
];

fn concerns(scope: rtk_proto::ConsentScope, space: SpaceId) -> bool {
    match scope {
        rtk_proto::ConsentScope::Global => true,
        rtk_proto::ConsentScope::Space(named) | rtk_proto::ConsentScope::Thread(named, _) => {
            named == space
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct ContactProjection {
    principal: PrincipalId,
    version: u64,
    manifest: Option<ConsentManifest>,
    policy: Option<rtk_policy::AgentConsentPolicy>,
}

pub(crate) fn check_notify(
    ctx: &mut Ctx<'_>,
    record: &SpaceRecord,
    platform: String,
) -> Result<()> {
    crate::withdrawal::require_named(ctx.tx, "bridge.notify.fixed")?;
    if !record.policy.policy.notify_allowed {
        return Err(SdkError::NotifyRefused(NotifyRefused::Space));
    }
    if !record.policy.holds_at(ctx.principal()?, "read", ctx.now) {
        return Err(SdkError::NotifyRefused(NotifyRefused::Unreadable));
    }
    let mut world = world(ctx, record, ctx.principal()?, None)?;
    world.notify_allowed = record.policy.policy.notify_allowed;
    let accepted = evaluate(ctx, ConsentAction::SpacePosture, &world)?.is_allow();
    world.destination = Some(platform.clone());
    if !evaluate(ctx, ConsentAction::SpacePosture, &world)?.is_allow() {
        let agent = ctx.identity()?.credential.statement.kind == rtk_proto::PrincipalKind::Agent;
        return Err(SdkError::NotifyRefused(match (accepted, agent) {
            (false, _) => NotifyRefused::Posture,
            (true, true) => NotifyRefused::AgentDestination(platform),
            (true, false) => NotifyRefused::Destination(platform),
        }));
    }
    Ok(())
}

impl crate::Endpoint {
    /// Evaluate the recipient's cached read authority and space-posture consent. The daemon
    /// completes the authority check against its live authenticated sequencer before publication.
    pub async fn check_notify_registration(&self, space: SpaceId, platform: String) -> Result<()> {
        self.run(move |ctx| {
            let record = crate::space::load(ctx.tx, space)?;
            check_notify(ctx, &record, platform)
        })
        .await
    }
    /// Deliberately publish into `space` the caller's rules about reaching it there, and its
    /// contact policy, replacing what it published before. Rules of any other action, and rules
    /// that name another space or block a principal, remain local (§12.9).
    pub async fn publish_contact_consent(&self, space: SpaceId) -> Result<crate::OutboxId> {
        self.run_changed(move |ctx| {
            let record = crate::space::load(ctx.tx, space)?;
            crate::withdrawal::require_named(ctx.tx, "consent.manifest")?;
            let (mut manifest, mut policy) = crate::ops::consent_config(ctx.tx)?;
            if let Some(policy) = &mut policy {
                policy.initial_direct_introductions = false;
                policy.contained_secret_principals.clear();
                policy.approved_destinations.clear();
            }
            if let Some(manifest) = &mut manifest {
                manifest.rules.retain(|rule| {
                    PUBLISHED_ACTIONS.contains(&rule.action())
                        && concerns(rule.scope(), space)
                        && !crate::blocks::is_block(rule)
                });
            }
            let principal = ctx.principal()?;
            let key = rtk_codec::to_vec(&(space, principal))?;
            let previous: Option<ContactProjection> = ctx.tx.get(PUBLISHED, &key)?;
            let projection = ContactProjection {
                principal,
                version: previous
                    .map_or(0, |old| old.version)
                    .checked_add(1)
                    .ok_or(SdkError::Outcome(Outcome::PolicyDenied))?,
                manifest,
                policy,
            };
            crate::outbox::queue(
                ctx,
                crate::Compose::new(
                    space,
                    record.main_thread,
                    rtk_proto::Payload::Control(rtk_proto::ControlPayload::Domain {
                        name: PUBLISHED_CONTROL.into(),
                        body: rtk_codec::to_vec(&projection)?,
                    }),
                ),
            )
        })
        .await
    }
    /// Return this endpoint's published consent manifest as a device-signed public artifact.
    /// Private local policy is never returned for another principal.
    pub async fn consent_manifest(
        &self,
        principal: PrincipalId,
    ) -> Result<Option<Signed<ConsentManifest>>> {
        self.run(move |ctx| {
            if principal != ctx.principal()? {
                return Err(SdkError::Outcome(rtk_types::Outcome::NotVisible));
            }
            crate::withdrawal::require_named(ctx.tx, "consent.manifest")?;
            let Some(manifest) = ctx
                .tx
                .get::<ConsentManifest>(kind::SINGLETON, b"consent-manifest")?
            else {
                return Ok(None);
            };
            Ok(Some(Signed::sign(manifest, ctx.inner.keys().signing())?))
        })
        .await
    }

    /// Every standing allowance of this principal's consent manifest, with the flags of
    /// `rtk consent ls` (§12.9). The private manifest is its owner's to read.
    pub async fn standing_allowances(
        &self,
    ) -> Result<Vec<rtk_explain::consent::StandingAllowance>> {
        self.run(|ctx| {
            if !usable(ctx)? {
                return Ok(Vec::new());
            }
            let Some(manifest) = crate::ops::consent_config(ctx.tx)?.0 else {
                return Ok(Vec::new());
            };
            let mut replaced = crate::identity_bindings::replaced_manifests(ctx)?;
            replaced.retain(|previous| previous.version < manifest.version);
            rtk_explain::consent::list(&manifest, &replaced, ctx.now)
                .map_err(|error| SdkError::Outcome(error.0))
        })
        .await
    }
}

pub(crate) fn apply_published(
    ctx: &Ctx<'_>,
    space: SpaceId,
    sender: PrincipalId,
    bytes: &[u8],
) -> Result<()> {
    let projection: ContactProjection = rtk_codec::from_slice(bytes)?;
    if projection.principal != sender
        || projection.manifest.as_ref().is_some_and(|manifest| {
            manifest.principal != sender
                || manifest.rules.iter().any(|rule| {
                    !PUBLISHED_ACTIONS.contains(&rule.action()) || !concerns(rule.scope(), space)
                })
        })
    {
        return Err(Outcome::PolicyDenied.into());
    }
    let key = rtk_codec::to_vec(&(space, sender))?;
    if let Some(old) = ctx.tx.get::<ContactProjection>(PUBLISHED, &key)?
        && old.version >= projection.version
    {
        return Err(Outcome::PolicyInputStale.into());
    }
    ctx.tx.put(PUBLISHED, &key, &projection)
}

pub(crate) fn published(
    ctx: &Ctx<'_>,
    space: SpaceId,
    principal: PrincipalId,
    action: ConsentAction,
    world: &rtk_policy::ConsentWorld,
) -> Result<ConsentResult> {
    let projection: Option<ContactProjection> = ctx
        .tx
        .get(PUBLISHED, &rtk_codec::to_vec(&(space, principal))?)?;
    let facts = facts::load(ctx.tx, principal)?.ok_or(SdkError::Outcome(Outcome::NotVisible))?;
    let mut world = world.clone();
    world.sender_roles = roles_for(
        ctx,
        ctx.principal()?,
        projection.as_ref().and_then(|p| p.manifest.as_ref()),
    )?;
    let decision = rtk_policy::evaluate_published_consent(
        ctx.now,
        projection
            .as_ref()
            .map(|projection| rtk_policy::PublishedConsent::new(projection.manifest.as_ref())),
        action,
        &world,
        facts.credential.statement.kind,
        projection
            .as_ref()
            .and_then(|projection| projection.policy.as_ref()),
    );
    // The introduction gate must still honor a published refusal.
    if decision.is_allow() && !usable(ctx)? {
        return Ok(ConsentResult::Unknown);
    }
    Ok(decision)
}

pub(crate) fn published_rules(
    ctx: &Ctx<'_>,
    space: SpaceId,
    principal: PrincipalId,
) -> Result<Option<rtk_explain::consent::PublishedRules>> {
    if !usable(ctx)? {
        return Ok(None);
    }
    Ok(ctx
        .tx
        .get::<ContactProjection>(PUBLISHED, &rtk_codec::to_vec(&(space, principal))?)?
        .map(|projection| {
            rtk_explain::consent::PublishedRules::new(projection.manifest, projection.policy)
        }))
}

/// The world a consent rule is matched against for `sender` acting in `record`'s space.
pub(crate) fn world(
    ctx: &Ctx<'_>,
    record: &SpaceRecord,
    sender: PrincipalId,
    thread: Option<ThreadId>,
) -> Result<rtk_policy::ConsentWorld> {
    let credential = facts::load(ctx.tx, sender)?.map(|f| f.credential.statement);
    Ok(rtk_policy::ConsentWorld {
        sender: Some(sender),
        sender_roles: named_roles(ctx, sender)?,
        sender_org: credential.as_ref().map(|c| c.org),
        sender_kind: credential.as_ref().map(|c| c.kind),
        space: Some(record.space),
        thread,
        shared_space: true,
        sender_rights: record.policy.rights_at(sender, ctx.now),
        space_confidentiality: Some(record.policy.policy.confidentiality),
        ..Default::default()
    })
}

/// The roles that this principal's own rules name and `sender` holds.
pub(crate) fn named_roles(
    ctx: &Ctx<'_>,
    sender: PrincipalId,
) -> Result<std::collections::BTreeSet<(SpaceId, String)>> {
    roles_for(ctx, sender, crate::ops::consent_config(ctx.tx)?.0.as_ref())
}

/// Resolve the subjects of the rules being evaluated, including roles named only by the recipient.
pub(crate) fn roles_for(
    ctx: &Ctx<'_>,
    sender: PrincipalId,
    manifest: Option<&ConsentManifest>,
) -> Result<std::collections::BTreeSet<(SpaceId, String)>> {
    let Some(manifest) = manifest else {
        return Ok(Default::default());
    };
    roles_in(ctx, sender, manifest)
}

fn roles_in(
    ctx: &Ctx<'_>,
    sender: PrincipalId,
    manifest: &ConsentManifest,
) -> Result<std::collections::BTreeSet<(SpaceId, String)>> {
    let mut held = std::collections::BTreeSet::new();
    for rule in &manifest.rules {
        if let rtk_proto::ConsentSubject::Role { space, role } = rule.subject()
            && let Some(record) = crate::space::find(ctx.tx, *space)?
            && crate::governance::current_role(ctx, &record, role)?
                .is_some_and(|role| role.holders.contains(&sender))
        {
            held.insert((*space, role.clone()));
        }
    }
    Ok(held)
}

/// Evaluate `action` by `sender` in `record`'s space under this principal's consent.
pub(crate) fn decide(
    ctx: &Ctx<'_>,
    action: ConsentAction,
    record: &SpaceRecord,
    sender: PrincipalId,
    thread: Option<ThreadId>,
) -> Result<ConsentResult> {
    let world = world(ctx, record, sender, thread)?;
    evaluate(ctx, action, &world)
}

/// Evaluate `action` in `world` under this principal's consent.
pub(crate) fn evaluate(
    ctx: &Ctx<'_>,
    action: ConsentAction,
    world: &rtk_policy::ConsentWorld,
) -> Result<ConsentResult> {
    // A new member is evidence for our own send posture, not a grantee.
    // Derivative publication checks the author's restrictions here. The
    // permission granted to other members is checked on the projection.
    let own = action == ConsentAction::SpacePosture
        || action == ConsentAction::Derivatives && world.sender == Some(ctx.principal()?);
    for_decision(ctx)?.evaluate(ctx, action, world, own)
}

pub(crate) fn usable(ctx: &Ctx<'_>) -> Result<bool> {
    match crate::withdrawal::require_named(ctx.tx, "consent.manifest") {
        Ok(()) => Ok(true),
        Err(SdkError::Outcome(Outcome::CapabilityWithdrawn { .. })) => Ok(false),
        Err(error) => Err(error),
    }
}

/// Only decisions use this filtered copy. Storage, review and replication need the original
/// version, including all its rules, for signatures and for comparison with the next version.
#[derive(Serialize, Deserialize)]
pub(crate) struct DecisionRules {
    pub manifest: Option<ConsentManifest>,
    pub policy: Option<rtk_policy::AgentConsentPolicy>,
    pub withdrawn: bool,
}

pub(crate) fn for_decision(ctx: &Ctx<'_>) -> Result<DecisionRules> {
    let (mut manifest, policy) = crate::ops::consent_config(ctx.tx)?;
    let withdrawn = !usable(ctx)?;
    if withdrawn && let Some(held) = &mut manifest {
        // Posture governs our own sends and destinations. A lapsed allowance
        // with a ceiling still asks (§12.9).
        held.rules.retain(|rule| {
            rule.action() == ConsentAction::SpacePosture
                || rule.decision() != rtk_proto::ConsentDecision::Allow
                || rule.ceiling().is_some() && !rtk_policy::consent_rule_live(rule, ctx.now)
        });
    }
    crate::blocks::restrict_recovery(ctx, &mut manifest)?;
    Ok(DecisionRules {
        manifest,
        policy,
        withdrawn,
    })
}

// A marker discloses no rule or version, even to the other members. Only
// this device can associate its outbox ID with the private previous rules.
pub(crate) const BOUNDARY_CONTROL: &str = "rtk-sdk.consent-boundary";
const CHANGE: &str = "consent-change";
const CARRIER: &str = "consent-carrier";
const RETRY: &str = "consent-retry";
const BEFORE: &str = "consent-before-sequence";
const WAITING: &str = "consent-before-publication";

pub(crate) fn changing(ctx: &Ctx<'_>) -> Result<()> {
    if ctx.consent_before.borrow().is_none() {
        ctx.consent_before.replace(Some(for_decision(ctx)?));
    }
    Ok(())
}

pub(crate) fn sequence_change(ctx: &mut Ctx<'_>) -> Result<()> {
    let Some(before) = ctx.consent_before.take() else {
        return Ok(());
    };
    let after = for_decision(ctx)?;
    // Include replacements, resets, rollbacks and denials learned from another device.
    // Only a new restriction is a publication. A release needs its own signature.
    if let Some(manifest) = &after.manifest
        && before.manifest.as_ref() != Some(manifest)
    {
        crate::governance::publish_narrowing(ctx, before.manifest.as_ref(), manifest)?;
    }
    let relevant = |rules: &DecisionRules| {
        rules
            .manifest
            .iter()
            .flat_map(|m| &m.rules)
            .filter(|r| {
                matches!(
                    r.action(),
                    ConsentAction::Dispatch
                        | ConsentAction::Secrets
                        | ConsentAction::Wake
                        | ConsentAction::Mention
                        | ConsentAction::ReplyNotification
                        | ConsentAction::Observation
                )
            })
            .cloned()
            .collect::<Vec<_>>()
    };
    if relevant(&before) == relevant(&after) && before.policy == after.policy {
        return Ok(());
    }
    for record in crate::space::all(ctx.tx)?
        .into_iter()
        .filter(SpaceRecord::is_operational)
    {
        let space = record.space.as_bytes();
        let change = ctx
            .tx
            .get::<u64>(CHANGE, space)?
            .unwrap_or(0)
            .checked_add(1)
            .ok_or(SdkError::Outcome(Outcome::PolicyDenied))?;
        ctx.tx.put(CHANGE, space, &change)?;
        ctx.tx.put(
            WAITING,
            &crate::outbox::entry_key(record.space, change),
            &before,
        )?;
        queue_marker(ctx, &record, change)?;
    }
    Ok(())
}

// No refusal of this empty control may roll back the user's local restriction.
fn queue_marker(ctx: &mut Ctx<'_>, record: &SpaceRecord, change: u64) -> Result<()> {
    let space = record.space.as_bytes();
    ctx.tx.raw().execute_batch("SAVEPOINT consent_marker")?;
    let queued = crate::outbox::queue(
        ctx,
        crate::Compose::new(
            record.space,
            record.main_thread,
            rtk_proto::Payload::Control(rtk_proto::ControlPayload::Domain {
                name: BOUNDARY_CONTROL.into(),
                body: Vec::new(),
            }),
        ),
    );
    match crate::receive::verdict(queued)? {
        Ok(id) => {
            ctx.tx.raw().execute_batch("RELEASE consent_marker")?;
            ctx.tx.put(CARRIER, &id.0, &change)?;
            ctx.tx.delete(RETRY, space)
        }
        Err(_) => {
            ctx.tx
                .raw()
                .execute_batch("ROLLBACK TO consent_marker; RELEASE consent_marker")?;
            ctx.tx.put(
                RETRY,
                space,
                &ctx.now.saturating_add(rtk_types::DurationMs::from_mins(1)),
            )
        }
    }
}

pub(crate) fn retry_marker(ctx: &mut Ctx<'_>, record: &SpaceRecord) -> Result<()> {
    let space = record.space.as_bytes();
    if record.is_operational()
        && let Some(at) = ctx.tx.get::<rtk_types::Timestamp>(RETRY, space)?
        && at <= ctx.now
        && let Some(change) = ctx.tx.get::<u64>(CHANGE, space)?
    {
        queue_marker(ctx, record, change)?;
    }
    Ok(())
}

/// Only an authenticated acceptance on this device's own outbox advances the cut.
/// A later marker also covers every earlier change whose marker failed.
pub(crate) fn settled(tx: &crate::store::Tx<'_>, entry: &crate::outbox::OutboxEntry) -> Result<()> {
    use crate::outbox::EntryState;
    let Some(change) = tx.get::<u64>(CARRIER, &entry.id.0)? else {
        return Ok(());
    };
    let space = entry.space.as_bytes();
    tx.delete(CARRIER, &entry.id.0)?;
    if let EntryState::Accepted { seq, .. } = entry.state {
        let through = crate::outbox::entry_key(entry.space, change);
        for (key, before) in tx.scan::<DecisionRules>(WAITING, space)? {
            if key > through {
                break;
            }
            let mut bound = crate::store::seq_key(entry.space, seq);
            bound.extend_from_slice(&key[space.len()..]);
            tx.put(BEFORE, &bound, &before)?;
            tx.delete(WAITING, &key)?;
        }
    } else if tx.get::<u64>(CHANGE, space)? == Some(change) {
        let at = if matches!(entry.state, EntryState::Failed(Outcome::NotAdmitted)) {
            entry.created_at
        } else {
            entry
                .created_at
                .saturating_add(rtk_types::DurationMs::from_mins(1))
        };
        tx.put(RETRY, space, &at)?;
    }
    Ok(())
}

/// An outstanding change has no authority yet. For a delayed request, a
/// later loosening must not undo a refusal between its position and now.
pub(crate) fn at_event(
    ctx: &Ctx<'_>,
    message: rtk_types::MessageRef,
    action: ConsentAction,
    world: &rtk_policy::ConsentWorld,
    current: ConsentResult,
) -> Result<ConsentResult> {
    if !current.is_allow() {
        return Ok(current);
    }
    let mut allowed = current;
    let mut check = |before: &DecisionRules| -> Result<bool> {
        // The current manifest need no longer mention a role the old one denied.
        let mut earlier;
        let facts = if let (Some(sender), Some(manifest)) = (world.sender, &before.manifest)
            && manifest
                .rules
                .iter()
                .any(|r| matches!(r.subject(), rtk_proto::ConsentSubject::Role { .. }))
        {
            earlier = world.clone();
            earlier.sender_roles = roles_in(ctx, sender, manifest)?;
            &earlier
        } else {
            world
        };
        match before.evaluate(ctx, action, facts, false)? {
            ConsentResult::Allow { ceiling } => {
                if let ConsentResult::Allow { ceiling: now } = &mut allowed {
                    *now = now.iter().copied().chain(ceiling).min();
                }
                Ok(true)
            }
            refused => {
                allowed = refused;
                Ok(false)
            }
        }
    };
    if let Some(before) = ctx.consent_before.borrow().as_ref()
        && !check(before)?
    {
        return Ok(allowed);
    }
    for (kind, start) in [
        (WAITING, None),
        (
            BEFORE,
            Some(crate::store::seq_key(message.space, message.seq)),
        ),
    ] {
        let mut after = start;
        loop {
            let page = ctx.tx.scan_after::<DecisionRules>(
                kind,
                message.space.as_bytes(),
                after.as_deref(),
                16,
            )?;
            let done = page.len() < 16;
            for (key, before) in page {
                if !check(&before)? {
                    return Ok(allowed);
                }
                after = Some(key);
            }
            if done {
                break;
            }
        }
    }
    Ok(allowed)
}

impl DecisionRules {
    pub fn evaluate(
        &self,
        ctx: &Ctx<'_>,
        action: ConsentAction,
        world: &rtk_policy::ConsentWorld,
        own: bool,
    ) -> Result<ConsentResult> {
        let kind = ctx.identity()?.credential.statement.kind;
        let result = rtk_policy::evaluate_private_consent(
            ctx.now,
            self.manifest.as_ref(),
            action,
            world,
            kind,
            self.policy.as_ref(),
        )
        .after_withdrawal(self.withdrawn, own);
        if let Some(sink) = ctx.inner.consent_trace.get() {
            use rtk_env::TraceSink;
            let input = (
                &self.manifest,
                action,
                world,
                kind,
                &self.policy,
                self.withdrawn,
                own,
            );
            sink.record(rtk_env::TraceRecord::new(
                "runtime.consent.private",
                rtk_codec::to_vec(&input).unwrap_or_default(),
                rtk_codec::to_vec(&result).unwrap_or_default(),
                ctx.now,
            ));
        }
        Ok(result)
    }
}
