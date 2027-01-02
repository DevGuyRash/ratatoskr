//! Signed member declarations, sequenced growth holds, and standing paths (PRD §7.5, §3.5).
use crate::{Compose, Endpoint, OutboxId, Result, SdkError, endpoint::Ctx};
use rtk_labels::inventory::{
    Destination, DestinationId, DestinationKind, EgressDeclaration, OrgEgressAttestation,
    OrgEvidence, Placement, SequencedDeclaration,
};
use rtk_proto::{ControlPayload, Payload, Signed};
use rtk_types::{DeviceId, HasOutcome, Outcome, Seq, SpaceId};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
const HOLD: &str = "egress-growth-hold";
/// The declaration this device will join a space with, by space.
const PREPARED: &str = "prepared-join-egress";
/// The room's notice of a link its creator made (§13.5).
pub(crate) const LINK_CREATED_CONTROL: &str = "link-created";
pub(crate) const REATTEST_CONTROL: &str = "rtk-sdk.admission-reattest";
/// A member's human took note of new destinations before it sends on.
pub(crate) const ACKNOWLEDGED_CONTROL: &str = "rtk-sdk.egress-growth-acknowledged";
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressGrowth {
    pub member: rtk_types::PrincipalId,
    pub device: DeviceId,
    pub sequence: Seq,
    pub paths: BTreeSet<String>,
    pub added: BTreeMap<DestinationId, rtk_labels::inventory::Destination>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StandingPath {
    /// A shortener receives click metadata. Keep it separate from plaintext destinations.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shortener: Option<String>,
    pub id: rtk_labels::ledger::ExportedObjectId,
    pub destination: Option<rtk_labels::inventory::Destination>,
    /// Always `None`, and ignored: a join link is part of the space's state
    /// (`docs/notes/join-links.md`). It stays so that paths stored before keep their bytes.
    pub join: Option<rtk_labels::labels::JoinPath>,
    pub expires: rtk_types::Timestamp,
    pub revoked: bool,
    pub shortened: bool,
    pub description: String,
}
/// What is true of every device that runs this program, whatever its caller wrote (§7.5): it hands
/// notices to the machine's log, and its database holds the messages it opened, readable to
/// whoever can read that file.
pub(crate) fn with_diagnostics(mut d: EgressDeclaration) -> Result<EgressDeclaration> {
    let mut recipient = Destination {
        id: DestinationId([0; 16]),
        name: rtk_env::log::NOTICE.into(),
        kind: DestinationKind::Telemetry,
        placement: Placement::EndpointLocal,
    };
    recipient.id = recipient.expected_id().map_err(error)?;
    let declared = d.destinations.iter().any(|v| {
        v.id == recipient.id || (v.kind == DestinationKind::Telemetry && v.name == recipient.name)
    });
    if !declared {
        d.destinations.push(recipient);
    }
    d.persists_plaintext_to_disk = true;
    Ok(d)
}

fn error(e: rtk_labels::Error) -> SdkError {
    e.outcome().into()
}
pub(crate) fn authorize(ctx: &Ctx<'_>, space: SpaceId, destination: DestinationId) -> Result<()> {
    let record = crate::space::load(ctx.tx, space)?;
    crate::space::require_sendable(&record)?;
    crate::facts::require_fresh_in(ctx, space)?;
    let own = (ctx.principal()?, ctx.inner.device);
    let declaration = declarations(ctx, space)?
        .into_iter()
        .find(|d| (d.declaration().member, d.declaration().device) == own)
        .ok_or(SdkError::from(Outcome::PolicyInputStale))?;
    declaration
        .authorize_destination(
            destination,
            record.policy.generation,
            ctx.now,
            record.policy.labels.approved_destinations.as_ref(),
        )
        .map_err(error)
}

pub(crate) fn declarations(ctx: &Ctx<'_>, space: SpaceId) -> Result<Vec<SequencedDeclaration>> {
    let mut result = Vec::new();
    for (_, (seq, signed)) in ctx
        .tx
        .scan::<(Seq, Signed<EgressDeclaration>)>("egress-sequenced", space.as_bytes())?
    {
        let d = &signed.statement;
        // Older snapshots could store an assertion naming a member that does not own
        // its signing device. Ignore that assertion without blocking the space's log.
        let Some(member) = crate::facts::load(ctx.tx, d.member)? else {
            continue;
        };
        let Some(device) = member.entry(d.device) else {
            continue;
        };
        let key = device.certificate.statement.device_key;
        // Assurance is recomputed from what is known now, never from a stored label. The org vouches
        // for the policy and for what is declared under it. Whether the device's agents are confined
        // changes from one minute to the next, and only the device can say so (§7.5, §12.6).
        let org = member.credential.statement.org;
        let attestation: Option<Signed<OrgEgressAttestation>> = ctx.tx.get(
            "egress-org-attestation",
            &crate::chain::member_key(ctx.tx, space, d.member, d.device)?,
        )?;
        let class = match attestation {
            Some(_) => crate::posture::enforced(ctx, d.member, d.device)?
                .map(|posture| posture.declaration.enforcement),
            None => None,
        };
        // Without a pinned root of the member's org nothing it signed counts here.
        let org_key = match attestation {
            Some(_) => crate::receive::verdict(crate::trust::root(ctx, org))?
                .ok()
                .map(|root| root.key()),
            None => None,
        };
        let evidence = attestation
            .as_ref()
            .zip(org_key.as_ref())
            .map(|(attestation, key)| OrgEvidence {
                attestation,
                org,
                key,
                class,
                now: ctx.now,
            });
        // Cache only verified statements, keyed by every authenticated assurance input.
        let digest = rtk_crypto::sha256(&rtk_codec::to_vec(&(
            seq,
            &signed,
            &key,
            evidence.as_ref().map(|e| {
                (
                    e.attestation,
                    e.org,
                    e.key,
                    e.class,
                    e.attestation.statement.expires <= e.now,
                )
            }),
        ))?);
        let cache_key = (space, d.device);
        let cached = ctx
            .inner
            .verified_egress
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&cache_key)
            .filter(|(seen, _)| *seen == digest)
            .map(|(_, value)| value.clone());
        let verified = match cached {
            Some(value) => value,
            None => {
                crate::store::worked(crate::store::Work::Verified);
                let value =
                    SequencedDeclaration::verify(signed, &key, seq, evidence).map_err(error)?;
                let mut cache = ctx
                    .inner
                    .verified_egress
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if cache.len() >= 4096 {
                    cache.clear();
                }
                cache.insert(cache_key, (digest, value.clone()));
                value
            }
        };
        result.push(verified);
    }
    Ok(result)
}
pub(crate) fn last_issue(
    ctx: &Ctx<'_>,
    space: SpaceId,
    (member, device): (rtk_types::PrincipalId, DeviceId),
) -> Result<Option<rtk_types::Timestamp>> {
    Ok(ctx
        .tx
        .get::<(Seq, Signed<EgressDeclaration>)>(
            "egress-sequenced",
            &crate::chain::member_key(ctx.tx, space, member, device)?,
        )?
        .map(|(_, old)| old.statement.issued_at))
}

pub(crate) fn check_publication(
    ctx: &Ctx<'_>,
    space: SpaceId,
    declaration: &Signed<EgressDeclaration>,
) -> Result<()> {
    let record = crate::space::load(ctx.tx, space)?;
    let d = &declaration.statement;
    let key = crate::facts::device_key(ctx.tx, ctx.now, &ctx.inner.trust, d.member, d.device)?;
    let verified =
        SequencedDeclaration::verify(declaration.clone(), &key, Seq(0), None).map_err(error)?;
    if d.space != space
        || d.policy_generation != record.policy.generation
        || d.issued_at > ctx.now.saturating_add(crate::governance::CLOCK_SKEW)
    {
        return Err(Outcome::PolicyInputStale.into());
    }
    if let Some(approved) = &record.policy.labels.approved_destinations {
        verified.check_admission(approved).map_err(error)?;
    }
    if last_issue(ctx, space, (d.member, d.device))?.is_some_and(|old| old > d.issued_at) {
        return Err(Outcome::PolicyInputStale.into());
    }
    let host = crate::label_state::host_parties(ctx, space, &record.policy)?;
    if d.destinations
        .iter()
        .any(|destination| destination.placement.host_operated(&host))
    {
        crate::space::host_export_for(&record, d.member)?;
    }
    Ok(())
}
pub(crate) fn applied(
    ctx: &Ctx<'_>,
    space: SpaceId,
    seq: Seq,
    declaration: &Signed<EgressDeclaration>,
) -> Result<()> {
    let d = &declaration.statement;
    let key = crate::chain::member_key(ctx.tx, space, d.member, d.device)?;
    let old = ctx
        .tx
        .get::<(Seq, Signed<EgressDeclaration>)>("egress-sequenced", &key)?
        .map(|(_, old)| old.statement);
    let before = old.as_ref().map(paths).unwrap_or_default();
    let event = EgressGrowth {
        member: d.member,
        device: d.device,
        sequence: seq,
        paths: paths(d).difference(&before).cloned().collect(),
        added: d
            .destinations
            .iter()
            .filter(|dest| !old.as_ref().is_some_and(|d| d.destinations.contains(dest)))
            .map(|dest| (dest.id, dest.clone()))
            .collect(),
    };
    if (d.device != ctx.inner.device || d.member != ctx.principal()?)
        && (!event.added.is_empty() || !event.paths.is_empty())
    {
        record_growth(ctx, space, event)?;
    }
    Ok(())
}

/// Whether `member` ever declared the sink of their egress webhook `registration` in `space`, which
/// they do once it is registered. A removal takes the declaration back and does not undo this.
pub(crate) fn webhook_declared(
    ctx: &Ctx<'_>,
    space: SpaceId,
    member: rtk_types::PrincipalId,
    registration: rtk_types::RegistrationId,
) -> Result<bool> {
    let named = format!("webhook {registration} (");
    let is_it = |dest: &Destination| {
        dest.kind == DestinationKind::EgressWebhook && dest.name.starts_with(&named)
    };
    let grown: Vec<(Vec<u8>, EgressGrowth)> = ctx
        .tx
        .scan("egress-growth-notification", space.as_bytes())?;
    if grown
        .iter()
        .any(|(_, event)| event.member == member && event.added.values().any(is_it))
    {
        return Ok(true);
    }
    // Whoever joined later was handed the declarations and not how they grew.
    let declared = ctx
        .tx
        .scan::<(Seq, Signed<EgressDeclaration>)>("egress-sequenced", space.as_bytes())?;
    Ok(declared.iter().any(|(_, (_, held))| {
        held.statement.member == member && held.statement.destinations.iter().any(is_it)
    }))
}

fn offer(a: &crate::BridgeAttachment) -> String {
    format!(
        "Bridge {} to {:?} ({:?}), attachment {}, operated by {:?} on {:?}. To opt in separately, use rtk consent bridge-opt-in with a signed decision for this attachment. Sending here does not opt you in.",
        a.bridge, a.platform, a.mode, a.registration, a.operator, a.infrastructure
    )
}

/// An attachment can precede the bridge device's own destination declaration.
pub(crate) fn attached(ctx: &Ctx<'_>, space: SpaceId, row: &crate::HeldAttachment) -> Result<()> {
    record_growth(
        ctx,
        space,
        EgressGrowth {
            member: row.attachment.attacher,
            device: row.device,
            sequence: row.begun,
            paths: BTreeSet::from([offer(&row.attachment)]),
            added: BTreeMap::new(),
        },
    )
}

fn record_growth(ctx: &Ctx<'_>, space: SpaceId, event: EgressGrowth) -> Result<()> {
    let seq = event.sequence;
    let key = crate::store::seq_key(space, seq);
    if !ctx.tx.exists("egress-growth-notification", &key)? {
        ctx.tx.put("egress-growth-notification", &key, &event)?;
        let record = crate::space::load(ctx.tx, space)?;
        if ctx.identity()?.credential.statement.kind == rtk_proto::PrincipalKind::Human {
            let hold = record.policy.labels.egress_expansion
                == rtk_labels::inventory::ExpansionPolicy::Hold;
            let mut pending = pending(ctx, space)?;
            pending.push(event);
            ctx.tx.put(HOLD, space.as_bytes(), &pending)?;
            if hold || held(ctx, space)? {
                ctx.tx.put(REVIEW, space.as_bytes(), &())?;
                hold_proposal(ctx, space)?;
            }
        }
    }
    Ok(())
}

const REVIEW: &str = "egress-ceremony-required";

fn pending(ctx: &Ctx<'_>, space: SpaceId) -> Result<Vec<EgressGrowth>> {
    Ok(ctx.tx.get(HOLD, space.as_bytes())?.unwrap_or_default())
}

fn paths(d: &EgressDeclaration) -> BTreeSet<String> {
    let mut paths = BTreeSet::new();
    if d.user_backup {
        paths.insert("user backup".into());
    }
    if d.backup_includes_custodian_keys {
        paths.insert("backup includes custodian keys".into());
    }
    for path in &d.unmediated_paths {
        paths.insert(format!("unmediated path {path:?}"));
    }
    for path in &d.unknown_paths {
        paths.insert(format!("unknown path {path:?}"));
    }
    paths
}

impl EgressGrowth {
    pub(crate) fn describe(&self) -> String {
        let mut text = format!(
            "Member {} on device {} added at sequence {}:\n",
            self.member, self.device, self.sequence.0
        );
        for path in &self.paths {
            text.push_str(&format!("+ {path}\n"));
        }
        for destination in self.added.values() {
            if matches!(destination.kind, DestinationKind::Bridge { .. }) {
                let placement = match &destination.placement {
                    Placement::EndpointLocal => "on the member's device".to_owned(),
                    Placement::Service {
                        operator,
                        infrastructure,
                    } => {
                        let name = |party: &Option<rtk_types::OperatingParty>| {
                            party.as_ref().map_or_else(
                                || "not declared".to_owned(),
                                |p| format!("{:?}", p.as_str()),
                            )
                        };
                        format!(
                            "operator {}, infrastructure {}",
                            name(operator),
                            name(infrastructure)
                        )
                    }
                };
                text.push_str(&format!(
                    "+ Bridge declaration for {} ({placement})\n",
                    destination.display_name()
                ));
                continue;
            }
            text.push_str(&format!(
                "+ {} ({:?}, {:?})\n",
                destination.display_name(),
                destination.kind,
                destination.placement
            ));
        }
        text
    }
}

/// Re-evaluate the active declarations so a withdrawal or an operator policy change
/// takes effect even for drafts already waiting in the outbox.
pub(crate) fn posture_allows(
    ctx: &mut Ctx<'_>,
    record: &crate::space::SpaceRecord,
    thread: Option<rtk_types::ThreadId>,
) -> Result<bool> {
    use rtk_proto::{ConsentAction::SpacePosture, ConsentDecision, ConsentSubject};
    let rules = crate::consent::for_decision(ctx)?;
    let agent = ctx.identity()?.credential.statement.kind == rtk_proto::PrincipalKind::Agent;
    let mut restrictions = rules
        .manifest
        .iter()
        .flat_map(|m| &m.rules)
        .filter(|r| r.action() == SpacePosture && r.decision() != ConsentDecision::Allow);
    let personal = restrictions.clone().next().is_some();
    if !agent && !personal {
        return Ok(true);
    }
    let space = record.space;
    let snapshot = crate::endpoint::with_mls_read(ctx, |p, v| {
        Ok(rtk_mls::Group::from_space(space).info(p, v)?)
    })?;
    let roster = &snapshot.members;
    let mut base = crate::consent::world(ctx, record, ctx.principal()?, thread)?;
    base.notify_allowed = record.policy.policy.notify_allowed;
    if agent
        || restrictions
            .clone()
            .any(|r| matches!(r.subject(), ConsentSubject::LabelBelow(_)))
    {
        base.space_label = Some(
            crate::space::earned_label(
                ctx,
                space,
                &record.policy,
                &record.group,
                roster,
                snapshot.epoch,
            )?
            .label,
        );
    }
    let allows = |world: &rtk_policy::ConsentWorld| -> Result<bool> {
        Ok(rules.evaluate(ctx, SpacePosture, world, true)?.is_allow())
    };
    if !allows(&base)? {
        return Ok(false);
    }
    let check_class = restrictions.any(|r| matches!(r.subject(), ConsentSubject::PeerBelow(_)));
    for member in roster.iter().filter(|_| personal) {
        if member.principal == ctx.principal()? {
            continue;
        }
        let mut peer = crate::consent::world(ctx, record, member.principal, thread)?;
        if check_class {
            peer.peer_enforcement = Some(
                crate::posture::current(
                    ctx.tx,
                    &ctx.inner.trust,
                    (member.principal, member.device),
                    ctx.now,
                )?
                .map_or(rtk_types::EnforcementClass::X0, |p| {
                    p.declaration.enforcement
                }),
            );
        }
        if !allows(&peer)? {
            return Ok(false);
        }
    }
    let destination = |member, name: String, via_bridge, notify| -> Result<bool> {
        let mut world = crate::consent::world(ctx, record, member, thread)?;
        world.via_bridge = via_bridge;
        world.peer_notify = notify && member != ctx.principal()?;
        world.destination = Some(name);
        allows(&world)
    };
    if let rtk_mls::MembershipLock::BridgedPair {
        bridge, platform, ..
    } = &record.group.membership
        && !destination(*bridge, platform.clone(), true, false)?
    {
        return Ok(false);
    }
    for row in crate::bridge_approval::standing(ctx, space)? {
        if !destination(row.attachment.bridge, row.attachment.platform, true, false)? {
            return Ok(false);
        }
    }
    for declaration in declarations(ctx, space)? {
        let d = declaration.declaration();
        if !roster
            .iter()
            .any(|m| m.device == d.device && m.principal == d.member)
        {
            continue;
        }
        for dest in &d.destinations {
            let (name, bridge, notify) = match &dest.kind {
                DestinationKind::Notify { platform, .. } => (platform, false, true),
                DestinationKind::Bridge { platform, .. } => (platform, true, false),
                _ => (&dest.name, false, false),
            };
            if !destination(d.member, name.clone(), bridge, notify)? {
                return Ok(false);
            }
        }
        for path in paths(d) {
            if !destination(d.member, path, false, false)? {
                return Ok(false);
            }
        }
    }
    Ok(true)
}
/// A notification carries no authority. Only an interactive send can report it.
/// A queued draft, a preview or a delegate cannot consume it on the user's behalf.
pub(crate) fn notice(
    ctx: &Ctx<'_>,
    record: &crate::space::SpaceRecord,
    membership: Option<String>,
) -> Result<Option<String>> {
    let space = record.space;
    let mut text = membership.unwrap_or_default();
    for event in pending(ctx, space)? {
        text.push_str(&event.describe());
    }
    for row in crate::bridge_approval::standing(ctx, space)? {
        let a = row.attachment;
        let key = crate::store::seq_key(space, row.begun);
        // A newcomer receives standing attachments in the Welcome, before it has
        // seen an announcement. Existing members already have the sequenced event.
        if !ctx.tx.exists("bridge-offered", &key)?
            && !ctx.tx.exists("egress-growth-notification", &key)?
        {
            text.push_str(&offer(&a));
            text.push('\n');
        }
    }
    Ok((!text.is_empty()).then_some(text))
}

/// Record only the exact audience reported by the refused operation. The send itself
/// rolled back. A concurrent change must be shown on the next attempt.
pub(crate) fn reported(ctx: &mut Ctx<'_>, space: SpaceId, shown: &str) -> Result<()> {
    let mut record = crate::space::load(ctx.tx, space)?;
    if held(ctx, space)? || crate::transparent::went_public(ctx, space)? {
        return Ok(());
    }
    let grew = record.membership_generation > record.acknowledged_generation;
    let membership = if grew {
        let changes = crate::space::changes(ctx, &record)?;
        if changes.proposal.is_some() {
            return Ok(());
        }
        Some(changes.rendered)
    } else {
        None
    };
    if notice(ctx, &record, membership)?.as_deref() == Some(shown) {
        if grew {
            crate::space::acknowledge(ctx, &mut record)?;
        }
        ctx.tx.delete(HOLD, space.as_bytes())?;
        for row in crate::bridge_approval::standing(ctx, space)? {
            ctx.tx.put(
                "bridge-offered",
                &crate::store::seq_key(space, row.begun),
                &(),
            )?;
        }
    }
    Ok(())
}

pub(crate) fn held(ctx: &Ctx<'_>, space: SpaceId) -> Result<bool> {
    ctx.tx.exists(REVIEW, space.as_bytes())
}

/// The proposal whose confirmation releases content held by a growth of declared destinations.
pub(crate) fn hold(ctx: &Ctx<'_>, space: SpaceId) -> Result<Option<rtk_types::ProposalId>> {
    if held(ctx, space)? {
        hold_proposal(ctx, space).map(Some)
    } else {
        Ok(None)
    }
}
pub(crate) fn hold_proposal(ctx: &Ctx<'_>, space: SpaceId) -> Result<rtk_types::ProposalId> {
    if !held(ctx, space)? {
        return Err(Outcome::NotFound.into());
    }
    let proposal = crate::ceremony::proposal(
        ctx.principal()?,
        &crate::TypedDecision::EgressExpansion {
            space,
            changes: pending(ctx, space)?,
        },
        ctx.now,
        ctx.now.saturating_add(ctx.operational()?.airlock_window),
    )?;
    if let Some(pending) = crate::ceremony::pending(ctx.tx, proposal.id)?
        && pending.expiry > ctx.now
    {
        return Ok(pending.id);
    }
    crate::ceremony::keep(ctx.tx, &proposal)?;
    Ok(proposal.id)
}
pub(crate) fn standing(
    ctx: &Ctx<'_>,
    space: SpaceId,
    host: &BTreeSet<rtk_types::OperatingParty>,
) -> Result<(Vec<rtk_labels::labels::JoinPath>, Vec<String>)> {
    let mut paths = Vec::new();
    for (_, path) in ctx
        .tx
        .scan::<StandingPath>("standing-plaintext-path", space.as_bytes())?
    {
        if path.revoked || ctx.now >= path.expires {
            continue;
        }
        if path
            .destination
            .as_ref()
            .is_some_and(|d| d.placement.host_operated(host))
        {
            paths.push(path.description);
        }
    }
    let policy = crate::space::find(ctx.tx, space)?.map(|record| record.policy);
    let joins = policy.map_or_else(Vec::new, |policy| {
        crate::join_link::label_paths(&policy, ctx.now)
    });
    Ok((joins, paths))
}
impl Endpoint {
    /// Publish every ordinary provider, proxy, backup and extension declaration as the same
    /// signed sealed control message used by gateways. No destination is authorized until ack.
    pub async fn publish_egress_declaration(
        &self,
        declaration: EgressDeclaration,
        org: Option<Signed<OrgEgressAttestation>>,
    ) -> Result<OutboxId> {
        self.change_disclosing(move |ctx| {
            crate::facts::require_fresh_in(ctx, declaration.space)?;
            if declaration.member != ctx.principal()? || declaration.device != ctx.inner.device {
                return Err(Outcome::PolicyDenied.into());
            }
            let space = declaration.space;
            let host_parties = crate::gateway_inventory::records(ctx, space)?
                .into_iter()
                .find(|inventory| {
                    let of = &inventory.statement.declaration.statement;
                    (of.member, of.device) == (declaration.member, declaration.device)
                })
                .map(|inventory| inventory.statement.host_parties)
                .unwrap_or_default();
            crate::gateway_inventory::queue_whole(ctx, declaration, host_parties, org)
        })
        .await
    }
    /// Repeat the current member declaration at a new issue time and policy generation.
    pub async fn refresh_egress_declaration(&self, space: SpaceId) -> Result<OutboxId> {
        self.declare_egress(space, None, Vec::new()).await
    }
    pub async fn authorize_egress_destination(
        &self,
        space: SpaceId,
        destination: DestinationId,
    ) -> Result<()> {
        self.run(move |ctx| authorize(ctx, space, destination))
            .await
    }
    pub async fn egress_growth(&self, space: SpaceId) -> Result<Vec<EgressGrowth>> {
        self.run(move |ctx| {
            crate::space::load(ctx.tx, space)?;
            Ok(ctx
                .tx
                .scan("egress-growth-notification", space.as_bytes())?
                .into_iter()
                .map(|(_, v)| v)
                .collect())
        })
        .await
    }
    pub async fn propose_egress_acknowledgment(
        &self,
        space: SpaceId,
    ) -> Result<rtk_types::ProposalId> {
        self.run_changed(move |ctx| hold_proposal(ctx, space)).await
    }
    /// Vouch for a member's device after a comparison outside this program. Two members' devices can
    /// have one number, and then `member` says whose was compared.
    pub async fn reattest_admission(
        &self,
        space: SpaceId,
        device: DeviceId,
        member: Option<rtk_types::PrincipalId>,
    ) -> Result<OutboxId> {
        self.run_changed(move |ctx| {
            crate::facts::require_fresh_in(ctx, space)?;
            let record = crate::space::load(ctx.tx, space)?;
            if !record.policy.holds_at(ctx.principal()?, "invite", ctx.now) {
                return Err(Outcome::PolicyDenied.into());
            }
            let snapshot = crate::endpoint::with_mls_read(ctx, |p, v| {
                Ok(rtk_mls::Group::from_space(space).info(p, v)?)
            })?;
            // The statement names the place. A bare number would vouch for one of two on the strength
            // of a comparison with the other.
            let mut meant = Vec::new();
            for m in &snapshot.members {
                let place = crate::chain::slot(ctx.tx, space, m.principal, m.device)?;
                if (m.device == device || place == device)
                    && member.is_none_or(|member| member == m.principal)
                {
                    meant.push(place);
                }
            }
            let device = match meant.as_slice() {
                [] => return Err(Outcome::NotFound.into()),
                [one] => *one,
                _ => {
                    return Err(SdkError::Invalid(
                        "two members' devices have this number, so name the person too",
                    ));
                }
            };
            // This public method is a caller's explicit out-of-band verification assertion;
            // its signature identifies the inviter who made that assertion to every peer.
            let record_signed = Signed::sign(
                rtk_labels::inventory::Reattestation {
                    space,
                    device,
                    inviter: ctx.inner.device,
                    epoch: rtk_labels::Epoch(snapshot.epoch),
                    out_of_band_verified: true,
                },
                ctx.inner.keys().signing(),
            )?;
            crate::outbox::queue(
                ctx,
                Compose::new(
                    space,
                    record.main_thread,
                    Payload::Control(ControlPayload::Domain {
                        name: REATTEST_CONTROL.into(),
                        body: rtk_codec::to_vec(&record_signed)?,
                    }),
                ),
            )
        })
        .await
    }
}
pub(crate) fn acknowledge(ctx: &Ctx<'_>, space: SpaceId, changes: &[EgressGrowth]) -> Result<()> {
    if !held(ctx, space)? || pending(ctx, space)? != changes {
        return Err(Outcome::PolicyInputStale.into());
    }
    ctx.tx.delete(REVIEW, space.as_bytes())?;
    ctx.tx.delete(HOLD, space.as_bytes())
}
pub(crate) fn apply_reattestation(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    sender: rtk_types::PrincipalId,
    bytes: &[u8],
) -> Result<()> {
    let signed: Signed<rtk_labels::inventory::Reattestation> = rtk_codec::from_slice(bytes)?;
    let r = &signed.statement;
    let record = crate::space::load(ctx.tx, space)?;
    let epoch = crate::endpoint::with_mls_read(ctx, |p, v| {
        Ok(rtk_mls::Group::from_space(space).info(p, v)?.epoch)
    })?;
    if r.epoch.0 > epoch {
        return Err(Outcome::NotAdmitted.into());
    }
    let key = crate::facts::device_key(ctx.tx, ctx.now, &ctx.inner.trust, sender, r.inviter)?;
    let storage = [space.as_bytes().as_slice(), r.device.as_bytes()].concat();
    let mut provenance: rtk_labels::inventory::AdmissionProvenance = ctx
        .tx
        .get("label-admission", &storage)?
        .ok_or(SdkError::from(Outcome::NotAdmitted))?;
    provenance
        .reattest(
            signed.clone(),
            &key,
            record.policy.holds_at(sender, "invite", ctx.now),
            space,
            r.device,
        )
        .map_err(error)?;
    ctx.tx.put("label-admission", &storage, &provenance)
}

impl Endpoint {
    /// Save the declaration to carry in a forthcoming, signed join offer. The inviter and all
    /// receiving members enforce the approved list before the MLS Add creates new key material.
    pub async fn prepare_join_egress(&self, declaration: EgressDeclaration) -> Result<()> {
        self.run(move |ctx| {
            if declaration.member != ctx.principal()?
                || declaration.device != ctx.inner.device
                || declaration.issued_at > ctx.now
            {
                return Err(Outcome::PolicyDenied.into());
            }
            let signed = Signed::sign(
                crate::egress::with_diagnostics(declaration)?,
                ctx.inner.keys().signing(),
            )?;
            SequencedDeclaration::verify(
                signed.clone(),
                &ctx.inner.keys().verifying_key(),
                Seq(0),
                None,
            )
            .map_err(error)?;
            ctx.tx
                .put(PREPARED, signed.statement.space.as_bytes(), &signed)
        })
        .await
    }

    /// Whether this service has to leave `space`, now that it runs at `placement` (§3.4 path 4,
    /// §3.5, §13.6). It has to when the placement is on the host's side, the space does not let it
    /// tell the members so, and either the host must not read the space at all or the members were
    /// told that it runs somewhere else: the space's label would rest on that. Who the host is
    /// comes from the space's policy and the broker's signed statements. What a member says about
    /// the host counts for labels, but must not let it put another member out.
    pub async fn must_leave_for_placement(
        &self,
        space: SpaceId,
        placement: Placement,
    ) -> Result<bool> {
        self.run(move |ctx| {
            let record = crate::space::load(ctx.tx, space)?;
            let host = crate::label_state::stated_host_parties(ctx, space, &record.policy)?;
            if !placement.host_operated(&host)
                || crate::space::host_export_for(&record, ctx.principal()?).is_ok()
            {
                return Ok(false);
            }
            let own = (ctx.principal()?, ctx.inner.device);
            let published = crate::gateway_inventory::records(ctx, space)?
                .into_iter()
                .map(|inventory| inventory.statement.declaration.statement)
                .find(|declaration| (declaration.member, declaration.device) == own);
            let told = match published {
                Some(declaration) => runs_at(&declaration, &placement),
                None => prepared_at(ctx, space, &placement)?,
            };
            let kept_from_host =
                record.policy.policy.min_label == rtk_types::ConfidentialityLabel::HostConfidential;
            Ok(kept_from_host || !told)
        })
        .await
    }
}

/// Whether `declaration` says that its gateway runs at `placement`.
fn runs_at(declaration: &EgressDeclaration, placement: &Placement) -> bool {
    declaration.destinations.iter().any(|destination| {
        destination.kind == DestinationKind::Gateway && destination.placement == *placement
    })
}

/// Whether this gateway's request to join `space` said that it runs at `placement`.
pub(crate) fn prepared_at(ctx: &Ctx<'_>, space: SpaceId, placement: &Placement) -> Result<bool> {
    Ok(ctx
        .tx
        .get::<Signed<EgressDeclaration>>(PREPARED, space.as_bytes())?
        .is_some_and(|prepared| runs_at(&prepared.statement, placement)))
}

pub(crate) fn check_join_declaration(
    declaration: Option<&Signed<EgressDeclaration>>,
    certificate: &rtk_proto::DeviceCertificate,
    space: SpaceId,
    policy: &crate::SpacePolicy,
    label: rtk_types::ConfidentialityLabel,
    now: rtk_types::Timestamp,
) -> Result<()> {
    let host_confidential = label == rtk_types::ConfidentialityLabel::HostConfidential;
    // A service that somebody operates and that declares no operator and infrastructure counts as
    // host-operated (§3.4 path 4).
    if host_confidential
        && matches!(
            certificate.key_custody,
            rtk_types::KeyCustody::OperatedBy(_)
        )
        && declaration.is_none_or(|d| d.statement.destinations.is_empty())
    {
        return Err(Outcome::NotAdmitted.into());
    }
    let Some(declaration) = declaration else {
        return if policy.labels.approved_destinations.is_some() {
            Err(Outcome::NotAdmitted.into())
        } else {
            Ok(())
        };
    };
    let d = &declaration.statement;
    if d.member != certificate.principal
        || d.device != certificate.device
        || d.space != space
        || d.policy_generation != policy.generation
    {
        return Err(Outcome::NotAdmitted.into());
    }
    let verified =
        SequencedDeclaration::verify(declaration.clone(), &certificate.device_key, Seq(0), None)
            .map_err(error)?;
    // The newcomer dated it by its own clock, which may be a little ahead.
    if verified.freshness(policy.generation, now.max(d.issued_at))
        != rtk_labels::inventory::DeclarationFreshness::Current
    {
        return Err(Outcome::PolicyInputStale.into());
    }
    if let Some(approved) = &policy.labels.approved_destinations {
        verified.check_admission(approved).map_err(error)?;
    }
    if host_confidential
        && d.destinations
            .iter()
            .any(|d| d.placement.host_operated(&policy.labels.host_parties))
    {
        return Err(Outcome::NotAdmitted.into());
    }
    Ok(())
}

/// What the endpoint that admits, and the one that joins, refuse beyond [`check_join_declaration`]:
/// a destination of a host party that the space's sequenced policy does not name but this
/// endpoint knows, from the broker's operator statement above all (§3.4 path 4, §3.8). The other
/// members judge an Add by the sequenced policy alone, so that they all judge it alike.
pub(crate) fn check_local_admission(
    ctx: &Ctx<'_>,
    declaration: Option<&Signed<EgressDeclaration>>,
    space: SpaceId,
    policy: &crate::SpacePolicy,
    label: rtk_types::ConfidentialityLabel,
) -> Result<()> {
    if let Some(list) = ctx
        .tx
        .get::<Signed<OrgDestinations>>(crate::store::kind::SINGLETON, ORG_LIST)?
    {
        verify_list(ctx, &list)?;
        if !declaration.is_some_and(|d| {
            d.statement
                .destinations
                .iter()
                .all(|dest| list.statement.approved.contains(&dest.id))
        }) {
            return Err(Outcome::NotAdmitted.into());
        }
    }
    if label != rtk_types::ConfidentialityLabel::HostConfidential {
        return Ok(());
    }
    let host = crate::label_state::host_parties(ctx, space, policy)?;
    if declaration.is_some_and(|declaration| {
        declaration
            .statement
            .destinations
            .iter()
            .any(|destination| destination.placement.host_operated(&host))
    }) {
        return Err(Outcome::NotAdmitted.into());
    }
    Ok(())
}

/// The declaration this device prepared for joining `invitation`'s space, signed for the policy
/// generation the invitation names: whoever asks to join cannot know that generation.
pub(crate) fn prepared_for(
    ctx: &Ctx<'_>,
    invitation: &crate::Invitation,
) -> Result<Option<Signed<EgressDeclaration>>> {
    let Some(prepared) = ctx
        .tx
        .get::<Signed<EgressDeclaration>>(PREPARED, invitation.space.as_bytes())?
    else {
        return Ok(None);
    };
    if prepared.statement.policy_generation == invitation.policy.generation {
        return Ok(Some(prepared));
    }
    let signed = Signed::sign(
        EgressDeclaration {
            policy_generation: invitation.policy.generation,
            issued_at: ctx.now,
            ..prepared.statement
        },
        ctx.inner.keys().signing(),
    )?;
    ctx.tx.put(PREPARED, invitation.space.as_bytes(), &signed)?;
    Ok(Some(signed))
}

/// Consume rtk-links' existing sealed `link-created` control, authenticated by its MLS header.
/// This records declared standing paths; it never manufactures a link or a journal receipt.
pub(crate) fn record_link_declaration(
    ctx: &Ctx<'_>,
    space: SpaceId,
    sender: rtk_types::PrincipalId,
    device: DeviceId,
    bytes: &[u8],
) -> Result<()> {
    let declaration: rtk_links::machine::Declaration = rtk_codec::from_slice(bytes)?;
    if declaration.space != space
        || declaration.creator != sender
        || declaration.device != device
        || declaration.expiry <= declaration.created_at
        || declaration.created_at > ctx.now.saturating_add(crate::governance::CLOCK_SKEW)
    {
        return Err(Outcome::PolicyDenied.into());
    }
    crate::facts::device_key(ctx.tx, ctx.now, &ctx.inner.trust, sender, device)?;
    let destination = declaration
        .gateway
        .as_ref()
        .map(|gateway| {
            let placement = if gateway.declaration.independent() {
                rtk_labels::inventory::Placement::Service {
                    operator: gateway
                        .declaration
                        .operator
                        .as_ref()
                        .map(|s| s.parse())
                        .transpose()
                        .map_err(|_| SdkError::from(Outcome::Malformed))?,
                    infrastructure: gateway
                        .declaration
                        .infrastructure
                        .as_ref()
                        .map(|s| s.parse())
                        .transpose()
                        .map_err(|_| SdkError::from(Outcome::Malformed))?,
                }
            } else {
                rtk_labels::inventory::Placement::Service {
                    operator: None,
                    infrastructure: None,
                }
            };
            let mut destination = rtk_labels::inventory::Destination {
                id: DestinationId([0; 16]),
                name: format!("link gateway {}", gateway.origin),
                kind: rtk_labels::inventory::DestinationKind::Gateway,
                placement,
            };
            destination.id = destination.expected_id().map_err(error)?;
            Ok::<_, SdkError>(destination)
        })
        .transpose()?;
    let record = crate::space::load(ctx.tx, space)?;
    let host = crate::label_state::host_parties(ctx, space, &record.policy)?;
    if destination
        .as_ref()
        .is_some_and(|d| d.placement.host_operated(&host))
    {
        crate::space::host_export_for(&record, sender)?;
    }
    // A join link changes the space's state, so it travels as a control of that state.
    if declaration.verb == rtk_links::LinkVerb::JoinGuest {
        return Err(Outcome::PolicyDenied.into());
    }
    let path = StandingPath {
        shortener: declaration.shortener.clone(),
        id: rtk_labels::ledger::ExportedObjectId::Link(declaration.link),
        destination,
        join: None,
        expires: declaration.expiry,
        revoked: false,
        shortened: declaration.shortener.is_some(),
        description: format!("link {} reaches a host-operated gateway", declaration.link),
    };
    let object = rtk_codec::to_vec(&path.id)?;
    let storage = [space.as_bytes().as_slice(), object.as_slice()].concat();
    if let Some(old) = ctx
        .tx
        .get::<StandingPath>("standing-plaintext-path", &storage)?
    {
        if old != path {
            return Err(Outcome::PolicyDenied.into());
        }
    } else {
        ctx.tx.put("standing-plaintext-path", &storage, &path)?;
    }
    // Equal paths can carry different source selections for the same disclosure.
    crate::links::receiving_declaration(ctx, &declaration)?;
    crate::links::note_declared(ctx, &declaration)
}

/// The link no longer serves: its join path and destination stop counting (§13.8).
pub(crate) fn end_link_path(ctx: &Ctx<'_>, space: SpaceId, link: rtk_types::LinkId) -> Result<()> {
    let object = rtk_codec::to_vec(&rtk_labels::ledger::ExportedObjectId::Link(link))?;
    let storage = [space.as_bytes().as_slice(), object.as_slice()].concat();
    if let Some(mut path) = ctx
        .tx
        .get::<StandingPath>("standing-plaintext-path", &storage)?
    {
        path.revoked = true;
        ctx.tx.put("standing-plaintext-path", &storage, &path)?;
    }
    Ok(())
}

const ORG_LIST: &[u8] = b"org-approved-destinations";

/// The org root's admission list (§7.5). An empty set permits only empty declarations.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrgDestinations {
    pub org: rtk_types::OrgId,
    pub generation: rtk_types::Generation,
    pub approved: BTreeSet<DestinationId>,
}

impl rtk_proto::Statement for OrgDestinations {
    fn statement_class(&self) -> rtk_crypto::StatementClass {
        rtk_crypto::StatementClass::new(
            "ratatoskr.org-approved-destinations",
            rtk_crypto::KeyClass::OrgRoot,
        )
    }
}

fn verify_list(ctx: &Ctx<'_>, list: &Signed<OrgDestinations>) -> Result<()> {
    let org = ctx.identity()?.credential.statement.org;
    if list.statement.org != org
        || list.statement.approved.len() > 4096
        || list.statement.generation.0 == 0
    {
        return Err(Outcome::PolicyDenied.into());
    }
    list.verify(&crate::trust::root(ctx, org)?.key())?;
    Ok(())
}

impl Endpoint {
    /// Install the org's signed admission restriction on every space at this endpoint.
    pub async fn install_org_destinations(&self, list: Signed<OrgDestinations>) -> Result<()> {
        self.run_changed(move |ctx| {
            verify_list(ctx, &list)?;
            if let Some(old) = ctx
                .tx
                .get::<Signed<OrgDestinations>>(crate::store::kind::SINGLETON, ORG_LIST)?
            {
                if old == list {
                    return Ok(());
                }
                if old.statement.generation >= list.statement.generation {
                    return Err(Outcome::PolicyInputStale.into());
                }
            }
            ctx.tx.put(crate::store::kind::SINGLETON, ORG_LIST, &list)
        })
        .await
    }
}
