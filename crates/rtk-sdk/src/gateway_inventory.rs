//! §7.5/§17.4: gateway and A2A plaintext recipients are signed, sequenced declarations.
use crate::endpoint::Ctx;
use crate::{Compose, Endpoint, OutboxId, Result, SdkError};
use rtk_crypto::{KeyClass, StatementClass};
use rtk_labels::inventory::{Destination, DestinationId, EgressDeclaration, SequencedDeclaration};
use rtk_proto::{Signed, Statement};
use rtk_types::{HasOutcome, OperatingParty, Outcome, PrincipalId, Seq, SpaceId};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
pub(crate) const CONTROL: &str = "rtk-sdk.gateway-inventory";
const RECORD: &str = "gateway-inventory";
/// Per space: the declared recipients that keep plaintext on this disk, when nothing but them
/// makes this device declare that it does.
const PERSISTING: &str = "egress-persisting";
/// What a gateway cannot control and therefore declares (§17.4).
pub const GATEWAY_UNMEDIATED_PATH: &str =
    "delegate fetch/model providers and their logs are outside Ratatoskr control";
/// What members are told while a gateway does not know who a delegate of its hands content to.
pub const GATEWAY_UNNAMED_SERVICES: &str =
    "fetch and model providers of a gateway delegate, which nobody named, and their logs";
#[derive(Clone, Debug)]
pub struct GatewayInventory {
    pub declaration: Signed<EgressDeclaration>,
    pub host_parties: BTreeSet<OperatingParty>,

    pub org_attestation: Option<Signed<rtk_labels::inventory::OrgEgressAttestation>>,
}
// PRD §4.2 / §22.8: this changed record has an explicit version. RCE defaults cannot
// migrate a signed field layout; legacy records are refused before decoding the payload.
#[derive(Serialize, Deserialize)]
#[serde(remote = "GatewayInventory")]
struct GatewayInventoryFieldsV2 {
    declaration: Signed<EgressDeclaration>,
    host_parties: BTreeSet<OperatingParty>,
    org_attestation: Option<Signed<rtk_labels::inventory::OrgEgressAttestation>>,
}
#[derive(Serialize)]
struct GatewayInventoryRef<'a>(#[serde(with = "GatewayInventoryFieldsV2")] &'a GatewayInventory);
#[derive(Deserialize)]
struct GatewayInventoryOwned(#[serde(with = "GatewayInventoryFieldsV2")] GatewayInventory);
impl Serialize for GatewayInventory {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeTuple;
        let mut tuple = serializer.serialize_tuple(2)?;
        tuple.serialize_element(&rtk_codec::RECORD_VERSION)?;
        tuple.serialize_element(&GatewayInventoryRef(self))?;
        tuple.end()
    }
}
impl<'de> Deserialize<'de> for GatewayInventory {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        struct RecordVisitor;
        impl<'de> serde::de::Visitor<'de> for RecordVisitor {
            type Value = GatewayInventory;
            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a versioned GatewayInventory")
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut sequence: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let version: u32 = sequence
                    .next_element()?
                    .ok_or_else(|| serde::de::Error::custom("missing record version"))?;
                if version != rtk_codec::RECORD_VERSION {
                    return Err(serde::de::Error::custom(
                        rtk_codec::UNSUPPORTED_RECORD_VERSION,
                    ));
                }
                let value: GatewayInventoryOwned = sequence
                    .next_element()?
                    .ok_or_else(|| serde::de::Error::custom("missing record payload"))?;
                Ok(value.0)
            }
        }
        deserializer.deserialize_tuple(2, RecordVisitor)
    }
}

impl Statement for GatewayInventory {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.sdk.gateway-inventory/1", KeyClass::Device)
    }
}
/// The basis for an edit only. Authorization always reads sequenced declarations.
pub(crate) struct Draft {
    pub declaration: EgressDeclaration,
    pub host_parties: BTreeSet<OperatingParty>,
    pending: Option<OutboxId>,
    /// See [`PERSISTING`].
    persisting: BTreeSet<DestinationId>,
}

/// Read in the same transaction that queues the edit. Each control contains the
/// whole list, so the last open one includes every preceding edit.
pub(crate) fn draft(ctx: &Ctx<'_>, space: SpaceId) -> Result<Option<Draft>> {
    let persisting = ctx
        .tx
        .get(PERSISTING, space.as_bytes())?
        .unwrap_or_default();
    use crate::store::kind;
    for (key, ()) in ctx
        .tx
        .scan::<()>(kind::OUTBOX_OPEN, space.as_bytes())?
        .into_iter()
        .rev()
    {
        let Some(entry) = ctx
            .tx
            .get::<crate::outbox::OutboxEntry>(kind::OUTBOX, &key)?
        else {
            continue;
        };
        if let Some(signed) = pending_inventory(ctx, &entry)? {
            verify_own(ctx, space, &signed)?;
            return Ok(Some(Draft {
                declaration: signed.statement.declaration.statement,
                host_parties: signed.statement.host_parties,
                pending: Some(entry.id),
                persisting,
            }));
        }
    }
    let me = ctx.principal()?;
    // The Welcome can supply the device's own admission declaration before
    // it has published a standalone gateway inventory.
    let Some(own) = crate::egress::declarations(ctx, space)?
        .into_iter()
        .find(|d| {
            let d = d.declaration();
            d.device == ctx.inner.device && d.member == me
        })
    else {
        return Ok(None);
    };
    let host_parties = records(ctx, space)?
        .into_iter()
        .find(|v| {
            let d = &v.statement.declaration.statement;
            d.device == ctx.inner.device && d.member == me
        })
        .map(|v| v.statement.host_parties)
        .unwrap_or_default();
    Ok(Some(Draft {
        declaration: own.declaration().clone(),
        host_parties,
        pending: None,
        persisting,
    }))
}

pub(crate) fn pending_inventory(
    ctx: &Ctx<'_>,
    entry: &crate::outbox::OutboxEntry,
) -> Result<Option<Signed<GatewayInventory>>> {
    if entry.meta.kind != rtk_types::Kind::Control
        || !matches!(entry.kind, crate::outbox::EntryKind::Message)
    {
        return Ok(None);
    }
    let bytes = match crate::outbox::pending_body(ctx.tx, entry) {
        Ok(bytes) => bytes,
        Err(SdkError::Outcome(Outcome::TargetBurned)) => return Ok(None),
        Err(error) => return Err(error),
    };
    let rtk_proto::Payload::Control(rtk_proto::ControlPayload::Domain { name, body }) =
        crate::store::stored_body(&bytes)?.payload
    else {
        return Ok(None);
    };
    if name == CONTROL {
        return Ok(Some(rtk_codec::from_slice(&body)?));
    }
    #[cfg(feature = "calls")]
    if name == crate::calls::CONTROL
        && let Ok(crate::calls::CallCommand::Record(proof)) = crate::calls::decode(&body)
    {
        return Ok(Some(proof.inventory));
    }
    Ok(None)
}

impl Draft {
    fn for_edit(ctx: &Ctx<'_>, space: SpaceId) -> Result<Self> {
        let generation = crate::space::load(ctx.tx, space)?.policy.generation;
        let mut draft = match draft(ctx, space)? {
            Some(existing) => existing,
            None => Self {
                declaration: EgressDeclaration {
                    space,
                    member: ctx.principal()?,
                    device: ctx.inner.device,
                    policy_generation: generation,
                    issued_at: ctx.now,
                    refresh_interval: rtk_types::DurationMs::from_days(1),
                    destinations: Vec::new(),
                    persists_plaintext_to_disk: false,
                    user_backup: false,
                    backup_includes_custodian_keys: false,
                    unmediated_paths: Vec::new(),
                    unknown_paths: Vec::new(),
                },
                host_parties: BTreeSet::new(),
                pending: None,
                persisting: BTreeSet::new(),
            },
        };
        draft.declaration.issued_at = ctx.now;
        draft.declaration.policy_generation = generation;
        Ok(draft)
    }

    /// `persisting` is the one of `added` that keeps plaintext on this disk. Once the last of
    /// those is removed, this device declares again that nothing here does.
    fn replace(
        &mut self,
        removed: &[DestinationId],
        added: impl IntoIterator<Item = Destination>,
        persisting: Option<DestinationId>,
    ) {
        let only_these =
            !self.declaration.persists_plaintext_to_disk || !self.persisting.is_empty();
        self.persisting.retain(|id| !removed.contains(id));
        if only_these {
            self.persisting.extend(persisting);
            self.declaration.persists_plaintext_to_disk = !self.persisting.is_empty();
        }
        let list = &mut self.declaration.destinations;
        list.retain(|d| !removed.contains(&d.id));
        for d in added {
            if !list.iter().any(|held| held.id == d.id) {
                list.push(d);
            }
        }
    }

    pub(crate) fn queue(self, ctx: &mut Ctx<'_>) -> Result<OutboxId> {
        ctx.tx.put(
            PERSISTING,
            self.declaration.space.as_bytes(),
            &self.persisting,
        )?;
        queue(ctx, self.declaration, self.host_parties, None)
    }
}

/// Queue a declaration its caller wrote whole. What it says of this disk then stands whatever
/// recipient goes.
pub(crate) fn queue_whole(
    ctx: &mut Ctx<'_>,
    declaration: EgressDeclaration,
    host_parties: BTreeSet<OperatingParty>,
    org_attestation: Option<Signed<rtk_labels::inventory::OrgEgressAttestation>>,
) -> Result<OutboxId> {
    persists_whatever_goes(ctx, declaration.space)?;
    queue(ctx, declaration, host_parties, org_attestation)
}

/// This device's declaration no longer says that it keeps plaintext on account of its declared
/// recipients alone.
pub(crate) fn persists_whatever_goes(ctx: &Ctx<'_>, space: SpaceId) -> Result<()> {
    ctx.tx.delete(PERSISTING, space.as_bytes())
}

/// Follow the moderator on admission, declaration, replacement and withdrawal.
/// Local inability to publish must never invalidate a sequenced space change.
/// The actual send still requires the signed, current, sequenced destination.
pub(crate) fn follow_moderator(
    ctx: &mut Ctx<'_>,
    record: &crate::space::SpaceRecord,
) -> Result<()> {
    let space = record.space;
    let route = record.policy.moderator_route(ctx.now)?;
    let previous = ctx
        .tx
        .get::<DestinationId>("moderator-route", space.as_bytes())?;
    if previous == route.as_ref().map(|d| d.id) {
        return Ok(());
    }
    let mut draft = Draft::for_edit(ctx, space)?;
    if let Some(id) = previous {
        draft.declaration.destinations.retain(|d| d.id != id);
    }
    let next = route.as_ref().map(|d| d.id);
    draft.replace(&[], route, None);
    draft.queue(ctx)?;
    if let Some(id) = next {
        ctx.tx.put("moderator-route", space.as_bytes(), &id)
    } else {
        ctx.tx.delete("moderator-route", space.as_bytes())
    }
}

fn queue(
    ctx: &mut Ctx<'_>,
    mut declaration: EgressDeclaration,
    host_parties: BTreeSet<OperatingParty>,
    org_attestation: Option<Signed<rtk_labels::inventory::OrgEgressAttestation>>,
) -> Result<OutboxId> {
    let space = declaration.space;
    let record = crate::space::load(ctx.tx, space)?;
    if let Some(route) = record.policy.moderator_route(ctx.now)?
        && !declaration.destinations.iter().any(|d| d.id == route.id)
    {
        if org_attestation.is_some() {
            return Err(Outcome::PolicyInputStale.into());
        }
        declaration.destinations.push(route);
    }
    crate::local_delegate::reconcile(ctx, &mut declaration, org_attestation.is_some())?;
    let declaration = Signed::sign(
        crate::egress::with_diagnostics(declaration, org_attestation.is_some())?,
        ctx.inner.keys().signing(),
    )?;
    crate::egress::check_publication(ctx, space, &declaration)?;
    // A declaration replaces the whole list. Refreshes and edits that leave a
    // service in place do not enlist it again (§3.5).
    let mut host = crate::label_state::host_parties(ctx, space, &record.policy)?;
    let prior = draft(ctx, space)?;
    let mut previous = host.clone();
    if let Some(held) = &prior {
        previous.extend(held.host_parties.iter().cloned());
    }
    host.extend(host_parties.iter().cloned());
    for destination in &declaration.statement.destinations {
        use rtk_labels::inventory::DestinationKind;
        use rtk_proto::HostService;
        let (service, recipient_class) = match destination.kind {
            DestinationKind::CredentialProxy => (
                HostService::CredentialProxy,
                rtk_proto::RecipientClass::NamedSink,
            ),
            DestinationKind::SecretCustodian { .. } => {
                (HostService::Custodian, rtk_proto::RecipientClass::Custodian)
            }
            DestinationKind::Gateway => (HostService::Gateway, rtk_proto::RecipientClass::Gateway),
            DestinationKind::Summarizer => (
                HostService::Summarizer,
                rtk_proto::RecipientClass::NamedSink,
            ),
            _ => continue,
        };
        if !destination.placement.host_operated(&host)
            || prior.as_ref().is_some_and(|held| {
                held.declaration
                    .destinations
                    .iter()
                    .any(|old| old.id == destination.id && old.placement.host_operated(&previous))
            })
        {
            continue;
        }
        crate::space::host_export_gate(ctx, &record)?;
        crate::derivation::disclose_locally(
            ctx,
            crate::derivation::LocalDisclosure {
                space,
                path: rtk_proto::DisclosurePath::HostEnlistment(service),
                recipient_class,
                host_operated: true,
                expiry: None,
                operation: "egress.publish",
            },
            &record.policy.generation,
            &destination.id,
        )?;
    }
    let inventory = Signed::sign(
        GatewayInventory {
            declaration,
            host_parties,
            org_attestation,
        },
        ctx.inner.keys().signing(),
    )?;
    crate::outbox::queue(
        ctx,
        Compose::new(
            space,
            record.main_thread,
            rtk_proto::Payload::Control(rtk_proto::ControlPayload::Domain {
                name: CONTROL.into(),
                body: rtk_codec::to_vec(&inventory)?,
            }),
        ),
    )
}

pub(crate) fn delegate_destination(
    principal: PrincipalId,
    class: rtk_types::DelegateClass,
) -> Result<Destination> {
    let mut destination = Destination {
        id: DestinationId([0; 16]),
        name: format!("delegate {principal}"),
        kind: rtk_labels::inventory::DestinationKind::Delegate { class },
        placement: rtk_labels::inventory::Placement::EndpointLocal,
    };
    destination.id = destination
        .expected_id()
        .map_err(|error| SdkError::from(error.outcome()))?;
    Ok(destination)
}

pub(crate) fn edit_delegate(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    principal: PrincipalId,
    class: rtk_types::DelegateClass,
    present: bool,
) -> Result<Option<OutboxId>> {
    edit_destination(ctx, space, delegate_destination(principal, class)?, present)
}

pub(crate) fn edit_destination(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    destination: Destination,
    present: bool,
) -> Result<Option<OutboxId>> {
    let mut draft = Draft::for_edit(ctx, space)?;
    if draft
        .declaration
        .destinations
        .iter()
        .any(|held| held.id == destination.id)
        == present
    {
        return Ok(draft.pending);
    }
    draft.replace(&[destination.id], present.then_some(destination), None);
    draft.queue(ctx).map(Some)
}

impl Endpoint {
    /// Keep notify destinations visible to peers without replacing other egress declarations.
    pub async fn publish_notify_destination(
        &self,
        space: SpaceId,
        destination: Destination,
        removed: bool,
    ) -> Result<OutboxId> {
        if !matches!(
            destination.kind,
            rtk_labels::inventory::DestinationKind::Notify { .. }
        ) {
            return Err(Outcome::Malformed.into());
        }
        self.publish_destination(space, destination, removed, false)
            .await
    }

    /// Publish an individual local delegate (§12.5), preserving all pending edits.
    pub async fn publish_delegate(
        &self,
        space: SpaceId,
        principal: PrincipalId,
        class: rtk_types::DelegateClass,
    ) -> Result<Option<OutboxId>> {
        self.change_disclosing(move |ctx| edit_delegate(ctx, space, principal, class, true))
            .await
    }

    pub(crate) async fn publish_destination(
        &self,
        space: SpaceId,
        destination: Destination,
        removed: bool,
        persists: bool,
    ) -> Result<OutboxId> {
        self.change_disclosing(move |ctx| {
            let mut draft = Draft::for_edit(ctx, space)?;
            let id = destination.id;
            draft.replace(
                &[id],
                (!removed).then_some(destination),
                (persists && !removed).then_some(id),
            );
            draft.queue(ctx)
        })
        .await
    }

    /// Apply a list edit to this device's latest declaration, including queued changes (§7.5).
    /// `persisting` is the one of `added` that keeps plaintext on this disk.
    pub async fn update_egress_destinations(
        &self,
        space: SpaceId,
        removed: Vec<DestinationId>,
        added: Vec<Destination>,
        persisting: Option<DestinationId>,
    ) -> Result<OutboxId> {
        self.change_disclosing(move |ctx| {
            crate::facts::require_fresh_in(ctx, space)?;
            let mut draft = Draft::for_edit(ctx, space)?;
            draft.replace(&removed, added, persisting);
            draft.queue(ctx)
        })
        .await
    }

    /// Add the backup disclosure without changing any pending destinations (§7.9).
    pub async fn declare_backup(&self, space: SpaceId, custodian_keys: bool) -> Result<OutboxId> {
        self.declare_backup_paths(space, custodian_keys, false)
            .await
    }

    /// OPAQUE retrieval via the host is an additional plaintext path (§4.11).
    pub async fn declare_backup_paths(
        &self,
        space: SpaceId,
        custodian_keys: bool,
        at_authority: bool,
    ) -> Result<OutboxId> {
        self.change_disclosing(move |ctx| {
            crate::facts::require_fresh_in(ctx, space)?;
            let mut draft = Draft::for_edit(ctx, space)?;
            if at_authority {
                use rtk_labels::inventory::{DestinationKind, Placement};
                crate::space::host_export_gate(ctx, &crate::space::load(ctx.tx, space)?)?;
                let mut path = Destination {
                    id: DestinationId([0; 16]),
                    name: "User backup via host-operated OPAQUE server".into(),
                    kind: DestinationKind::OpaqueServer,
                    placement: Placement::Service {
                        operator: None,
                        infrastructure: None,
                    },
                };
                path.id = path
                    .expected_id()
                    .map_err(|e| SdkError::from(e.outcome()))?;
                draft.replace(&[], [path], None);
            }
            draft.declaration.user_backup = true;
            draft.declaration.backup_includes_custodian_keys |= custodian_keys;
            draft.queue(ctx)
        })
        .await
    }

    pub async fn publish_gateway_inventory(
        &self,
        space: SpaceId,
        destinations: Vec<Destination>,
        host_parties: BTreeSet<OperatingParty>,
    ) -> Result<OutboxId> {
        self.publish_gateway_paths(space, destinations, Vec::new(), host_parties)
            .await
    }

    /// [`Self::publish_gateway_inventory`] with the paths this gateway knows of and cannot name.
    pub async fn publish_gateway_paths(
        &self,
        space: SpaceId,
        destinations: Vec<Destination>,
        unknown_paths: Vec<String>,
        host_parties: BTreeSet<OperatingParty>,
    ) -> Result<OutboxId> {
        self.change_disclosing(move |ctx| {
            crate::facts::require_fresh_in(ctx, space)?;
            let record = crate::space::load(ctx.tx, space)?;
            let mut host = record.policy.labels.host_parties.clone();
            host.extend(host_parties.iter().cloned());
            if destinations
                .iter()
                .any(|d| d.placement.host_operated(&host))
            {
                crate::space::host_export_gate(ctx, &record)?;
            }
            if host_parties.len() > 16 {
                return Err(Outcome::Malformed.into());
            }
            let declaration = EgressDeclaration {
                space,
                member: ctx.principal()?,
                device: ctx.inner.device,
                policy_generation: record.policy.generation,
                issued_at: ctx.now,
                refresh_interval: rtk_types::DurationMs::from_days(1),
                destinations,
                persists_plaintext_to_disk: true,
                user_backup: false,
                backup_includes_custodian_keys: false,
                unmediated_paths: vec![GATEWAY_UNMEDIATED_PATH.into()],
                unknown_paths,
            };
            queue_whole(ctx, declaration, host_parties, None)
        })
        .await
    }
    pub async fn gateway_inventories(&self, space: SpaceId) -> Result<Vec<GatewayInventory>> {
        self.run(move |ctx| {
            Ok(records(ctx, space)?
                .into_iter()
                .map(|v| v.statement)
                .collect())
        })
        .await
    }
}
pub(crate) fn records(ctx: &Ctx<'_>, space: SpaceId) -> Result<Vec<Signed<GatewayInventory>>> {
    ctx.tx
        .scan::<Signed<GatewayInventory>>(RECORD, space.as_bytes())?
        .into_iter()
        .map(|(_, v)| {
            let d = &v.statement.declaration;
            let facts = crate::facts::load(ctx.tx, d.statement.member)?
                .ok_or_else(|| crate::store::corrupt("gateway inventory principal"))?;
            let key = crate::receive::verdict(crate::evidence::historical_signer_in(
                &facts,
                d.statement.device,
                &v,
            ))?
            .map_err(|_| crate::store::corrupt("gateway inventory signer"))?;
            v.verify(&key)
                .map_err(|_| crate::store::corrupt("gateway inventory"))?;
            d.verify(&key)
                .map_err(|_| crate::store::corrupt("gateway declaration"))?;
            Ok(v)
        })
        .collect()
}
/// Renew an inventory wherever this device carries it. A recording proposal
/// binds its destination independently of the accompanying inventory’s issue time.
pub(crate) fn prepare(
    ctx: &Ctx<'_>,
    record: &crate::space::SpaceRecord,
    name: &str,
    bytes: &[u8],
    prior: &mut rtk_types::Timestamp,
) -> Result<Option<Vec<u8>>> {
    if name == CONTROL {
        let Some(updated) = renew_inventory(ctx, record, rtk_codec::from_slice(bytes)?, prior)?
        else {
            return Ok(None);
        };
        return Ok(Some(rtk_codec::to_vec(&updated)?));
    }
    #[cfg(feature = "calls")]
    if name == crate::calls::CONTROL
        && let Ok(crate::calls::CallCommand::Record(mut proof)) = crate::calls::decode(bytes)
        && let Some(updated) = renew_inventory(ctx, record, proof.inventory.clone(), prior)?
    {
        proof.inventory = updated;
        return Ok(Some(rtk_codec::to_vec(
            &crate::calls::CallCommand::Record(proof),
        )?));
    }
    Ok(None)
}

fn verify_own(
    ctx: &Ctx<'_>,
    space: SpaceId,
    signed: &Signed<GatewayInventory>,
) -> Result<SequencedDeclaration> {
    let keys = ctx.inner.keys();
    let key = keys.verifying_key();
    signed.verify(&key)?;
    let inventory = &signed.statement;
    let verified = SequencedDeclaration::verify(inventory.declaration.clone(), &key, Seq(0), None)
        .map_err(|e| SdkError::from(e.outcome()))?;
    let d = verified.declaration();
    if d.device != ctx.inner.device || d.member != ctx.principal()? || d.space != space {
        return Err(Outcome::PolicyDenied.into());
    }
    Ok(verified)
}

/// Rebind only this device's signed, still unsealed declaration. An org signature
/// covers the original digest and cannot be renewed by the device (§7.5).
fn renew_inventory(
    ctx: &Ctx<'_>,
    record: &crate::space::SpaceRecord,
    signed: Signed<GatewayInventory>,
    prior: &mut rtk_types::Timestamp,
) -> Result<Option<Signed<GatewayInventory>>> {
    let verified = verify_own(ctx, record.space, &signed)?;
    let d = verified.declaration();
    let mut inventory = signed.statement;
    let keys = ctx.inner.keys();
    // A preceding draft can have been renewed after this one was written.
    // It may already be sequenced or just sealed ahead of us in the same batch.
    let floor = crate::egress::last_issue(ctx, record.space, (d.member, d.device))?
        .map_or(*prior, |old| old.max(*prior));
    let renew = d.issued_at < floor
        || verified.freshness(record.policy.generation, ctx.now.max(d.issued_at))
            != rtk_labels::inventory::DeclarationFreshness::Current;
    if renew {
        if inventory.org_attestation.is_some() || ctx.now < floor {
            return Err(Outcome::PolicyInputStale.into());
        }
        inventory.declaration = Signed::sign(
            EgressDeclaration {
                policy_generation: record.policy.generation,
                issued_at: ctx.now,
                ..inventory.declaration.statement
            },
            keys.signing(),
        )?;
    }
    crate::egress::check_publication(ctx, record.space, &inventory.declaration)?;
    *prior = inventory.declaration.statement.issued_at;
    if !renew {
        return Ok(None);
    }
    Ok(Some(Signed::sign(inventory, keys.signing())?))
}

pub(crate) fn apply(
    ctx: &Ctx<'_>,
    space: SpaceId,
    sender: PrincipalId,
    seq: Seq,
    body: &[u8],
) -> Result<()> {
    let signed: Signed<GatewayInventory> = rtk_codec::from_slice(body)?;
    let value = &signed.statement;
    let d = &value.declaration.statement;
    if d.space != space
        || d.member != sender
        || d.issued_at > ctx.now.saturating_add(crate::governance::CLOCK_SKEW)
        || value.host_parties.len() > 16
    {
        return Err(Outcome::PolicyDenied.into());
    }
    let key = crate::facts::device_key(ctx.tx, ctx.now, &ctx.inner.trust, sender, d.device)?;
    signed.verify(&key)?;
    SequencedDeclaration::verify(value.declaration.clone(), &key, seq, None)
        .map_err(|e| SdkError::from(e.outcome()))?;
    let record = crate::space::load(ctx.tx, space)?;
    let mut host = record.policy.labels.host_parties.clone();
    host.extend(value.host_parties.iter().cloned());
    if d.destinations
        .iter()
        .any(|d| d.placement.host_operated(&host))
    {
        crate::space::host_export_for(&record, sender)?;
    }
    crate::egress::check_publication(ctx, space, &value.declaration)?;
    crate::egress::applied(ctx, space, seq, &value.declaration)?;
    let attestation_key = crate::chain::member_key(ctx.tx, space, sender, d.device)?;
    // A fresh sequenced statement replaces this member's assertions, including
    // conservative observations imported from an inviter (PRD §3.5 input 3, §7.5).
    ctx.tx.put(
        crate::label_state::MEMBER_HOST_PARTIES,
        &attestation_key,
        &value.host_parties,
    )?;
    if let Some(attestation) = &value.org_attestation {
        let org = crate::facts::load(ctx.tx, sender)?
            .ok_or(SdkError::from(Outcome::NotAdmitted))?
            .credential
            .statement
            .org;
        let posture =
            crate::posture::declared(ctx.tx, &ctx.inner.trust, (sender, d.device), ctx.now)?
                .ok_or(SdkError::from(Outcome::PolicyInputStale))?;
        SequencedDeclaration::verify(
            value.declaration.clone(),
            &key,
            seq,
            Some((
                attestation,
                &crate::trust::root(ctx, org)?.key(),
                posture.declaration.enforcement,
                attestation.statement.org_managed_policy,
                &org,
            )),
        )
        .map_err(|e| SdkError::from(e.outcome()))?;
        ctx.tx
            .put("egress-org-attestation", &attestation_key, attestation)?;
    } else {
        ctx.tx.delete("egress-org-attestation", &attestation_key)?;
    }
    ctx.tx.put(
        "egress-sequenced",
        &attestation_key,
        &(seq, &value.declaration),
    )?;
    ctx.tx.put(RECORD, &attestation_key, &signed)
}
