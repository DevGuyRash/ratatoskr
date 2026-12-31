//! §7.5/§17.4: gateway and A2A plaintext recipients are signed, sequenced declarations.
use crate::endpoint::Ctx;
use crate::{Compose, Endpoint, OutboxId, Result, SdkError};
use rtk_crypto::{KeyClass, StatementClass};
use rtk_env::log::{Step, note};
use rtk_labels::inventory::{
    Destination, DestinationId, EgressDeclaration, OrgEgressAttestation, OrgEvidence, OrgSignature,
    SequencedDeclaration,
};
use rtk_proto::{Signed, Statement};
use rtk_types::{Generation, HasOutcome, OperatingParty, Outcome, PrincipalId, Seq, SpaceId};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
pub(crate) const CONTROL: &str = "rtk-sdk.gateway-inventory";
const RECORD: &str = "gateway-inventory";
/// Per space: the declared recipients that keep plaintext on this disk, when nothing but them
/// makes this device declare that it does.
const PERSISTING: &str = "egress-persisting";
/// Per space: what this device's organization last signed of its declaration (§7.5). Every
/// declaration that says the same carries it.
const ORG_SIGNED: &str = "egress-org-signed";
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

    pub org_attestation: Option<Signed<OrgEgressAttestation>>,
}
// PRD §4.2 / §22.8: this changed record has an explicit version. RCE defaults cannot
// migrate a signed field layout; legacy records are refused before decoding the payload.
#[derive(Serialize, Deserialize)]
#[serde(remote = "GatewayInventory")]
struct GatewayInventoryFieldsV2 {
    declaration: Signed<EgressDeclaration>,
    host_parties: BTreeSet<OperatingParty>,
    org_attestation: Option<Signed<OrgEgressAttestation>>,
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
    // The Welcome can supply the device's own admission declaration before
    // it has published a standalone gateway inventory.
    let Some(own) = crate::egress::declarations(ctx, space)?
        .into_iter()
        .find(|d| d.declaration().device == ctx.inner.device)
    else {
        return Ok(None);
    };
    let host_parties = records(ctx, space)?
        .into_iter()
        .find(|v| v.statement.declaration.statement.device == ctx.inner.device)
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
        self.queue_signed(ctx, Vec::new())
    }

    fn queue_signed(
        self,
        ctx: &mut Ctx<'_>,
        signatures: Vec<Signed<OrgEgressAttestation>>,
    ) -> Result<OutboxId> {
        ctx.tx.put(
            PERSISTING,
            self.declaration.space.as_bytes(),
            &self.persisting,
        )?;
        queue(ctx, self.declaration, self.host_parties, signatures)
    }
}

/// When this endpoint first saw that its declaration names an older policy generation.
const OUTDATED: &str = "egress-declaration-outdated";
/// How long the devices of a space take to declare again after its policy changed.
const AFTER_POLICY: rtk_types::DurationMs = rtk_types::DurationMs::from_mins(10);

/// What of the declaration only somebody can state, and nothing here can compute: which model reads
/// what this device reads (§7.5).
pub enum StatedModel {
    /// It runs on this machine.
    Local,
    Provider(String),
}

impl StatedModel {
    fn destination(&self) -> Result<Destination> {
        use rtk_labels::inventory::{DestinationKind, Placement};
        let (name, placement) = match self {
            Self::Local => ("local model".to_owned(), Placement::EndpointLocal),
            Self::Provider(name) => {
                let operator = name
                    .parse::<OperatingParty>()
                    .map_err(|_| SdkError::from(Outcome::Malformed))?;
                (
                    name.clone(),
                    Placement::Service {
                        operator: Some(operator),
                        infrastructure: None,
                    },
                )
            }
        };
        let mut model = Destination {
            id: DestinationId([0; 16]),
            name,
            kind: DestinationKind::ModelProvider {
                fallback: false,
                speech_or_realtime: false,
            },
            placement,
        };
        model.id = model
            .expected_id()
            .map_err(|error| SdkError::from(error.outcome()))?;
        Ok(model)
    }
}

/// What this device has not told `space` yet (§7.5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Undeclared {
    /// It never declared anything here. Otherwise the declaration is out of date and this device
    /// renews it by itself.
    pub never: bool,
    /// What the declaration would name without anybody stating it.
    pub known: Vec<String>,
}

fn is_model(destination: &Destination) -> bool {
    matches!(
        destination.kind,
        rtk_labels::inventory::DestinationKind::ModelProvider { .. }
    )
}

/// What runs here now decides about everything this program starts and ends itself. The delegates,
/// the moderator and the diagnostics are read when the declaration is queued. What somebody stated
/// stays as it is.
fn recompute(ctx: &Ctx<'_>, draft: &mut Draft) -> Result<()> {
    let space = draft.declaration.space;
    let mut gone = crate::registrations::ended(ctx, space)?;
    let me = ctx.principal()?;
    let standing: BTreeSet<_> = crate::bridge_approval::standing(ctx, space)?
        .into_iter()
        .map(|row| row.attachment.registration)
        .collect();
    let bridges: Vec<_> = crate::bridge_approval::held(ctx.tx, space)?
        .into_values()
        .filter(|row| row.attachment.bridge == me)
        .collect();
    for destination in &draft.declaration.destinations {
        if let rtk_labels::inventory::DestinationKind::Bridge { platform, .. } = &destination.kind {
            let mut attached = bridges
                .iter()
                .filter(|row| row.attachment.platform == *platform)
                .peekable();
            if attached.peek().is_some()
                && !attached.any(|row| standing.contains(&row.attachment.registration))
            {
                gone.insert(destination.id);
            }
        }
    }
    let gone: Vec<_> = gone.into_iter().collect();
    draft.replace(&gone, [], None);
    Ok(())
}

/// A part of `window` that differs between the devices of a space and between renewals, so that they
/// don't all write in the same minute.
fn spread(
    ctx: &Ctx<'_>,
    d: &EgressDeclaration,
    window: rtk_types::DurationMs,
) -> Result<rtk_types::DurationMs> {
    let digest = rtk_crypto::sha256(&rtk_codec::to_vec(&(
        d.space,
        ctx.inner.device,
        d.issued_at,
        d.policy_generation,
    ))?);
    let mut first = [0; 8];
    first.copy_from_slice(&digest[..8]);
    Ok(rtk_types::DurationMs::from_millis(
        u64::from_be_bytes(first) % window.as_millis().max(1),
    ))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Need {
    /// The space has a current one, or one is on its way.
    None,
    /// It is current still, and its turn has come.
    Turn,
    /// Nothing this device sends should go before it.
    Now,
}

/// Whether this device's declaration in `space` has to be renewed. A device that declared nothing
/// has nothing to renew: an empty list would be a claim nobody made.
fn need(ctx: &Ctx<'_>, space: SpaceId) -> Result<Need> {
    let key = [space.as_bytes().as_slice(), ctx.inner.device.as_bytes()].concat();
    let Some((_, held)) = ctx
        .tx
        .get::<(Seq, Signed<EgressDeclaration>)>("egress-sequenced", &key)?
    else {
        return Ok(Need::None);
    };
    let d = &held.statement;
    let age = ctx.now.saturating_since(d.issued_at);
    let need = if age > d.refresh_interval
        || d.policy_generation != crate::space::load(ctx.tx, space)?.policy.generation
    {
        Need::Now
    } else {
        let part = |of| rtk_types::DurationMs::from_millis(d.refresh_interval.as_millis() / of);
        if age < part(2).saturating_add(spread(ctx, d, part(4))?) {
            return Ok(Need::None);
        }
        Need::Turn
    };
    // A queued one gets its date and generation when it is sealed ([`prepare`]).
    let queued = draft(ctx, space)?.is_some_and(|draft| draft.pending.is_some());
    Ok(if queued { Need::None } else { need })
}

fn renew(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<OutboxId> {
    crate::facts::require_fresh_in(ctx, space)?;
    let mut draft = Draft::for_edit(ctx, space)?;
    recompute(ctx, &mut draft)?;
    ctx.tx.delete(OUTDATED, space.as_bytes())?;
    let id = draft.queue(ctx)?;
    tracing::info!(target: "rtk_sdk", %space, "declared again where the content of this space goes from here");
    Ok(id)
}

/// Whoever was away, or whose space has a new policy, declares again before it says anything there.
/// What it says does not wait for a declaration that cannot be made now: the upkeep repeats it.
pub(crate) fn before_sending(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<()> {
    if ctx.preview.is_some() || need(ctx, space)? != Need::Now {
        return Ok(());
    }
    ctx.tx.raw().execute_batch("SAVEPOINT declare_again")?;
    let renewed = crate::receive::verdict(renew(ctx, space))?;
    if let Err(outcome) = &renewed {
        ctx.tx.raw().execute_batch("ROLLBACK TO declare_again")?;
        tracing::info!(target: "rtk_sdk", %space, %outcome, "this device's declaration stays out of date for now");
    }
    ctx.tx.raw().execute_batch("RELEASE declare_again")?;
    Ok(())
}

/// What the space is missing of this device, for whoever looks at it.
fn undeclared(ctx: &Ctx<'_>, space: SpaceId) -> Result<Option<Undeclared>> {
    let held = draft(ctx, space)?;
    if held.as_ref().is_some_and(|held| held.pending.is_some()) {
        return Ok(None);
    }
    if held.is_some() && need(ctx, space)? != Need::Now {
        return Ok(None);
    }
    let never = held.is_none();
    let mut draft = Draft::for_edit(ctx, space)?;
    recompute(ctx, &mut draft)?;
    let record = crate::space::load(ctx.tx, space)?;
    let route = record.policy.moderator_route(ctx.now)?;
    draft.replace(&[], route, None);
    crate::local_delegate::reconcile(ctx, &mut draft.declaration)?;
    let declaration = crate::egress::with_diagnostics(draft.declaration)?;
    Ok(Some(Undeclared {
        never,
        known: declaration
            .destinations
            .iter()
            .map(Destination::display_name)
            .collect(),
    }))
}

/// Queue a declaration its caller wrote whole. What it says of this disk then stands whatever
/// recipient goes.
pub(crate) fn queue_whole(
    ctx: &mut Ctx<'_>,
    declaration: EgressDeclaration,
    host_parties: BTreeSet<OperatingParty>,
    org_attestation: Option<Signed<OrgEgressAttestation>>,
) -> Result<OutboxId> {
    persists_whatever_goes(ctx, declaration.space)?;
    queue(
        ctx,
        declaration,
        host_parties,
        org_attestation.into_iter().collect(),
    )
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

/// Whether the organization of this device signed what `declaration` says, for now or longer. What
/// the device runs its agents in is for the readers to look at: it can change after this is sent.
fn covers(
    ctx: &Ctx<'_>,
    declaration: &EgressDeclaration,
    attestation: &Signed<OrgEgressAttestation>,
) -> Result<OrgSignature> {
    let org = ctx.identity()?.credential.statement.org;
    OrgEvidence {
        attestation,
        org,
        key: &crate::trust::root(ctx, org)?.key(),
        class: Some(rtk_types::EnforcementClass::X2),
        now: ctx.now,
    }
    .standing(declaration)
    .map_err(|error| error.outcome().into())
}

/// The organization's signature that goes with `declaration`. One of those `given` now has to cover
/// all this device declares. The one kept from before goes along whatever it is worth by now: every
/// reader says so ([`OrgSignature`]), and the room sees why the declaration is no longer enforced.
fn org_signed(
    ctx: &Ctx<'_>,
    declaration: &EgressDeclaration,
    given: Vec<Signed<OrgEgressAttestation>>,
) -> Result<Option<Signed<OrgEgressAttestation>>> {
    let space = declaration.space;
    let mut refused = None;
    for attestation in given {
        let standing = covers(ctx, declaration, &attestation)?;
        if standing == OrgSignature::Counts {
            note!(
                Info,
                Step::Disclosure,
                "the organization signed what this device declares",
                space,
                expires = attestation.statement.expires
            );
            ctx.tx.put(ORG_SIGNED, space.as_bytes(), &attestation)?;
            return Ok(Some(attestation));
        }
        // An expired one covers it, so that is the news.
        if standing == OrgSignature::Expired || refused.is_none() {
            refused = Some(standing);
        }
    }
    if let Some(standing) = refused {
        note!(
            Refused,
            Step::Disclosure,
            "an organization's signature covers exactly what this device declares, and is in force",
            space,
            expired = standing == OrgSignature::Expired,
            says_the_same = standing != OrgSignature::OtherContent
        );
        return Err(match standing {
            OrgSignature::Expired => Outcome::PolicyInputStale,
            _ => Outcome::PolicyDenied,
        }
        .into());
    }
    let held: Option<Signed<OrgEgressAttestation>> = ctx.tx.get(ORG_SIGNED, space.as_bytes())?;
    if let Some(held) = &held {
        let standing = covers(ctx, declaration, held)?;
        if standing != OrgSignature::Counts {
            note!(
                Warn,
                Step::Disclosure,
                "the organization has to sign this device's declaration again",
                space,
                expired = standing == OrgSignature::Expired,
                says_the_same = standing != OrgSignature::OtherContent
            );
        }
    }
    Ok(held)
}

fn queue(
    ctx: &mut Ctx<'_>,
    mut declaration: EgressDeclaration,
    host_parties: BTreeSet<OperatingParty>,
    signatures: Vec<Signed<OrgEgressAttestation>>,
) -> Result<OutboxId> {
    let space = declaration.space;
    let record = crate::space::load(ctx.tx, space)?;
    if let Some(route) = record.policy.moderator_route(ctx.now)?
        && !declaration.destinations.iter().any(|d| d.id == route.id)
    {
        declaration.destinations.push(route);
    }
    crate::local_delegate::reconcile(ctx, &mut declaration)?;
    let declaration = crate::egress::with_diagnostics(declaration)?;
    let org_attestation = org_signed(ctx, &declaration, signatures)?;
    let declaration = Signed::sign(declaration, ctx.inner.keys().signing())?;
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
    /// Declare anew from what runs here now (§7.5). With `models`, what somebody states of the
    /// models that read here replaces what was stated before; an empty list says that none does.
    /// Without it, and with nothing declared before, there is nothing to renew. `signatures` are
    /// what this device's organization signed, one of which has to cover the whole.
    pub async fn declare_egress(
        &self,
        space: SpaceId,
        models: Option<Vec<StatedModel>>,
        signatures: Vec<Signed<OrgEgressAttestation>>,
    ) -> Result<OutboxId> {
        let models = models
            .map(|models| {
                models
                    .iter()
                    .map(StatedModel::destination)
                    .collect::<Result<Vec<_>>>()
            })
            .transpose()?;
        self.change_disclosing(move |ctx| {
            crate::facts::require_fresh_in(ctx, space)?;
            if models.is_none() && draft(ctx, space)?.is_none() {
                return Err(Outcome::PolicyInputStale.into());
            }
            let mut draft = Draft::for_edit(ctx, space)?;
            recompute(ctx, &mut draft)?;
            if let Some(models) = models {
                let before: Vec<_> = draft
                    .declaration
                    .destinations
                    .iter()
                    .filter(|destination| is_model(destination))
                    .map(|destination| destination.id)
                    .collect();
                draft.replace(&before, models, None);
            }
            draft.queue_signed(ctx, signatures)
        })
        .await
    }

    /// What the members of `space` are not told of this device: where what it reads goes. `None`
    /// once its declaration is current or on its way.
    pub async fn undeclared_egress(&self, space: SpaceId) -> Result<Option<Undeclared>> {
        self.inspect(move |ctx| undeclared(ctx, space)).await
    }

    /// Renew this device's declarations whose turn has come (§7.5): one that gets old at a time of
    /// its own, one of an older policy generation within [`AFTER_POLICY`]. One space's fault never
    /// stops the others.
    pub async fn maintain_declarations(&self) -> Result<()> {
        for space in self.spaces().await? {
            let renewed = self
                .change_disclosing(move |ctx| {
                    if crate::space::load(ctx.tx, space)?.state != crate::SpaceState::Active {
                        return Ok(());
                    }
                    match need(ctx, space)? {
                        Need::None => return Ok(()),
                        Need::Turn => {}
                        Need::Now => {
                            let generation = crate::space::load(ctx.tx, space)?.policy.generation;
                            let noticed = ctx
                                .tx
                                .get::<(Generation, rtk_types::Timestamp)>(
                                    OUTDATED,
                                    space.as_bytes(),
                                )?
                                .filter(|(of, at)| *of == generation && *at <= ctx.now);
                            let Some((_, at)) = noticed else {
                                return ctx.tx.put(
                                    OUTDATED,
                                    space.as_bytes(),
                                    &(generation, ctx.now),
                                );
                            };
                            let held = draft(ctx, space)?.ok_or(Outcome::PolicyInputStale)?;
                            let wait = spread(ctx, &held.declaration, AFTER_POLICY)?;
                            if ctx.now.saturating_since(at) < wait {
                                return Ok(());
                            }
                        }
                    }
                    renew(ctx, space).map(drop)
                })
                .await;
            if let Err(error) = renewed {
                tracing::warn!(
                    target: "rtk_sdk",
                    %space,
                    outcome = %rtk_types::HasOutcome::outcome(&error),
                    "this device's declaration was not renewed"
                );
            }
        }
        Ok(())
    }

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

/// Rebind only this device's signed, still unsealed declaration. What it says stays the same, so
/// its organization's signature stays with it until that expires (§7.5).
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
    let floor = crate::egress::last_issue(ctx, record.space, d.device)?
        .map_or(*prior, |old| old.max(*prior));
    let renew = d.issued_at < floor
        || verified.freshness(record.policy.generation, ctx.now.max(d.issued_at))
            != rtk_labels::inventory::DeclarationFreshness::Current;
    if renew {
        if ctx.now < floor {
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
    let attestation_key = [space.as_bytes().as_slice(), d.device.as_bytes()].concat();
    // A fresh sequenced statement replaces this member's assertions, including
    // conservative observations imported from an inviter (PRD §3.5 input 3, §7.5).
    ctx.tx.put(
        crate::label_state::MEMBER_HOST_PARTIES,
        &attestation_key,
        &value.host_parties,
    )?;
    // Whoever reads it judges what it is worth at that time ([`crate::egress::declarations`]). The
    // member's own statement never depends on it.
    if let Some(attestation) = &value.org_attestation {
        ctx.tx
            .put("egress-org-attestation", &attestation_key, attestation)?;
    } else {
        ctx.tx.delete("egress-org-attestation", &attestation_key)?;
    }
    ctx.tx.put(
        "egress-sequenced",
        &[space.as_bytes().as_slice(), d.device.as_bytes()].concat(),
        &(seq, &value.declaration),
    )?;
    ctx.tx.put(
        RECORD,
        &[space.as_bytes().as_slice(), d.device.as_bytes()].concat(),
        &signed,
    )
}
