//! §7.5/§17.4: gateway and A2A plaintext recipients are signed, sequenced declarations.
use crate::endpoint::Ctx;
use crate::{Compose, Endpoint, OutboxId, Result, SdkError};
use rtk_crypto::{KeyClass, StatementClass};
use rtk_labels::inventory::{Destination, EgressDeclaration, SequencedDeclaration};
use rtk_proto::{Signed, Statement};
use rtk_types::{HasOutcome, OperatingParty, Outcome, PrincipalId, Seq, SpaceId};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
pub(crate) const CONTROL: &str = "rtk-sdk.gateway-inventory";
const RECORD: &str = "gateway-inventory";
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
        self.publish_destination(space, destination, removed).await
    }

    /// Declare that this member hands content of `space` to delegates of `class` on its own
    /// machine (§12.5). A class stays declared once it was: a member that uses short-lived
    /// delegates does not announce each one. `None` when it is declared already.
    pub async fn publish_delegate_class(
        &self,
        space: SpaceId,
        class: rtk_types::DelegateClass,
    ) -> Result<Option<OutboxId>> {
        let mut destination = Destination {
            id: rtk_labels::inventory::DestinationId([0; 16]),
            name: format!("local delegates of class {class}"),
            kind: rtk_labels::inventory::DestinationKind::Delegate { class },
            placement: rtk_labels::inventory::Placement::EndpointLocal,
        };
        destination.id = destination
            .expected_id()
            .map_err(|error| SdkError::from(error.outcome()))?;
        let id = destination.id;
        let declared = self
            .run(move |ctx| {
                Ok(records(ctx, space)?.iter().any(|inventory| {
                    let declaration = &inventory.statement.declaration.statement;
                    declaration.device == ctx.inner.device
                        && declaration.destinations.iter().any(|held| held.id == id)
                }))
            })
            .await?;
        if declared {
            return Ok(None);
        }
        self.publish_destination(space, destination, false)
            .await
            .map(Some)
    }

    /// Republish this device's declaration with one destination added or removed.
    async fn publish_destination(
        &self,
        space: SpaceId,
        destination: Destination,
        removed: bool,
    ) -> Result<OutboxId> {
        self.run_changed(move |ctx| {
            let record = crate::space::load(ctx.tx, space)?;
            let old = records(ctx, space)?.into_iter().find(|inventory| {
                inventory.statement.declaration.statement.device == ctx.inner.device
            });
            let mut destinations = old
                .as_ref()
                .map(|inventory| {
                    inventory
                        .statement
                        .declaration
                        .statement
                        .destinations
                        .clone()
                })
                .unwrap_or_default();
            destinations.retain(|current| current.id != destination.id);
            if !removed {
                destinations.push(destination);
            }
            let declaration = Signed::sign(
                EgressDeclaration {
                    space,
                    member: ctx.principal()?,
                    device: ctx.inner.device,
                    policy_generation: record.policy.generation,
                    issued_at: ctx.now,
                    refresh_interval: rtk_types::DurationMs::from_days(1),
                    destinations,
                    persists_plaintext_to_disk: old.as_ref().is_some_and(|inventory| {
                        inventory
                            .statement
                            .declaration
                            .statement
                            .persists_plaintext_to_disk
                    }),
                    user_backup: old.as_ref().is_some_and(|inventory| {
                        inventory.statement.declaration.statement.user_backup
                    }),
                    backup_includes_custodian_keys: old.as_ref().is_some_and(|inventory| {
                        inventory
                            .statement
                            .declaration
                            .statement
                            .backup_includes_custodian_keys
                    }),
                    unmediated_paths: old
                        .as_ref()
                        .map(|inventory| {
                            inventory
                                .statement
                                .declaration
                                .statement
                                .unmediated_paths
                                .clone()
                        })
                        .unwrap_or_default(),
                    unknown_paths: old
                        .as_ref()
                        .map(|inventory| {
                            inventory
                                .statement
                                .declaration
                                .statement
                                .unknown_paths
                                .clone()
                        })
                        .unwrap_or_default(),
                },
                ctx.inner.keys().signing(),
            )?;
            crate::egress::check_publication(ctx, space, &declaration)?;
            let inventory = Signed::sign(
                GatewayInventory {
                    org_attestation: None,
                    declaration,
                    host_parties: old
                        .map(|inventory| inventory.statement.host_parties)
                        .unwrap_or_default(),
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
        self.run_changed(move |ctx| {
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
            let declaration = Signed::sign(
                EgressDeclaration {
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
                },
                ctx.inner.keys().signing(),
            )?;
            SequencedDeclaration::verify(
                declaration.clone(),
                &ctx.inner.keys().verifying_key(),
                Seq(0),
                None,
            )
            .map_err(|e| SdkError::from(e.outcome()))?;
            crate::egress::check_publication(ctx, space, &declaration)?;
            let inventory = Signed::sign(
                GatewayInventory {
                    declaration,
                    host_parties,
                    org_attestation: None,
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
/// Rebind only this device's signed, still unsealed declaration. An org signature
/// covers the original digest and cannot be renewed by the device (§7.5).
pub(crate) fn prepare(
    ctx: &Ctx<'_>,
    record: &crate::space::SpaceRecord,
    bytes: &[u8],
    prior: &mut rtk_types::Timestamp,
) -> Result<Option<Vec<u8>>> {
    let signed: Signed<GatewayInventory> = rtk_codec::from_slice(bytes)?;
    let keys = ctx.inner.keys();
    let key = keys.verifying_key();
    signed.verify(&key)?;
    let mut inventory = signed.statement;
    let verified = SequencedDeclaration::verify(inventory.declaration.clone(), &key, Seq(0), None)
        .map_err(|e| SdkError::from(e.outcome()))?;
    let d = verified.declaration();
    if d.device != ctx.inner.device || d.member != ctx.principal()? || d.space != record.space {
        return Err(Outcome::PolicyDenied.into());
    }
    // A preceding draft can have been renewed after this one was written.
    // It may already be sequenced or just sealed ahead of us in the same batch.
    let floor = crate::egress::last_issue(ctx, record.space, d.device)?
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
    Ok(Some(rtk_codec::to_vec(&Signed::sign(
        inventory,
        keys.signing(),
    )?)?))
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
    if let Some(attestation) = &value.org_attestation {
        let org = crate::facts::load(ctx.tx, sender)?
            .ok_or(SdkError::from(Outcome::NotAdmitted))?
            .credential
            .statement
            .org;
        let posture = crate::posture::declared(ctx.tx, &ctx.inner.trust, d.device, ctx.now)?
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
        &[space.as_bytes().as_slice(), d.device.as_bytes()].concat(),
        &(seq, &value.declaration),
    )?;
    ctx.tx.put(
        RECORD,
        &[space.as_bytes().as_slice(), d.device.as_bytes()].concat(),
        &signed,
    )
}
