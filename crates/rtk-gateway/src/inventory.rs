//! What every member of a space learns about this gateway (PRD §7.5, §17.4): the gateway and its
//! custodian with their operator and infrastructure, its A2A adapter, its delegates there and the
//! services they are known to use.
use crate::{Declaration, DelegateRegistration, Error, Gateway, Result};
use rtk_sdk::services::{
    labels::inventory::{
        Destination, DestinationId, DestinationKind, EgressDeclaration, Placement,
    },
    proto::BridgeMode,
    types::{
        CustodianClass, DelegateClass, DurationMs, Generation, HasOutcome, OperatingParty, Outcome,
        SpaceId,
    },
};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};

/// A declaration is renewed well before members would call it stale after a day.
const RENEW: DurationMs = DurationMs::from_hours(12);
/// How long a new delegate waits until its space's sequence has the declaration that names it.
const ANNOUNCE: Duration = Duration::from_secs(20);
/// How long the upkeep waits for one space. What is still on its way is waited for again at the
/// next turn, and not queued a second time.
const TURN: Duration = Duration::from_secs(5);

/// A declaration on its way to the members of a space.
pub(crate) struct Queued {
    id: rtk_sdk::OutboxId,
    generation: Generation,
    told: Told,
}
/// What the members of a space are told about this gateway.
#[derive(Clone, PartialEq)]
struct Told {
    destinations: Vec<Destination>,
    unknown: Vec<String>,
    host: BTreeSet<OperatingParty>,
}
pub(crate) type Declarations = tokio::sync::Mutex<BTreeMap<SpaceId, Queued>>;

fn destination(name: String, kind: DestinationKind, placement: Placement) -> Result<Destination> {
    let mut value = Destination {
        id: DestinationId([0; 16]),
        name,
        kind,
        placement,
    };
    value.id = value.expected_id().map_err(|e| Error::from(e.outcome()))?;
    Ok(value)
}

/// Everybody who receives plaintext through this gateway in a space with these delegates.
fn destinations<'a>(
    declaration: &Declaration,
    class: CustodianClass,
    delegates: impl Iterator<Item = &'a DelegateRegistration>,
) -> Result<Vec<Destination>> {
    let own = || declaration.placement();
    let mut values = vec![
        destination(
            rtk_sdk::services::env::log::NOTICE.into(),
            DestinationKind::Telemetry,
            own(),
        )?,
        destination(
            format!("gateway {}", declaration.operator),
            DestinationKind::Gateway,
            own(),
        )?,
        destination(
            format!("custodian {}", declaration.operator),
            DestinationKind::SecretCustodian { class },
            own(),
        )?,
        destination(
            "A2A request/result adapter".into(),
            DestinationKind::Bridge {
                mode: BridgeMode::Mirror,
                platform: "A2A".into(),
            },
            own(),
        )?,
    ];
    for delegate in delegates {
        // This is the credential and read path that the gateway manages. The delegate's own
        // services are declared beside it, where they are known.
        // The members read this name before they agree. It says what was fixed when the delegate was
        // registered. The state of an examination changes, and a new name would ask them again.
        let holder = if delegate.signature_key.is_some() {
            "signs its requests"
        } else {
            "bearer credential, whoever holds it is this delegate"
        };
        let tool = delegate
            .assistant
            .as_ref()
            .map_or("no examined tool", |assistant| assistant.name());
        values.push(destination(
            format!("delegate {} ({holder}; {tool})", delegate.principal),
            DestinationKind::Delegate {
                class: DelegateClass::Gd,
            },
            own(),
        )?);
        for service in &delegate.services {
            values.push(destination(
                service.name.clone(),
                DestinationKind::FetchService,
                Placement::Service {
                    operator: service.operator.clone(),
                    infrastructure: service.infrastructure.clone(),
                },
            )?);
        }
    }
    let unique: BTreeMap<_, _> = values.into_iter().map(|value| (value.id, value)).collect();
    Ok(unique.into_values().collect())
}

impl Gateway {
    /// The declaration this gateway asks to join `space` with. Its approver and every member read
    /// it before the gateway is admitted. The endpoint signs it again for the policy generation
    /// that the invitation names.
    pub(crate) fn join_declaration(&self, space: SpaceId) -> Result<EgressDeclaration> {
        Ok(EgressDeclaration {
            space,
            member: self.principal,
            device: self.declaration.device,
            policy_generation: Generation(0),
            issued_at: self.endpoint.now(),
            refresh_interval: DurationMs::from_days(1),
            destinations: destinations(
                &self.declaration,
                self.custodian.class(),
                std::iter::empty(),
            )?,
            persists_plaintext_to_disk: true,
            user_backup: false,
            backup_includes_custodian_keys: false,
            unmediated_paths: vec![rtk_sdk::GATEWAY_UNMEDIATED_PATH.into()],
            unknown_paths: Vec::new(),
        })
    }

    /// Publish what is true now in every space this gateway belongs to, where the members were
    /// last told something else, told it under an older policy, or told it long ago. One space's
    /// refusal does not hold up the others; the first is returned.
    pub(crate) async fn publish_inventory(&self) -> Result<()> {
        // A delegate is announcing a change. Reconcile on the next feed turn
        // instead of waiting behind its broker acknowledgment.
        let Ok(mut queued) = self.declarations.try_lock() else {
            return Ok(());
        };
        let registrations = self.auth.registrations().await?;
        let host = self.endpoint.broker_operating_parties().await?;
        let mut failure = None;
        for space in self.spaces().await? {
            let told = self.told(&registrations, space, host.clone())?;
            if let Err(error) = self.publish(&mut queued, space, told, TURN).await {
                failure.get_or_insert(error);
            }
        }
        failure.map_or(Ok(()), Err)
    }

    /// Let `delegate` in: the members of its space are told about it first (§7.10), and no list
    /// without it goes out before it is registered.
    pub(crate) async fn admit_delegate(
        &self,
        delegate: DelegateRegistration,
        token: rtk_sdk::services::policy::CapabilityToken,
    ) -> Result<()> {
        if !delegate.gifts.is_empty()
            && self.custodian.class() == rtk_sdk::services::types::CustodianClass::Sc3
        {
            return Err(Outcome::UnsupportedForReachClass.into());
        }
        let mut queued = self.declarations.lock().await;
        let check = rtk_sdk::services::policy::CapabilityToken::from_bytes(token.to_bytes())
            .map_err(|e| Error::from(e.outcome()))?;
        if let Err(error) = self.auth.registration(delegate.clone(), check, false).await {
            use rtk_sdk::services::env::log::{Step, note};
            note!(
                Refused,
                Step::Gateway,
                "delegate cannot be announced",
                outcome = error.outcome
            );
            return Err(error);
        }
        let mut registrations = self.auth.registrations().await?;
        registrations.push(delegate.clone());
        let host = self.endpoint.broker_operating_parties().await?;
        let told = self.told(&registrations, delegate.space, host)?;
        self.publish(&mut queued, delegate.space, told, ANNOUNCE)
            .await?;
        self.auth.register(delegate, token).await
    }

    fn told(
        &self,
        registrations: &[DelegateRegistration],
        space: SpaceId,
        host: BTreeSet<OperatingParty>,
    ) -> Result<Told> {
        let here = || registrations.iter().filter(|item| item.space == space);
        // The unnamed ones are said to be unknown: silence would read as nobody (§7.5).
        let unnamed = here().any(|delegate| delegate.services.is_empty());
        Ok(Told {
            destinations: destinations(&self.declaration, self.custodian.class(), here())?,
            unknown: unnamed
                .then(|| rtk_sdk::GATEWAY_UNNAMED_SERVICES.to_owned())
                .into_iter()
                .collect(),
            host,
        })
    }

    async fn publish(
        &self,
        queued: &mut BTreeMap<SpaceId, Queued>,
        space: SpaceId,
        told: Told,
        wait: Duration,
    ) -> Result<()> {
        let generation = self.endpoint.space_info(space).await?.policy_generation;
        let now = self.endpoint.now();
        let current = self
            .endpoint
            .gateway_inventories(space)
            .await?
            .into_iter()
            .any(|inventory| {
                let held = &inventory.declaration.statement;
                held.device == self.declaration.device
                    && held.policy_generation == generation
                    && held.destinations == told.destinations
                    && held.unknown_paths == told.unknown
                    && inventory.host_parties == told.host
                    && now.saturating_since(held.issued_at) < RENEW
            });
        if current {
            queued.remove(&space);
            return Ok(());
        }
        let under_way = match queued.get(&space) {
            Some(sent) if sent.generation == generation && sent.told == told => matches!(
                self.endpoint.outbox_status(sent.id).await,
                Ok(rtk_sdk::OutboxStatus::Queued | rtk_sdk::OutboxStatus::Held(_))
            )
            .then_some(sent.id),
            _ => None,
        };
        let id = match under_way {
            Some(id) => id,
            None => {
                let id = self
                    .endpoint
                    .publish_gateway_paths(
                        space,
                        told.destinations.clone(),
                        told.unknown.clone(),
                        told.host.clone(),
                    )
                    .await?;
                queued.insert(
                    space,
                    Queued {
                        id,
                        generation,
                        told,
                    },
                );
                id
            }
        };
        self.broker.wait_accepted(id, wait).await?;
        self.broker.register_endpoint_state().await?;
        Ok(())
    }

    /// End the delegates of every space this gateway no longer belongs to. The SDK refuses their
    /// operations from the moment the gateway is removed; this takes their credentials away too,
    /// so that a later stay in the space starts without them.
    pub(crate) async fn end_orphans(&self) -> Result<()> {
        let joined = self.spaces().await?;
        let served: BTreeSet<_> = self
            .auth
            .registered(false)
            .await?
            .into_iter()
            .map(|delegate| delegate.space)
            .filter(|space| !joined.contains(space))
            .collect();
        for space in served {
            // A space that is being repaired or left is not gone yet.
            let gone = match self.endpoint.space_info(space).await {
                Ok(info) => info.state == rtk_sdk::SpaceState::Removed,
                Err(error) if error.outcome() == Outcome::NotFound => true,
                Err(error) => return Err(error.into()),
            };
            if gone {
                self.auth.end_space(space).await?;
            }
        }
        Ok(())
    }

    async fn spaces(&self) -> Result<Vec<SpaceId>> {
        joined(&self.endpoint).await
    }
}

/// The spaces this gateway is a member of now.
async fn joined(endpoint: &rtk_sdk::Endpoint) -> Result<Vec<SpaceId>> {
    let mut joined = Vec::new();
    for space in endpoint.spaces().await? {
        match endpoint.space_info(space).await {
            Ok(info) if info.state == rtk_sdk::SpaceState::Active => joined.push(space),
            Ok(_) => {}
            Err(error) if error.outcome() == Outcome::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(joined)
}

/// Leave every space that keeps out a gateway which runs at `placement` (§3.4 path 4, §13.6). A
/// gateway that its operator moved to the host's side, or whose host changed hands, goes by itself
/// and does not wait to be removed. One space that cannot be left holds up no other; the first
/// failure is returned. The leave goes out with the session's next flush.
pub(crate) async fn leave_unfit_spaces(
    endpoint: &rtk_sdk::Endpoint,
    placement: &Placement,
) -> Result<()> {
    let mut failure = None;
    for space in joined(endpoint).await? {
        let left = async {
            if endpoint
                .must_leave_for_placement(space, placement.clone())
                .await?
            {
                endpoint.request_space_leave(space).await?;
                crate::session::report(
                    "left a space that keeps out a gateway on the host's side",
                    &Outcome::NotAdmitted,
                );
            }
            Ok::<_, Error>(())
        };
        if let Err(error) = left.await {
            failure.get_or_insert(error);
        }
    }
    failure.map_or(Ok(()), Err)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rtk_sdk::services::types::{DeviceId, Timestamp};

    #[test]
    fn a_joining_gateway_names_its_operator_and_infrastructure() {
        let declaration = Declaration {
            device: DeviceId::from_bytes([1; 16]),
            operator: "Acme Gateways".parse().unwrap(),
            infrastructure: "Acme account".parse().unwrap(),
            at: Timestamp::UNIX_EPOCH,
        };
        let shown = destinations(&declaration, CustodianClass::Sc3, std::iter::empty()).unwrap();
        assert!(
            shown
                .iter()
                .any(|item| item.kind == DestinationKind::Gateway)
        );
        assert!(
            shown
                .iter()
                .all(|item| item.placement == declaration.placement())
        );
    }
}
