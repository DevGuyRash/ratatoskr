//! What every member of a space learns about this gateway (PRD §7.5, §17.4): the gateway and its
//! custodian with their operator and infrastructure, its A2A adapter, its delegates there and the
//! services they are known to use.
use crate::{Declaration, DelegateRegistration, Error, Gateway, Result};
use rtk_sdk::services::{
    labels::inventory::{
        Destination, DestinationId, DestinationKind, EgressDeclaration, Placement,
    },
    proto::BridgeMode,
    types::{CustodianClass, DelegateClass, DurationMs, Generation, HasOutcome, Outcome, SpaceId},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};

/// A declaration is renewed well before members would call it stale after a day.
const RENEW: DurationMs = DurationMs::from_hours(12);
const WAIT: Duration = Duration::from_secs(30);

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
    delegates: impl Iterator<Item = &'a DelegateRegistration>,
) -> Result<Vec<Destination>> {
    let own = || declaration.placement();
    let mut values = vec![
        destination(
            format!("gateway {}", declaration.operator),
            DestinationKind::Gateway,
            own(),
        )?,
        destination(
            format!("custodian {}", declaration.operator),
            DestinationKind::SecretCustodian {
                class: CustodianClass::Sc3,
            },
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
        values.push(destination(
            format!("delegate {}", delegate.principal),
            DestinationKind::Delegate {
                class: DelegateClass::Gd,
            },
            own(),
        )?);
        for service in &delegate.services {
            values.push(destination(
                service.clone(),
                DestinationKind::FetchService,
                Placement::Service {
                    operator: None,
                    infrastructure: None,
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
            destinations: destinations(&self.declaration, std::iter::empty())?,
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
        let registrations = self.auth.registrations().await?;
        self.publish(&registrations, &self.spaces().await?).await
    }

    /// Tell the members of its space about a delegate that is about to get its credential.
    pub(crate) async fn announce(&self, delegate: &DelegateRegistration) -> Result<()> {
        let mut registrations = self.auth.registrations().await?;
        registrations.push(delegate.clone());
        self.publish(&registrations, &[delegate.space]).await
    }

    async fn publish(
        &self,
        registrations: &[DelegateRegistration],
        spaces: &[SpaceId],
    ) -> Result<()> {
        let host = self.endpoint.broker_operating_parties().await?;
        let mut failure = None;
        for &space in spaces {
            let wanted = destinations(
                &self.declaration,
                registrations.iter().filter(|item| item.space == space),
            )?;
            if let Err(error) = self.publish_space(space, wanted, host.clone()).await {
                failure.get_or_insert(error);
            }
        }
        failure.map_or(Ok(()), Err)
    }

    async fn publish_space(
        &self,
        space: SpaceId,
        wanted: Vec<Destination>,
        host: BTreeSet<rtk_sdk::services::types::OperatingParty>,
    ) -> Result<()> {
        let generation = self.endpoint.space_info(space).await?.policy_generation;
        let now = self.endpoint.now();
        let current = self
            .endpoint
            .gateway_inventories(space)
            .await?
            .into_iter()
            .any(|inventory| {
                let told = &inventory.declaration.statement;
                told.device == self.declaration.device
                    && told.policy_generation == generation
                    && told.destinations == wanted
                    && inventory.host_parties == host
                    && now.saturating_since(told.issued_at) < RENEW
            });
        if current {
            return Ok(());
        }
        let id = self
            .endpoint
            .publish_gateway_inventory(space, wanted, host)
            .await?;
        self.broker.wait_accepted(id, WAIT).await?;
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
            .registrations()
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

    /// The spaces this gateway is a member of now.
    pub(crate) async fn spaces(&self) -> Result<Vec<SpaceId>> {
        let mut joined = Vec::new();
        for space in self.endpoint.spaces().await? {
            match self.endpoint.space_info(space).await {
                Ok(info) if info.state == rtk_sdk::SpaceState::Active => joined.push(space),
                Ok(_) => {}
                Err(error) if error.outcome() == Outcome::NotFound => {}
                Err(error) => return Err(error.into()),
            }
        }
        Ok(joined)
    }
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
        let shown = destinations(&declaration, std::iter::empty()).unwrap();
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
