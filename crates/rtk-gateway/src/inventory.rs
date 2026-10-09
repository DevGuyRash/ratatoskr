//! Publish the gateway, its custodian, A2A adapter, delegates and known services to each space.
use crate::{Error, Gateway, Result};
use rtk_sdk::services::{
    labels::inventory::{Destination, DestinationId, DestinationKind, Placement},
    proto::BridgeMode,
    types::{CustodianClass, DelegateClass, HasOutcome, OperatingParty, Outcome},
};
use std::collections::{BTreeMap, BTreeSet};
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
impl Gateway {
    pub(crate) async fn publish_inventory(&self) -> Result<()> {
        let registration = self.auth.registrations().await?;
        let mut spaces = BTreeMap::new();
        for item in registration {
            spaces.entry(item.space).or_insert_with(Vec::new).push(item);
        }
        let infrastructure: OperatingParty =
            self.declaration.infrastructure.parse().map_err(|_| {
                Error::new(
                    Outcome::Malformed,
                    "infrastructure must name its operating party",
                )
            })?;
        let placement = Placement::Service {
            operator: Some(self.declaration.operator.clone()),
            infrastructure: Some(infrastructure),
        };
        for (space, delegates) in spaces {
            let mut destinations = BTreeMap::new();
            for (name, kind) in [
                (
                    format!("gateway {}", self.declaration.operator),
                    DestinationKind::Gateway,
                ),
                (
                    format!("custodian {}", self.declaration.custodian_operator),
                    DestinationKind::SecretCustodian {
                        class: CustodianClass::Sc3,
                    },
                ),
                (
                    "A2A request/result adapter".into(),
                    DestinationKind::Bridge {
                        mode: BridgeMode::Mirror,
                        platform: "A2A".into(),
                    },
                ),
            ] {
                let value = destination(name, kind, placement.clone())?;
                destinations.insert(value.id, value);
            }
            for delegate in delegates {
                let value = destination(
                    format!("delegate {}", delegate.principal),
                    DestinationKind::Delegate {
                        class: DelegateClass::Gd,
                    },
                    Placement::Service {
                        operator: None,
                        infrastructure: None,
                    },
                )?;
                destinations.insert(value.id, value);
                for service in delegate.services {
                    let value = destination(
                        service,
                        DestinationKind::FetchService,
                        Placement::Service {
                            operator: None,
                            infrastructure: None,
                        },
                    )?;
                    destinations.insert(value.id, value);
                }
            }
            let host_parties = if self.declaration.gateway().independent() {
                BTreeSet::new()
            } else {
                BTreeSet::from([self.declaration.operator.clone()])
            };
            let id = self
                .endpoint
                .publish_gateway_inventory(
                    space,
                    destinations.into_values().collect(),
                    host_parties,
                )
                .await?;
            self.broker
                .wait_accepted(id, std::time::Duration::from_secs(30))
                .await?;
        }
        self.broker.register_gateway_state().await?;
        Ok(())
    }
}
