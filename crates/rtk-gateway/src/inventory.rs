//! Publish the gateway, its custodian, A2A adapter, delegates and known services (PRD §7.5, §17.4).
use crate::{Declaration, Error, Gateway, Result};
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
fn host_parties(declaration: &Declaration) -> Result<BTreeSet<OperatingParty>> {
    Ok(BTreeSet::from([
        declaration.host_operator.clone(),
        declaration.host_infrastructure.parse().map_err(|_| {
            Error::new(
                Outcome::Malformed,
                "host infrastructure must name its operating party",
            )
        })?,
    ]))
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
            infrastructure: Some(infrastructure.clone()),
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
                let service_placement = if matches!(kind, DestinationKind::SecretCustodian { .. }) {
                    Placement::Service {
                        operator: Some(self.declaration.custodian_operator.clone()),
                        infrastructure: Some(infrastructure.clone()),
                    }
                } else {
                    placement.clone()
                };
                let value = destination(name, kind, service_placement)?;
                destinations.insert(value.id, value);
            }
            for delegate in delegates {
                let value = destination(
                    format!("delegate {}", delegate.principal),
                    DestinationKind::Delegate {
                        class: DelegateClass::Gd,
                    },
                    // This is the gateway-managed credential/read path. The delegate's own
                    // external services are separately declared below, where known.
                    placement.clone(),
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
            let host_parties = host_parties(&self.declaration)?;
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

#[cfg(test)]
mod tests {
    use super::host_parties;
    use crate::Declaration;
    use rtk_types::{OperatingParty, PrincipalId, Timestamp};
    use std::collections::BTreeSet;

    fn declaration(
        operator: &str,
        infrastructure: &str,
        host_operator: &str,
        host_infrastructure: &str,
    ) -> Declaration {
        Declaration {
            principal: PrincipalId::from_bytes([1; 16]),
            operator: operator.parse::<OperatingParty>().unwrap(),
            infrastructure: infrastructure.into(),
            host_operator: host_operator.parse::<OperatingParty>().unwrap(),
            host_infrastructure: host_infrastructure.into(),
            custodian_operator: operator.parse().unwrap(),
            at: Timestamp::UNIX_EPOCH,
        }
    }

    #[test]
    fn host_identities_are_named_separately_from_service_placement() {
        for (operator, infrastructure) in [
            ("gateway", "gateway account"),
            ("host", "gateway account"),
            ("gateway", "host account"),
        ] {
            assert_eq!(
                host_parties(&declaration(
                    operator,
                    infrastructure,
                    "host",
                    "host account"
                ))
                .unwrap(),
                BTreeSet::from([
                    "host".parse::<OperatingParty>().unwrap(),
                    "host account".parse().unwrap()
                ])
            );
        }
    }
}
