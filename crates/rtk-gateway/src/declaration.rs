//! B2, §17.4: who operates this gateway and on whose infrastructure, stated by its operator and
//! signed with the operator's key before anything is served. There is no default.
//!
//! Whether the gateway is independent of the host is not the operator's to state: that follows
//! from comparing these parties with the ones the broker's own operator statement names (§3.4
//! path 4, §3.8).
use crate::{Error, Result};
use rtk_sdk::services::{
    crypto::{KeyClass, StatementClass, VerifyingKey},
    labels::inventory::Placement,
    policy::GatewayDeclaration,
    proto::{Signed, Statement},
    types::{DeviceId, OperatingParty, Outcome, Timestamp},
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Bound to the gateway's device, which exists before anybody enrolls it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Declaration {
    pub device: DeviceId,
    /// Who operates the gateway and its custodian, and so reads everything it serves.
    pub operator: OperatingParty,
    /// Whose infrastructure it runs on.
    pub infrastructure: OperatingParty,
    pub at: Timestamp,
}
impl Statement for Declaration {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new(
            "ratatoskr.gateway.operator-declaration/2",
            KeyClass::Controller,
        )
    }
}
impl Declaration {
    /// The recorded declaration, if the operator's key signed it for this device.
    pub fn verify(
        signed: Option<&Signed<Self>>,
        operator_key: &VerifyingKey,
        device: DeviceId,
        now: Timestamp,
    ) -> Result<Self> {
        let signed = signed.ok_or_else(missing)?;
        let declaration = signed
            .verify(operator_key)
            .map_err(|_| Error::new(Outcome::SignatureInvalid, "operator declaration signature"))?;
        if declaration.device != device || declaration.at.is_ahead_of(now) {
            return Err(Error::new(
                Outcome::PolicyDenied,
                "invalid operator-and-infrastructure declaration",
            ));
        }
        Ok(declaration.clone())
    }

    /// Where the gateway and its custodian run, as every plaintext declaration names it.
    pub fn placement(&self) -> Placement {
        Placement::Service {
            operator: Some(self.operator.clone()),
            infrastructure: Some(self.infrastructure.clone()),
        }
    }

    /// The declaration of an L3 link served here, given the parties that operate the host.
    pub fn gateway(&self, host: &BTreeSet<OperatingParty>) -> GatewayDeclaration {
        GatewayDeclaration {
            operator: Some(self.operator.to_string()),
            infrastructure: Some(self.infrastructure.to_string()),
            host_independent: !self.placement().host_operated(host),
        }
    }

    pub fn disclosure(
        &self,
        host: &BTreeSet<OperatingParty>,
        services: Vec<String>,
    ) -> rtk_sdk::GatewayRecipients {
        rtk_sdk::GatewayRecipients {
            gateway: self.gateway(host),
            services,
        }
    }
}

/// B2: a gateway without a declaration does nothing.
pub(crate) fn missing() -> Error {
    Error::new(
        Outcome::PolicyDenied,
        "operator-and-infrastructure declaration required",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_gateway_on_either_side_of_the_host_is_not_independent() {
        let party = |name: &str| name.parse::<OperatingParty>().unwrap();
        let host = BTreeSet::from([party("host"), party("host account")]);
        for (operator, infrastructure, independent) in [
            ("gateway", "gateway account", true),
            ("host", "gateway account", false),
            ("gateway", "host account", false),
        ] {
            let declaration = Declaration {
                device: DeviceId::from_bytes([1; 16]),
                operator: party(operator),
                infrastructure: party(infrastructure),
                at: Timestamp::UNIX_EPOCH,
            };
            assert_eq!(
                declaration.gateway(&host).independent(),
                independent,
                "{operator} on {infrastructure}"
            );
        }
    }
}
