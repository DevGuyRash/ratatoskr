//! B2: startup declarations are operator-signed, explicit and bound to this gateway.
use crate::{Error, Result};
use rtk_sdk::services::{
    crypto::{KeyClass, StatementClass, VerifyingKey},
    proto::{Signed, Statement},
    types::{OperatingParty, Outcome, PrincipalId, Timestamp},
};
use serde::{Deserialize, Serialize};
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Declaration {
    pub principal: PrincipalId,
    pub operator: OperatingParty,
    pub infrastructure: String,
    pub host_operator: OperatingParty,
    pub host_infrastructure: String,
    pub custodian_operator: OperatingParty,
    pub at: Timestamp,
}
impl Statement for Declaration {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new(
            "ratatoskr.gateway.operator-declaration/1",
            KeyClass::Controller,
        )
    }
}
impl Declaration {
    pub fn verify(
        signed: Option<&Signed<Self>>,
        pinned_operator: &VerifyingKey,
        principal: PrincipalId,
        now: Timestamp,
    ) -> Result<Self> {
        let signed = signed.ok_or_else(|| {
            Error::new(
                Outcome::PolicyDenied,
                "operator-and-infrastructure declaration required",
            )
        })?;
        let d = signed
            .verify(pinned_operator)
            .map_err(|_| Error::new(Outcome::SignatureInvalid, "operator declaration signature"))?;
        if d.principal != principal
            || d.at > now
            || d.infrastructure.trim().is_empty()
            || d.infrastructure.len() > 2048
            || d.host_infrastructure.trim().is_empty()
            || d.host_infrastructure.len() > 2048
            || d.custodian_operator != d.operator
        {
            return Err(Error::new(
                Outcome::PolicyDenied,
                "invalid operator-and-infrastructure declaration",
            ));
        }
        Ok(d.clone())
    }
    pub fn gateway(&self) -> rtk_sdk::services::policy::GatewayDeclaration {
        rtk_sdk::services::policy::GatewayDeclaration {
            operator: Some(self.operator.to_string()),
            infrastructure: Some(self.infrastructure.clone()),
            host_independent: self.operator != self.host_operator
                && self.infrastructure != self.host_infrastructure,
        }
    }
    pub fn disclosure(&self, services: Vec<String>) -> rtk_sdk::GatewayRecipients {
        rtk_sdk::GatewayRecipients {
            gateway: self.gateway(),
            services,
        }
    }
}
