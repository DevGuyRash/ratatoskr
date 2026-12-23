//! The consent an installation's agents start with and keep (PRD §12.9, §25 F3).
//!
//! `rtk up` and enrollment put the reference manifest in force for the agent's own org, and the
//! operator's lists come from the `[consent]` section of the daemon configuration. Where this
//! installation holds the agent's controller key it signs that first version, and issues its
//! allowances again while the review is current. That is a one-person org reviewing its own
//! version, and on such a host (CC-3) nothing keeps an agent of the same account from the key:
//! what the CLI shows says both. An agent whose controllers are elsewhere starts from the same
//! rules unsigned, and its org signs whatever comes after.

use crate::endpoint::EndpointRuntime;
use crate::ops::domain;
use crate::{Result, config::ConsentConfig};
use rtk_proto::{ControllerStatement, ControllerStatementBody, PrincipalKind};

/// Put `config` and the consent manifest that is due in force at `runtime`. A principal other
/// than an agent decides each request itself, by the defaults of §12.9.
pub async fn apply(runtime: &EndpointRuntime, config: &ConsentConfig) -> Result<()> {
    let endpoint = runtime.endpoint();
    let Ok(identity) = endpoint.identity().await else {
        return Ok(());
    };
    let credential = &identity.credential.statement;
    if credential.kind != PrincipalKind::Agent {
        return Ok(());
    }
    let mut policy = config.policy(credential.org);
    policy
        .operation_allow_list
        .extend(runtime.provisioned_operations());
    if endpoint.agent_policy().await.map_err(domain)?.as_ref() != Some(&policy) {
        endpoint.set_agent_policy(policy).await.map_err(domain)?;
    }
    renew(runtime).await
}

/// Issue the manifest version that is due, if any.
pub async fn renew(runtime: &EndpointRuntime) -> Result<()> {
    let endpoint = runtime.endpoint();
    let Some(manifest) = endpoint.consent_to_issue().await.map_err(domain)? else {
        return Ok(());
    };
    let set = endpoint.controller_set().await.map_err(domain)?;
    let Some(controller) = runtime.controller_for(&set)? else {
        return endpoint.install_reference_consent().await.map_err(domain);
    };
    let statement = rtk_proto::SignedControllerStatement::sign_ed25519(
        ControllerStatement {
            principal: manifest.principal,
            signed_at: endpoint.now(),
            body: ControllerStatementBody::ConsentReplace(manifest),
        },
        &[&controller],
    )
    .map_err(domain)?;
    endpoint.issue_consent(statement).await.map_err(domain)
}
