//! Broker-side extension host: header-only policy execution (PRD §16.1, §16.3, §16.4).
//!
//! A broker-side module sees the public header of one message and nothing else: its input type
//! has no body field and its host interface offers no way to reach sealed content. The broker
//! operator is the authority for the grant: the operator names the spaces the policy applies to
//! and the extension-host principal (§4.1) that holds the metadata capability. Each invocation
//! gets its own grant, bound to (instance, generation, space, host principal, operation) and to
//! that one request, so it is consumed at admission and never ambient.
use crate::{
    Budgets, Capability, CompiledExtension, Error, ExtensionInstance, Grant, GrantAuthority,
    HostServices, InvocationInput, InvocationScope, Placement, Result,
};
use rtk_proto::PublicHeader;
use rtk_types::{DurationMs, ExtensionKind, Outcome, PrincipalId, RegistrationId, SpaceId};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// How long a per-invocation grant may exist before it is consumed.
const GRANT_WINDOW: DurationMs = DurationMs::from_secs(60);

/// A broker policy runs for the broker's whole life under one generation, so its instance-wide
/// fuel, wall-clock and output budgets (§16.3) are renewed every window instead of being spent
/// once: a long-running broker keeps admitting, and a module still cannot overrun any window.
pub const BROKER_BUDGET_WINDOW: DurationMs = DurationMs::from_hours(1);

/// Operator authority over one broker-side policy module.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrokerPolicy {
    /// The manifest operation that decides admission.
    pub operation: ExtensionKind,
    /// The extension-host principal that holds the metadata capability.
    pub principal: PrincipalId,
    /// Messages in any other space are not shown to the module.
    pub spaces: BTreeSet<SpaceId>,
}

/// An installed header-only policy module.
pub struct BrokerMetadataHost {
    id: RegistrationId,
    instance: ExtensionInstance,
    policy: BrokerPolicy,
    /// When the current budget window began.
    window: std::sync::Mutex<rtk_types::Timestamp>,
}
impl BrokerMetadataHost {
    /// Install a module compiled for [`Placement::Broker`]. Installation grants nothing.
    pub fn install(
        module: CompiledExtension,
        id: RegistrationId,
        budgets: Budgets,
        services: HostServices,
        policy: BrokerPolicy,
    ) -> Result<Self> {
        module.manifest().operation(&policy.operation)?;
        let window = std::sync::Mutex::new(services.clock.now());
        Ok(Self {
            id,
            instance: ExtensionInstance::install(id, module, Placement::Broker, budgets, services)?,
            policy,
            window,
        })
    }

    /// Run the module over `header`. Zero admits; any other result, trap, budget overrun or
    /// missing capability refuses, so a policy that cannot be evaluated never admits.
    pub fn admit(&self, header: &PublicHeader) -> Result<()> {
        if !self.policy.spaces.contains(&header.space) {
            return Ok(());
        }
        let scope = InvocationScope {
            space: header.space,
            principal: self.policy.principal,
            request: header.request_id,
            operation: self.policy.operation.clone(),
        };
        let now = self.instance.inner.services.clock.now();
        {
            let mut window = self.window.lock().map_err(|_| Error::Host)?;
            if now.saturating_since(*window) >= BROKER_BUDGET_WINDOW {
                *window = now;
                self.instance.renew_cumulative_usage()?;
            }
        }
        let expires_at = now.saturating_add(GRANT_WINDOW);
        let capability = Capability::Metadata;
        self.instance.grant(
            &GrantAuthority {
                space: scope.space,
                principal: scope.principal,
                operations: [scope.operation.clone()].into(),
                capabilities: [capability.clone()].into(),
                expires_at,
            },
            Grant {
                instance: self.id,
                generation: self.instance.generation()?,
                space: scope.space,
                principal: scope.principal,
                operation: scope.operation.clone(),
                capability,
                invocation: Some(scope.request),
                expires_at,
            },
        )?;
        let result = self
            .instance
            .invoke(scope, InvocationInput::Broker(header.clone()))?;
        if result.value == 0 {
            Ok(())
        } else {
            Err(Error::Refused(Outcome::PolicyDenied))
        }
    }
}
