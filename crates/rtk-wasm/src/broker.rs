//! Broker-side host over public headers and listed cards (PRD §16.1, §16.3–5).
use crate::{
    Budgets, Capability, CompiledExtension, Error, ExtensionInstance, GrantAuthority, HostServices,
    Invalid, InvocationInput, InvocationScope, Placement, Result,
};
use rtk_proto::{Card, CardSubject, PublicHeader};
use rtk_types::{
    DurationMs, ExtensionKind, Outcome, PrincipalId, RegistrationId, RequestId, SpaceId, WakeLevel,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// How long a per-invocation grant may exist before it is consumed.
const GRANT_WINDOW: DurationMs = DurationMs::from_secs(60);

/// A broker policy can run indefinitely. Its instance-wide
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub options: Option<BrokerOptions>,
}

/// Separate operator authorizations, never inferred from a package.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrokerOptions {
    #[serde(default)]
    pub decisions: bool,
    #[serde(default)]
    pub reducer: bool,
    #[serde(default)]
    pub rank: Option<ExtensionKind>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BrokerDecision {
    pub cursor_unwoken: bool,
    pub wake_ceiling: Option<WakeLevel>,
    pub per_minute: Option<u16>,
}

impl BrokerPolicy {
    fn validate(&self, module: &CompiledExtension) -> Result<()> {
        let manifest = module.manifest();
        manifest.operation(&self.operation)?;
        let options = self.options.clone().unwrap_or_default();
        if let Some(rank) = &options.rank {
            manifest.operation(rank)?;
            if rank == &self.operation {
                return Err(Error::Invalid(Invalid::Manifest));
            }
        }
        // State belongs to one space. It must never become a channel
        // between spaces or an input to public search.
        if options.reducer != manifest.state.is_some()
            || (options.reducer && (self.spaces.len() != 1 || options.rank.is_some()))
            || !manifest.capabilities.contains(&Capability::Metadata)
            || manifest
                .capabilities
                .iter()
                .any(|cap| !matches!(cap, Capability::Metadata | Capability::State))
        {
            return Err(Error::Refused(Outcome::PolicyDenied));
        }
        Ok(())
    }
}

/// An installed metadata policy module.
pub struct BrokerMetadataHost {
    instance: ExtensionInstance,
    runtime: crate::Runtime,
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
        policy.validate(&module)?;
        let window = std::sync::Mutex::new(services.clock.now());
        Ok(Self {
            runtime: module.runtime(),
            instance: ExtensionInstance::install(id, module, Placement::Broker, budgets, services)?,
            policy,
            window,
        })
    }

    /// Replace code only. Operator scope, permissions, budget and engine
    /// stay fixed. Broker instances have no external effects or callbacks.
    pub fn hot_swap(
        &self,
        module: CompiledExtension,
        quiesce: DurationMs,
        publish: impl FnOnce() -> Result<()>,
    ) -> Result<crate::SwapReport> {
        self.policy.validate(&module)?;
        if module.runtime() != self.runtime {
            return Err(Error::Refused(Outcome::PolicyDenied));
        }
        self.instance
            .hot_swap_with(module, vec![], None, quiesce, publish)
    }

    pub fn generation(&self) -> Result<rtk_types::Generation> {
        self.instance.generation()
    }

    pub fn covers(&self, space: SpaceId) -> bool {
        self.policy.spaces.contains(&space)
    }

    pub fn ranks(&self, space: SpaceId) -> bool {
        self.covers(space)
            && self
                .policy
                .options
                .as_ref()
                .is_some_and(|o| o.rank.is_some())
    }

    pub fn score(&self, card: &Card) -> Result<i32> {
        let CardSubject::Space(space) = card.subject else {
            return Err(Error::Refused(Outcome::PolicyDenied));
        };
        let operation = self
            .policy
            .options
            .as_ref()
            .and_then(|o| o.rank.clone())
            .filter(|_| self.covers(space))
            .ok_or(Error::Refused(Outcome::PolicyDenied))?;
        let scope = InvocationScope {
            space,
            principal: self.policy.principal,
            request: RequestId::from_bytes(*space.as_bytes()),
            operation,
        };
        self.invoke(
            scope,
            InvocationInput::Listed(Box::new(card.clone())),
            false,
        )
    }

    pub fn admit(&self, header: &PublicHeader) -> Result<()> {
        self.decide(header).map(drop)
    }

    pub fn decide(&self, header: &PublicHeader) -> Result<BrokerDecision> {
        if !self.covers(header.space) {
            return Ok(BrokerDecision::default());
        }
        let scope = InvocationScope {
            space: header.space,
            principal: self.policy.principal,
            request: header.request_id,
            operation: self.policy.operation.clone(),
        };
        let options = self.policy.options.clone().unwrap_or_default();
        let word = self.invoke(
            scope,
            InvocationInput::Broker(header.clone()),
            options.reducer,
        )? as u32;
        // Old policies admit only on zero. Bit 0 denies in either ABI.
        // Unassigned bits fail closed.
        if (!options.decisions && word != 0) || word & !0x000f_fffe != 0 {
            return Err(Error::Refused(Outcome::PolicyDenied));
        }
        let limit = (word >> 4) as u16;
        Ok(BrokerDecision {
            cursor_unwoken: word & 2 != 0,
            wake_ceiling: match (word >> 2) & 3 {
                0 => None,
                1 => Some(WakeLevel::None),
                2 => Some(WakeLevel::Normal),
                _ => Some(WakeLevel::Urgent),
            },
            per_minute: (limit != 0).then_some(limit),
        })
    }

    fn invoke(&self, scope: InvocationScope, input: InvocationInput, reducer: bool) -> Result<i32> {
        let now = self.instance.inner.services.clock.now();
        {
            let mut window = self.window.lock().map_err(|_| Error::Host)?;
            if now.saturating_since(*window) >= BROKER_BUDGET_WINDOW {
                *window = now;
                self.instance.renew_cumulative_usage()?;
            }
        }
        let mut capabilities = BTreeSet::from([Capability::Metadata]);
        if reducer {
            capabilities.insert(Capability::State);
        }
        let authority = GrantAuthority {
            space: scope.space,
            principal: scope.principal,
            operations: [scope.operation.clone()].into(),
            capabilities,
            expires_at: now.saturating_add(GRANT_WINDOW),
        };
        let prepared = self
            .instance
            .prepare_authorized(scope, input, Some(authority))?;
        Ok(self.instance.run_prepared(prepared)?.value)
    }
}
