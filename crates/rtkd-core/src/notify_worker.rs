//! Notify delivery in the recipient's own endpoint process (PRD §17.6 "Notify", §25 E3
//! notify-egress, §7.11 bound uses, §17.5 process roles).
//!
//! A bounded task visits each live registration of the endpoint's principal, one destination
//! at a time, and runs `rtk-bridges`' sender for it. The platform credential is a custodian
//! handle: every notice is a bound `bridge-platform` use of that handle, authorized here from
//! the secret's creator policy and sent through the managed custodian's gate. A fault in one
//! registration is logged and never stops the pass, the daemon or another registration.
use crate::{
    Error, Result,
    bound_use::{BoundUses, UseGate},
    custody::CustodianPeer,
    ops::DispatchContext,
    secret_state,
};
use rtk_bridges::{
    notice::LocalAliases,
    registration::Registration,
    sender::Sender,
    transport::{BoundUseAuthorizer, CustodianPlatform, Gate},
};
use rtk_custodian::{
    adapter::platform::{Profile, Request},
    protocol::{GateAnswer, GateCall, UseCall},
};
use rtk_proto::{Signed, UseEffect};
use rtk_secrets::policy::{Destination, ParameterRule};
use rtk_types::{DurationMs, HasOutcome, MraClass, Outcome, SecretHandleId, UseClass};
use rtk_webhooks::workers::{WorkerLimits, Workers};
use std::{collections::BTreeSet, sync::Arc, time::Duration};
use tokio_util::sync::CancellationToken;

/// How often registrations are visited. A due digest or an interrupted notice waits at most
/// this long; the sender's own backoff governs retries after a refusal.
const TICK: Duration = Duration::from_secs(5);
const CLAUSE: &str = "bound:bridge-platform:";

/// The managed custodian child as the gate a platform transport reaches.
impl Gate for CustodianPeer {
    async fn call(&self, call: GateCall) -> rtk_bridges::Result<GateAnswer> {
        self.gate(call)
            .await
            .map_err(|error| rtk_bridges::Error(error.outcome()))
    }
}

pub struct NotifyWorker {
    stop: CancellationToken,
    task: tokio::task::JoinHandle<()>,
}
impl NotifyWorker {
    /// Start delivering for the endpoint in `context` through `gate`.
    pub fn start<G: Gate + 'static>(context: Arc<DispatchContext>, gate: G) -> Self {
        let stop = CancellationToken::new();
        let task = tokio::spawn(run(context, Arc::new(gate), stop.clone()));
        Self { stop, task }
    }
    /// Stop admitting passes. A pass in progress finishes its current registration.
    pub async fn shutdown(self) {
        self.stop.cancel();
        let _ = self.task.await;
    }
}

async fn run<G: Gate + 'static>(
    context: Arc<DispatchContext>,
    gate: Arc<G>,
    stop: CancellationToken,
) {
    let uses = Arc::new(SecretUse::new(context.clone(), gate));
    let workers = match Workers::new(WorkerLimits {
        total: 16,
        per_sink: 1,
        per_registrant: 4,
        max_sinks: 256,
        requests_per_minute: 60,
        breaker_failures: 3,
        breaker_cooldown: DurationMs::from_mins(1),
    }) {
        Ok(workers) => workers,
        Err(error) => {
            tracing::error!(outcome = %error.outcome(), "notify worker limits");
            return;
        }
    };
    let mut ticker = tokio::time::interval(TICK);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            biased;
            _ = stop.cancelled() => return,
            _ = ticker.tick() => {}
        }
        if let Err(error) = pass(&context, &uses, &workers, &stop).await {
            // No endpoint, broker or carrier yet is the normal state of a starting daemon.
            tracing::debug!(outcome = %error.outcome(), "notify pass skipped");
        }
    }
}

async fn pass<G: Gate + 'static>(
    context: &Arc<DispatchContext>,
    uses: &Arc<SecretUse<G>>,
    workers: &Workers,
    stop: &CancellationToken,
) -> Result<()> {
    let runtime = context.endpoint()?;
    let client = runtime.sequencer().await?;
    let (carrier, _) = runtime.ensure_solo().await?;
    let owner = runtime.principal();
    let records = crate::ops::notify::enabled::records(&context.state_dir).await?;
    for record in records
        .into_iter()
        .filter(|record| record.owner == owner && !record.removed)
    {
        for destination in &record.view.destinations {
            if stop.is_cancelled() {
                return Ok(());
            }
            let attempt = deliver(
                context,
                uses,
                workers,
                &runtime,
                client.clone(),
                carrier,
                record.view.registration,
                destination,
            )
            .await;
            if let Err(error) = attempt {
                tracing::warn!(outcome = %error.outcome(), "notify registration pass failed");
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn deliver<G: Gate + 'static>(
    context: &Arc<DispatchContext>,
    uses: &Arc<SecretUse<G>>,
    workers: &Workers,
    runtime: &Arc<crate::endpoint::EndpointRuntime>,
    client: Arc<rtk_sdk::BrokerClient>,
    carrier: rtk_types::SpaceId,
    registration: rtk_types::RegistrationId,
    destination: &rtk_api::dto::NotifySpace,
) -> Result<()> {
    let registration = Registration::open(
        crate::ops::notify::enabled::store(context, destination.space)?,
        registration,
    )
    .await
    .map_err(|error| Error::refused(error.outcome(), "notify registration"))?;
    let handle = registration
        .config()
        .credential
        .ok_or_else(|| Error::refused(Outcome::CapabilityAbsent, "notify credential handle"))?;
    let (profile, origin) = profile(&secret_state::load(&context.state_dir, handle)?, "notify")?;
    let sender = Sender::new(
        runtime.endpoint().clone(),
        client,
        carrier,
        CustodianPlatform::with_gate(uses.gate.clone(), origin, profile, uses.clone()),
        workers.clone(),
        Arc::new(rtk_env::SystemClock),
    );
    let mut aliases = LocalAliases::default();
    aliases
        .set_space(destination.space, destination.space_alias.clone())
        .map_err(|error| Error::refused(error.outcome(), "notify space alias"))?;
    let report = sender
        .pass(&registration, &aliases)
        .await
        .map_err(|error| Error::refused(error.outcome(), "notify sender"))?;
    if let Some(outcome) = report.deferred {
        tracing::info!(%outcome, "notice not delivered; kept for the next due pass");
    }
    Ok(())
}

/// The creator-fixed routing facts of a platform credential: the exact values its policy
/// allows for the `notify` use, and the origin it may reach.
pub(crate) fn profile(
    record: &secret_state::Record,
    use_name: &str,
) -> Result<(Profile, rtk_net::Origin)> {
    let name = format!("{CLAUSE}{use_name}");
    let clause = record
        .policy
        .uses
        .iter()
        .find(|clause| clause.name == name)
        .ok_or_else(|| Error::denied("credential has no such use"))?;
    let fixed = |parameter: &str| -> Result<String> {
        match clause.parameters.get(parameter) {
            Some(ParameterRule::Enumeration(values)) if values.len() == 1 => values
                .iter()
                .next()
                .cloned()
                .ok_or_else(|| Error::malformed("credential routing")),
            _ => Err(Error::denied(
                "credential routing is not fixed by its creator",
            )),
        }
    };
    let pin = data_encoding::HEXLOWER
        .decode(fixed("gateway_pin")?.as_bytes())
        .map_err(|_| Error::malformed("credential gateway pin"))?;
    let Destination::Origin { origin, .. } = &clause.destination else {
        return Err(Error::denied("credential destination"));
    };
    Ok((
        Profile {
            platform: fixed("platform")?,
            account: fixed("account")?,
            gateway: fixed("gateway")?,
            gateway_pin: pin
                .try_into()
                .map_err(|_| Error::malformed("credential gateway pin"))?,
        },
        rtk_net::Origin::parse(origin)
            .map_err(|error| Error::refused(error.outcome(), "credential origin"))?,
    ))
}

/// The endpoint side of a platform transport's bound uses.
pub(crate) struct SecretUse<G> {
    context: Arc<DispatchContext>,
    pub(crate) gate: Arc<G>,
    uses: BoundUses,
    recorded: std::sync::Mutex<BTreeSet<(SecretHandleId, String)>>,
}

struct BridgeGate<'a, G>(&'a G);
impl<G: Gate> UseGate for BridgeGate<'_, G> {
    async fn ask(&self, call: GateCall) -> Result<GateAnswer> {
        self.0
            .call(call)
            .await
            .map_err(|error| Error::refused(error.outcome(), "custodian gate"))
    }
}

impl<G: Gate> SecretUse<G> {
    pub(crate) fn new(context: Arc<DispatchContext>, gate: Arc<G>) -> Self {
        Self {
            uses: BoundUses::default(),
            context,
            gate,
            recorded: Default::default(),
        }
    }

    async fn call(
        &self,
        handle: SecretHandleId,
        profile: &Profile,
        request: &Request,
        effect: UseEffect,
        space: Option<(rtk_types::SpaceId, rtk_types::RequestId)>,
    ) -> Result<(UseCall, secret_state::Record)> {
        let parameters = profile
            .parameters(request)
            .map_err(|error| Error::refused(error.outcome(), "credential parameters"))?;
        let content = request
            .encode()
            .map_err(|error| Error::refused(error.outcome(), "credential content"))?;
        self.uses
            .call(
                &self.context,
                &BridgeGate(self.gate.as_ref()),
                handle,
                &format!("{CLAUSE}{}", request.operation()),
                rtk_codec::to_vec(&parameters)
                    .map_err(|error| Error::refused(error.outcome(), "credential parameters"))?,
                Some(content.to_vec()),
                effect,
                space,
            )
            .await
    }

    /// A reveal-equivalent use needs the controller's grant on the custodian's record before
    /// its first use (PRD §7.11 D4); the record is published to the secret's space.
    async fn grant(
        &self,
        handle: SecretHandleId,
        profile: &Profile,
        request: &Request,
    ) -> Result<()> {
        let name = format!("{CLAUSE}{}", request.operation());
        let (call, record) = self
            .call(handle, profile, request, UseEffect::Internal, None)
            .await?;
        let reveal_equivalent = record.policy.uses.iter().any(|clause| {
            clause.name == name && clause.class == UseClass::Mediated(MraClass::Mra4)
        });
        // A pass-through grant records exposure to an agent recipient (PRD §7.11 D4). A service
        // or a person using their own credential has no such exposure to record, and the
        // custodian refuses a grant for one.
        let me = self.context.endpoint()?.principal();
        let agent = record
            .policy
            .recipients
            .iter()
            .any(|recipient| recipient.agent && recipient.principal == me);
        let key = (handle, name);
        if !agent
            || !reveal_equivalent
            || self
                .recorded
                .lock()
                .map_err(|_| Error::refused(Outcome::Failed, "grant registry"))?
                .contains(&key)
        {
            return Ok(());
        }
        match self
            .gate
            .call(GateCall::RecordGrant(Box::new(call)))
            .await
            .map_err(|error| Error::refused(error.outcome(), "controller grant"))?
        {
            GateAnswer::Grant(ledger) => self.publish(&ledger).await?,
            GateAnswer::Refused(outcome) => {
                return Err(Error::refused(outcome, "controller grant"));
            }
            _ => return Err(Error::malformed("controller grant reply")),
        }
        self.recorded
            .lock()
            .map_err(|_| Error::refused(Outcome::Failed, "grant registry"))?
            .insert(key);
        Ok(())
    }

    async fn publish(&self, ledger: &Signed<rtk_custodian::UseLedgerEntry>) -> Result<()> {
        let runtime = self.context.endpoint()?;
        let record = secret_state::load(&self.context.state_dir, ledger.statement.handle)?;
        let client = runtime.sequencer().await?;
        crate::ops::secret::post_ledger(runtime.endpoint(), &client, record.space, ledger)
            .await
            .map(|_| ())
    }
}
impl<G: Gate> BoundUseAuthorizer for SecretUse<G> {
    async fn authorize_bound(
        &self,
        handle: SecretHandleId,
        profile: &Profile,
        request: &Request,
        permit: Option<&rtk_sdk::EffectPermit>,
    ) -> rtk_bridges::Result<UseCall> {
        let mapped = |error: Error| rtk_bridges::Error(error.outcome());
        self.grant(handle, profile, request).await.map_err(mapped)?;
        let effect = permit.map_or(UseEffect::Internal, rtk_sdk::EffectPermit::custodian_effect);
        self.call(
            handle,
            profile,
            request,
            effect,
            permit.map(|permit| (permit.space, permit.request)),
        )
        .await
        .map(|(call, _)| call)
        .map_err(mapped)
    }
    async fn record_use(
        &self,
        ledger: Signed<rtk_custodian::UseLedgerEntry>,
    ) -> rtk_bridges::Result<()> {
        self.publish(&ledger)
            .await
            .map_err(|error| rtk_bridges::Error(error.outcome()))
    }
}
