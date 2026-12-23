//! Notify delivery in the recipient's own endpoint process (PRD §17.6 "Notify", §25 E3
//! notify-egress, §7.11 bound uses, §17.5 process roles).
//!
//! A bounded task visits each live registration of the endpoint's principal, one destination
//! at a time, and runs `rtk-bridges`' sender for it. The platform credential is a custodian
//! handle: every notice is a bound `bridge-platform` use of that handle, authorized here from
//! the secret's creator policy and sent through the managed custodian's gate. A fault in one
//! registration is logged and never stops the pass, the daemon or another registration.
use crate::{Error, Result, custody::CustodianPeer, ops::DispatchContext, secret_state};
use rtk_bridges::{
    notice::LocalAliases,
    registration::Registration,
    sender::Sender,
    transport::{BoundUseAuthorizer, CustodianPlatform, Gate},
};
use rtk_crypto::{KeyClass, OsRng, SigningKey};
use rtk_custodian::{
    CellKind,
    adapter::platform::{Profile, Request},
    protocol::{AcceptFacts, GateAnswer, GateCall, GateFacts, UseCall},
};
use rtk_proto::{Signed, UseEffect, UseRequest};
use rtk_secrets::policy::{Destination, Parameter, ParameterRule, UseClause};
use rtk_types::{DurationMs, HasOutcome, MraClass, Outcome, SecretHandleId, Timestamp, UseClass};
use rtk_webhooks::workers::{WorkerLimits, Workers};
use std::{collections::BTreeSet, future::Future, sync::Arc, time::Duration};
use tokio_util::sync::CancellationToken;

/// How often registrations are visited. A due digest or an interrupted notice waits at most
/// this long; the sender's own backoff governs retries after a refusal.
const TICK: Duration = Duration::from_secs(5);
/// A cell attestation lasts this long and is renewed a minute before it lapses.
const CELL_LIFETIME: DurationMs = DurationMs::from_mins(15);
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

struct Cell {
    key: SigningKey,
    attestation: Vec<u8>,
    valid_until: Timestamp,
}

/// The endpoint side of a bound use (PRD §7.11): a passport signed by the endpoint's own
/// execution cell, the creator-policy token held for this endpoint, and the gate facts as the
/// endpoint's SDK states them. The custodian decides; this never sees the credential.
pub(crate) struct SecretUse<G> {
    context: Arc<DispatchContext>,
    pub(crate) gate: Arc<G>,
    cell: tokio::sync::Mutex<Option<Cell>>,
    recorded: std::sync::Mutex<BTreeSet<(SecretHandleId, String)>>,
    /// Handles the custodian was handed in this process; it keeps them across restarts.
    held: tokio::sync::Mutex<BTreeSet<SecretHandleId>>,
}
impl<G: Gate> SecretUse<G> {
    pub(crate) fn new(context: Arc<DispatchContext>, gate: Arc<G>) -> Self {
        Self {
            context,
            gate,
            cell: tokio::sync::Mutex::new(None),
            recorded: Default::default(),
            held: Default::default(),
        }
    }

    /// The custodian holds the credential an activation made. Activation leaves the secret
    /// message with this endpoint, and a custodian answers a use only for a handle it was handed
    /// (PRD §7.11 S1: the creator's endpoint delivers the message to its own custodian). Handing
    /// it over again is the custodian's no-op, so this is done once for each handle a process
    /// uses and again after a restart.
    async fn hold(&self, handle: SecretHandleId, record: &secret_state::Record) -> Result<()> {
        let mut held = self.held.lock().await;
        if held.contains(&handle) {
            return Ok(());
        }
        let payload = record
            .payload
            .clone()
            .ok_or_else(|| Error::refused(Outcome::CeremonyRequired, "credential activation"))?;
        let runtime = self.context.endpoint()?;
        match self
            .gate
            .call(GateCall::Accept {
                payload,
                facts: AcceptFacts {
                    creator_root: record.creator.root,
                    space: record.space,
                    sequencer: Some(runtime.endpoint().secret_sequencer_key()),
                    twin_of: None,
                    origin: rtk_proto::IngestOrigin::Import,
                    relay_signers: Vec::new(),
                    activation: None,
                },
            })
            .await
            .map_err(|error| Error::refused(error.outcome(), "credential acceptance"))?
        {
            GateAnswer::Accepted(_) => {}
            GateAnswer::Refused(outcome) => {
                return Err(Error::refused(outcome, "credential acceptance"));
            }
            _ => return Err(Error::malformed("credential acceptance reply")),
        }
        held.insert(handle);
        Ok(())
    }

    /// The endpoint's execution cell, registered with the custodian and renewed before it
    /// lapses. An unconfined endpoint is not an isolated cell: the custodian rates its
    /// custody accordingly (PRD §17.5).
    async fn cell(&self, now: Timestamp) -> Result<(SigningKey, Vec<u8>)> {
        let mut slot = self.cell.lock().await;
        if let Some(cell) = slot.as_ref()
            && now.saturating_add(DurationMs::from_mins(1)) < cell.valid_until
        {
            return Ok((cell.key.clone(), cell.attestation.clone()));
        }
        let runtime = self.context.endpoint()?;
        let key = SigningKey::generate(&mut OsRng, KeyClass::Session);
        let valid_until = now.saturating_add(CELL_LIFETIME);
        let answer = self
            .gate
            .call(GateCall::RegisterCell {
                kind: CellKind::Execution,
                principal: runtime.principal(),
                key: key.verifying_key(),
                valid_until,
                need_bits: 0,
            })
            .await
            .map_err(|error| Error::refused(error.outcome(), "execution cell"))?;
        let GateAnswer::Cell { attestation, .. } = answer else {
            return Err(match answer {
                GateAnswer::Refused(outcome) => Error::refused(outcome, "execution cell"),
                _ => Error::malformed("execution cell reply"),
            });
        };
        *slot = Some(Cell {
            key: key.clone(),
            attestation: attestation.clone(),
            valid_until,
        });
        Ok((key, attestation))
    }

    async fn call(
        &self,
        handle: SecretHandleId,
        wanted: &BoundUse,
        effect: UseEffect,
        space: Option<(rtk_types::SpaceId, rtk_types::RequestId)>,
    ) -> Result<(UseCall, secret_state::Record)> {
        let runtime = self.context.endpoint()?;
        let endpoint = runtime.endpoint();
        let record = secret_state::load(&self.context.state_dir, handle)?;
        self.hold(handle, &record).await?;
        let clause: &UseClause = record
            .policy
            .uses
            .iter()
            .find(|clause| clause.name == wanted.name)
            .ok_or_else(|| Error::denied("credential has no such use"))?;
        if endpoint
            .secret_is_revoked(handle)
            .await
            .map_err(|error| Error::refused(error.outcome(), "credential revocation"))?
        {
            return Err(Error::refused(
                Outcome::SecretUseDenied { reason: None },
                "credential revoked",
            ));
        }
        let state = endpoint
            .secret_gate_state(record.space, "secret:use".into())
            .await
            .map_err(|error| Error::refused(error.outcome(), "credential gate facts"))?;
        let now = endpoint.now();
        let (key, attestation) = self.cell(now).await?;
        let mut nonce = [0; 32];
        rand_core::RngCore::fill_bytes(&mut OsRng, &mut nonce);
        let (space, request_id) = space.unwrap_or_else(|| {
            let mut id = [0; 16];
            rand_core::RngCore::fill_bytes(&mut OsRng, &mut id);
            (record.space, rtk_types::RequestId::from_bytes(id))
        });
        let passport = Signed::sign(
            UseRequest {
                handle,
                use_name: clause.name.clone(),
                parameters: rtk_codec::to_vec(&wanted.parameters)
                    .map_err(|error| Error::refused(error.outcome(), "credential parameters"))?,
                space,
                request_id,
                effect,
                clause: clause.name.clone(),
                nonce,
                cell_key: key.verifying_key(),
                attestation,
            },
            &key,
        )
        .map_err(|error| Error::refused(error.outcome(), "credential passport"))?;
        let token = secret_state::credential(
            self.context.endpoint()?.policy_keys(false).await?.as_ref(),
            &record,
            key.verifying_key().to_bytes(),
            now,
        )?;
        let call = UseCall {
            passport,
            token,
            facts: GateFacts {
                model_reservation: None,
                caller_is_agent: state.caller_is_agent,
                enforcement: self.context.classes.enforcement,
                authority_allowed: state.authority_allowed,
                approvals_satisfied: state.approvals_satisfied,
                andon_clear: state.andon_clear,
                revoked: state.revoked,
                revocation_as_of: state.revocation_as_of,
                grant: record
                    .grants
                    .iter()
                    .find(|grant| grant.grant.statement.use_name == clause.name)
                    .cloned(),
            },
            content: Some(wanted.content.clone().into()),
            register: None,
        };
        Ok((call, record))
    }

    /// A reveal-equivalent use needs the controller's grant on the custodian's record before
    /// its first use (PRD §7.11 D4); the record is published to the secret's space.
    async fn grant(&self, handle: SecretHandleId, wanted: &BoundUse) -> Result<()> {
        let name = wanted.name.clone();
        let (call, record) = self.call(handle, wanted, UseEffect::Internal, None).await?;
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
/// One bound use as its adapter's grammar names it (PRD §7.11).
pub(crate) struct BoundUse {
    name: String,
    parameters: rtk_custodian::adapter::ParamMap,
    content: Vec<u8>,
}
impl BoundUse {
    pub(crate) fn new(
        adapter: &str,
        operation: &str,
        parameters: impl IntoIterator<Item = (&'static str, Parameter)>,
        content: Vec<u8>,
    ) -> Self {
        let mut parameters: rtk_custodian::adapter::ParamMap = parameters
            .into_iter()
            .map(|(name, value)| (name.to_owned(), value))
            .collect();
        parameters.insert(
            "content_sha256".into(),
            Parameter::Text(data_encoding::HEXLOWER.encode(&rtk_crypto::sha256(&content))),
        );
        Self {
            name: format!("bound:{adapter}:{operation}"),
            parameters,
            content,
        }
    }
}
/// The clause of `record` that permits `operation` of `adapter`.
pub(crate) fn permitted<'a>(
    record: &'a secret_state::Record,
    adapter: &str,
    operation: &str,
) -> Result<&'a UseClause> {
    let name = format!("bound:{adapter}:{operation}");
    record
        .policy
        .uses
        .iter()
        .find(|clause| clause.name == name)
        .ok_or_else(|| Error::denied("the secret's policy has no such use"))
}
/// How a bound use ended.
pub(crate) enum Used {
    Done(serde_json::Value),
    /// The custodian refused it, or nothing left it.
    Refused(Outcome),
    /// It may have happened.
    Unknown,
}
/// A custodian's gate for a caller that need not know which one it is.
pub(crate) trait Custody: Send + Sync {
    fn run<'a>(
        &'a self,
        handle: SecretHandleId,
        wanted: BoundUse,
        permit: Option<&'a rtk_sdk::EffectPermit>,
    ) -> std::pin::Pin<Box<dyn Future<Output = Used> + Send + 'a>>;
}
impl<G: Gate> Custody for SecretUse<G> {
    fn run<'a>(
        &'a self,
        handle: SecretHandleId,
        wanted: BoundUse,
        permit: Option<&'a rtk_sdk::EffectPermit>,
    ) -> std::pin::Pin<Box<dyn Future<Output = Used> + Send + 'a>> {
        Box::pin(async move {
            let call = match self.authorize(handle, &wanted, permit).await {
                Ok(call) => call,
                Err(error) => return Used::Refused(error.outcome()),
            };
            let answer = tokio::time::timeout(
                Duration::from_secs(30),
                self.gate.call(GateCall::Use(Box::new(call))),
            )
            .await;
            let answer = match answer {
                Ok(Ok(GateAnswer::Use(answer))) => answer,
                Ok(Ok(GateAnswer::Refused(outcome))) => return Used::Refused(outcome),
                _ => return Used::Unknown,
            };
            // The use is on the custodian's record; unpublished, the space was not told of it.
            if let Some(ledger) = &answer.ledger
                && self.publish(ledger).await.is_err()
            {
                return Used::Unknown;
            }
            match answer.result {
                rtk_proto::UseResult::Done { output, .. } => {
                    serde_json::from_slice(&output).map_or(Used::Unknown, Used::Done)
                }
                rtk_proto::UseResult::Refused(Outcome::OutcomeUnknown { .. }) => Used::Unknown,
                rtk_proto::UseResult::Refused(outcome) => Used::Refused(outcome),
            }
        })
    }
}
impl<G: Gate> SecretUse<G> {
    async fn authorize(
        &self,
        handle: SecretHandleId,
        wanted: &BoundUse,
        permit: Option<&rtk_sdk::EffectPermit>,
    ) -> Result<UseCall> {
        self.grant(handle, wanted).await?;
        let effect = permit.map_or(UseEffect::Internal, rtk_sdk::EffectPermit::custodian_effect);
        self.call(
            handle,
            wanted,
            effect,
            permit.map(|permit| (permit.space, permit.request)),
        )
        .await
        .map(|(call, _)| call)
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
        let wanted = BoundUse {
            name: format!("{CLAUSE}{}", request.operation()),
            parameters: profile
                .parameters(request)
                .map_err(|error| rtk_bridges::Error(error.outcome()))?,
            content: request
                .encode()
                .map_err(|error| rtk_bridges::Error(error.outcome()))?,
        };
        self.authorize(handle, &wanted, permit)
            .await
            .map_err(|error| rtk_bridges::Error(error.outcome()))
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
