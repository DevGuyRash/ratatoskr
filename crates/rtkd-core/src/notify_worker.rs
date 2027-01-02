//! Notify delivery in the recipient's own endpoint process (PRD §17.6 "Notify", §25 E3
//! notify-egress, §7.11 bound uses, §17.5 process roles).
//!
//! A bounded pool runs `rtk-bridges`' sender concurrently across registrations and in
//! order within each registration. The platform credential is a custodian
//! handle: every notice is a bound `bridge-platform` use of that handle, authorized here from
//! the secret's creator policy and sent through the managed custodian's gate. A fault in one
//! registration is logged and never stops the pass, the daemon or another registration.
use crate::{
    Error, Result,
    bound_use::{BoundUses, UseGate, usable},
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
use rtk_env::log::{Step, note};
use rtk_proto::{Signed, UseEffect};
use rtk_secrets::policy::{Destination, Parameter, ParameterRule, UseClause};
use rtk_types::{DurationMs, HasOutcome, Outcome, SecretHandleId};
use rtk_webhooks::workers::{WorkerLimits, Workers};
use std::{collections::BTreeMap, future::Future, sync::Arc, time::Duration};
use tokio_util::sync::CancellationToken;

/// All registrations belong to one principal, whose notices leave most of the custodian's places
/// for uses to others.
const PER_REGISTRANT: usize = crate::supervisor::PLATFORM_LIMIT / 4;
/// How often to look for more work when the previous scan has been admitted.
const TICK: Duration = Duration::from_secs(5);
const CLAUSE: &str = "bound:bridge-platform:";

/// The managed custodian child as the gate a platform transport reaches.
impl Gate for CustodianPeer {
    async fn call(&self, call: GateCall) -> rtk_bridges::Result<GateAnswer> {
        let answer = async {
            if let (Self::Local(role), GateCall::Use(use_call)) = (self, &call)
                && let Some(destination) = platform_destination(use_call)?
            {
                let bytes = role
                    .platform_call(
                        destination,
                        rtk_codec::to_vec(&call).map_err(crate::custody::domain)?,
                    )
                    .await?;
                return crate::custody::decode(&bytes);
            }
            self.gate(call).await
        }
        .await;
        answer.map_err(|error| rtk_bridges::Error(error.outcome()))
    }
}

// A target belongs to its platform account, independently of the registration,
// credential version and notice body. Other uses are ordered by handle.
fn platform_destination(call: &UseCall) -> Result<Option<[u8; 32]>> {
    if !call.passport.statement.use_name.starts_with(CLAUSE) {
        return Ok(None);
    }
    let Some(content) = &call.content else {
        return Ok(None);
    };
    let target = match Request::decode(content).map_err(crate::custody::domain)? {
        Request::Notify { target, .. }
        | Request::Post { target, .. }
        | Request::PostMedia { target, .. }
        | Request::Upload { target, .. }
        | Request::Delete { target, .. }
        | Request::Mail { to: target, .. } => target,
        _ => return Ok(None),
    };
    let params: rtk_custodian::adapter::ParamMap =
        rtk_codec::from_slice(&call.passport.statement.parameters)
            .map_err(crate::custody::domain)?;
    let name = (params.get("platform"), params.get("account"), target);
    Ok(Some(rtk_crypto::sha256(
        &rtk_codec::to_vec(&name).map_err(crate::custody::domain)?,
    )))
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
    /// Stop admission and drain all destinations already in progress.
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
        per_registrant: PER_REGISTRANT,
        max_sinks: 256,
        requests_per_minute: 60,
        breaker_failures: 3,
        breaker_cooldown: DurationMs::from_mins(1),
    }) {
        Ok(workers) => workers,
        Err(error) => {
            note!(
                Error,
                Step::Worker,
                "notify workers do not start",
                outcome = error.outcome()
            );
            return;
        }
    };
    let mut ticker = tokio::time::interval(TICK);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut tasks = tokio::task::JoinSet::new();
    let mut active = BTreeMap::new();
    loop {
        tokio::select! {
            biased;
            _ = stop.cancelled() => break,
            Some(done) = tasks.join_next_with_id(), if !tasks.is_empty() => {
                finished(&mut active, done);
                continue;
            }
            _ = ticker.tick() => {}
        }
        let scan = async {
            let runtime = context.endpoint()?;
            let records = crate::ops::notify::enabled::records(&context.state_dir).await?;
            // An agent that registered nothing needs no note-to-self for its notices.
            if records.is_empty() {
                return Ok(None);
            }
            let client = runtime.sequencer().await?;
            let (carrier, _) = runtime.ensure_solo().await?;
            Ok::<_, Error>(Some((runtime, client, carrier, records)))
        }
        .await;
        let (runtime, client, carrier, records) = match scan {
            Ok(Some(scan)) => scan,
            Ok(None) => continue,
            Err(error) => {
                // No endpoint, broker or carrier yet is normal during startup.
                note!(
                    Debug,
                    Step::Worker,
                    "notify pass skipped",
                    retry = TICK,
                    outcome = error.outcome()
                );
                continue;
            }
        };
        for record in records {
            let id = record.view.registration;
            // A slow sink may span ticks. Never scan its cursor or flight twice concurrently.
            if record.owner != runtime.principal()
                || record.removed
                || record.unfinished
                || active.values().any(|running| *running == id)
            {
                continue;
            }
            if tasks.len() == PER_REGISTRANT
                && let Some(done) = tasks.join_next_with_id().await
            {
                finished(&mut active, done);
            }
            if stop.is_cancelled() {
                break;
            }
            let context = context.clone();
            let uses = uses.clone();
            let workers = workers.clone();
            let runtime = runtime.clone();
            let client = client.clone();
            let stopping = stop.clone();
            let task = tasks.spawn(async move {
                // The spaces in one registration share a single sink permit.
                for destination in &record.view.destinations {
                    if stopping.is_cancelled() {
                        break;
                    }
                    if let Err(error) = deliver(
                        &context,
                        &uses,
                        &workers,
                        &runtime,
                        client.clone(),
                        carrier,
                        id,
                        destination,
                    )
                    .await
                    {
                        note!(
                            Warn,
                            Step::Delivery,
                            "notify registration pass failed",
                            registration = id,
                            outcome = error.outcome()
                        );
                    }
                }
            });
            active.insert(task.id(), id);
        }
    }
    while let Some(done) = tasks.join_next_with_id().await {
        finished(&mut active, done);
    }
}

fn finished(
    active: &mut BTreeMap<tokio::task::Id, rtk_types::RegistrationId>,
    done: std::result::Result<(tokio::task::Id, ()), tokio::task::JoinError>,
) {
    let id = match done {
        Ok((id, ())) => id,
        Err(error) => {
            note!(
                Error,
                Step::Worker,
                "notify registration task failed",
                panicked = error.is_panic()
            );
            error.id()
        }
    };
    active.remove(&id);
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
    let id = registration;
    let registration = Registration::open(
        crate::ops::notify::enabled::store(context, destination.space)?,
        registration,
    )
    .await
    .map_err(|error| Error::refused(error.outcome(), "notify registration"))?
    .for_endpoint(runtime.endpoint());
    let handle = registration
        .config()
        .credential
        .ok_or_else(|| Error::refused(Outcome::CapabilityAbsent, "notify credential handle"))?;
    let (profile, origin) = profile(&usable(context, handle).await?, "notify")?;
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
    // The recipient's own names for people; a notice carries one only where its registration opted
    // in (PRD §17.6).
    for (principal, alias) in runtime
        .endpoint()
        .contact_aliases()
        .await
        .map_err(|error| Error::refused(error.outcome(), "contact list"))?
    {
        aliases
            .set_contact(principal, alias)
            .map_err(|error| Error::refused(error.outcome(), "contact alias"))?;
    }
    let report = sender
        .pass(&registration, &aliases)
        .await
        .map_err(|error| Error::refused(error.outcome(), "notify sender"))?;
    if let Some(outcome) = report.deferred {
        note!(
            Info,
            Step::Delivery,
            "notice not delivered yet",
            registration = id,
            outcome
        );
    }
    Ok(())
}

/// The creator-fixed routing facts of a platform credential: the exact values its policy
/// allows for the `notify` use, and the origin it may reach.
pub(crate) fn profile(
    record: &secret_state::Usable,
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
    pub(crate) request: Option<(rtk_types::SpaceId, rtk_types::RequestId)>,
    behalf: Option<Arc<crate::delegates::Live>>,
}
/// Verification uses that found no valid signature, since the space was last told of any. Anyone who
/// knows a callback's URL can cause one, so the space gets one message of a fixed size for an
/// interval, however many there were. The custodian keeps each by itself, and the sequence numbers
/// say which (PRD §7.11). It is kept with the endpoint's state for each secret, so that a sudden stop
/// loses none and every worker of the endpoint keeps the same interval.
#[derive(Default, serde::Serialize, serde::Deserialize)]
pub(crate) struct Rejections {
    told: Option<rtk_types::Timestamp>,
    since: Vec<Untold>,
}
/// What is counted for one generation of a secret, and who may read it.
#[derive(serde::Serialize, serde::Deserialize)]
struct Untold {
    readers: std::collections::BTreeSet<rtk_types::PrincipalId>,
    scope: rtk_custodian::LedgerScope,
    uses: RejectedUses,
}
impl Rejections {
    fn count(&mut self, more: Untold) {
        let held = self
            .since
            .iter_mut()
            .find(|held| held.scope.generation == more.scope.generation);
        let Some(held) = held else {
            self.since.push(more);
            return;
        };
        let (held, more) = (&mut held.uses, more.uses);
        held.count = held.count.saturating_add(more.count);
        held.first = held.first.min(more.first);
        held.last = held.last.max(more.last);
        held.first_seq = held.first_seq.min(more.first_seq);
        held.last_seq = held.last_seq.max(more.last_seq);
    }
}
/// What a secret's space is told of the signatures refused under it.
#[derive(serde::Serialize, serde::Deserialize)]
struct RejectedUses {
    handle: SecretHandleId,
    use_name: String,
    count: u64,
    first: rtk_types::Timestamp,
    last: rtk_types::Timestamp,
    /// The custodian's own ledger records from the first to the last of them. Other uses of the
    /// secret may lie between.
    first_seq: u64,
    last_seq: u64,
}
/// The space is told of the first at once, and of what followed after this long.
const REJECTIONS_TOLD: DurationMs = DurationMs::from_mins(10);
/// What the space could not be told in this time, because the secret or the space is gone, is dropped.
const REJECTIONS_KEPT: DurationMs = DurationMs::from_days(7);
/// One change or telling of them at a time in this process.
static REJECTING: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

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
    /// A worker's uses, in an execution cell of their own.
    pub(crate) fn new(context: Arc<DispatchContext>, gate: Arc<G>) -> Self {
        Self {
            context,
            gate,
            uses: Default::default(),
            request: None,
            behalf: None,
        }
    }

    /// A direct use, as opposed to a worker which keeps its cell for the
    /// lifetime of the transport. A grant and its use share the same passport key.
    pub(crate) async fn perform_once(
        &self,
        handle: SecretHandleId,
        wanted: BoundUse,
        permit: Option<&rtk_sdk::EffectPermit>,
    ) -> Performed {
        let performed = self.perform(handle, wanted, permit).await;
        self.uses.finish(&BridgeGate(self.gate.as_ref())).await;
        performed
    }

    /// What the custodian has on record of this endpoint's call under `ext_key`.
    pub(crate) async fn attempted(
        &self,
        ext_key: rtk_proto::ExtKey,
    ) -> Result<rtk_custodian::protocol::AttemptReport> {
        let principal = self.context.endpoint()?.principal();
        match BridgeGate(self.gate.as_ref())
            .ask(GateCall::Attempted { principal, ext_key })
            .await?
        {
            GateAnswer::Attempted(report) => Ok(report),
            _ => Err(Error::malformed("custodian attempt reply")),
        }
    }

    /// The same for a local delegate of the endpoint, while it can act (§12.5).
    pub(crate) fn on_behalf_of(self, behalf: Option<Arc<crate::delegates::Live>>) -> Self {
        Self { behalf, ..self }
    }

    /// Tell the secret's space of the rejections that have waited long enough, or with `all`, of
    /// every one.
    pub(crate) async fn tell_rejections(&self, all: bool) -> Result<()> {
        let state = &self.context.state_dir;
        let _one = REJECTING.lock().await;
        let mut result = Ok(());
        for handle in secret_state::rejected(state).collect::<Vec<_>>() {
            let handle = handle?;
            let Some(mut held) = secret_state::load_rejected(state, handle)? else {
                continue;
            };
            let runtime = self.context.endpoint()?;
            let now = runtime.endpoint().now();
            let waits = held
                .told
                .is_some_and(|told| told.saturating_add(REJECTIONS_TOLD) > now);
            if waits && !(all && !held.since.is_empty()) {
                continue;
            }
            let mut untold = Vec::new();
            for since in std::mem::take(&mut held.since) {
                let told = async {
                    let record = usable(&self.context, handle).await?;
                    if since.scope.principal != runtime.principal()
                        || since.scope.space != record.space
                    {
                        return Err(Error::refused(Outcome::PolicyDenied, "use ledger owner"));
                    }
                    crate::ops::secret::queue_rejections(
                        runtime.endpoint(),
                        since.scope.space,
                        &since.readers,
                        &since.uses,
                    )
                    .await
                };
                match told.await {
                    Ok(_) => held.told = Some(now),
                    Err(error) => {
                        // Not told, so still owed.
                        if since.uses.last.saturating_add(REJECTIONS_KEPT) > now {
                            untold.push(since);
                        }
                        result = Err(error);
                    }
                }
            }
            held.since = untold;
            // Once the interval is over nothing has to be remembered.
            if held.since.is_empty() && held.told != Some(now) {
                secret_state::remove_rejected(state, handle)?;
            } else {
                secret_state::save_rejected(state, handle, &held)?;
            }
        }
        result
    }
    async fn reject(&self, ledger: Signed<rtk_custodian::UseLedgerEntry>) {
        let entry = ledger.statement;
        let Some(scope) = entry.scope else { return };
        let counted = async {
            let state = &self.context.state_dir;
            let _one = REJECTING.lock().await;
            let mut held = secret_state::load_rejected(state, entry.handle)?.unwrap_or_default();
            held.count(Untold {
                scope,
                readers: entry.readers,
                uses: RejectedUses {
                    handle: entry.handle,
                    use_name: entry.use_name.clone(),
                    count: 1,
                    first: entry.at,
                    last: entry.at,
                    first_seq: entry.seq,
                    last_seq: entry.seq,
                },
            });
            secret_state::save_rejected(state, entry.handle, &held)
        };
        if let Err(error) = counted.await {
            note!(
                Warn,
                Step::Custodian,
                "a rejected signature is on the custodian's record only",
                handle = entry.handle,
                outcome = error.outcome()
            );
        }
        // The signature is no better for the space not knowing yet.
        if let Err(error) = self.tell_rejections(false).await {
            note!(
                Warn,
                Step::Custodian,
                "rejected signatures not yet on the space's record",
                handle = entry.handle,
                outcome = error.outcome()
            );
        }
    }

    async fn call(
        &self,
        handle: SecretHandleId,
        wanted: &BoundUse,
        effect: UseEffect,
        space: Option<(rtk_types::SpaceId, rtk_types::RequestId)>,
    ) -> Result<(UseCall, secret_state::Usable)> {
        if let Some(live) = &self.behalf {
            live.require_active()?;
        }
        let (mut call, record) = self
            .uses
            .call(
                &self.context,
                &BridgeGate(self.gate.as_ref()),
                handle,
                &wanted.name,
                rtk_codec::to_vec(&wanted.parameters)
                    .map_err(|error| Error::refused(error.outcome(), "credential parameters"))?,
                wanted.content.clone(),
                effect,
                space,
                self.behalf.as_ref().map(|live| live.delegate.principal),
            )
            .await?;
        call.facts.model_reservation = wanted.model.clone();
        Ok((call, record))
    }

    /// Recheck the controller grant in the current cell (§25 D4).
    /// Only the creator publishes the grant, at activation.
    async fn grant(&self, handle: SecretHandleId, wanted: &BoundUse) -> Result<()> {
        let name = wanted.name.clone();
        let (call, record) = self.call(handle, wanted, UseEffect::Internal, None).await?;
        let granted = record
            .policy
            .uses
            .iter()
            .any(|clause| clause.name == name && record.policy.needed_grant(clause).is_some());
        // A grant records what an agent recipient got (PRD §25 D3, D4). A service
        // or a person using their own credential has no such exposure to record, and the
        // custodian refuses a grant for one.
        let me = self.context.endpoint()?.principal();
        let agent = record
            .policy
            .recipients
            .iter()
            .any(|recipient| recipient.agent && recipient.principal == me);
        if !agent || !granted {
            return Ok(());
        }
        match self
            .gate
            .call(GateCall::RecordGrant(Box::new(call)))
            .await
            .map_err(|error| Error::refused(error.outcome(), "controller grant"))?
        {
            GateAnswer::Grant(_) => {}
            GateAnswer::Refused(outcome) => {
                return Err(Error::refused(outcome, "controller grant"));
            }
            _ => return Err(Error::malformed("controller grant reply")),
        }
        Ok(())
    }

    /// Tell the secret's space of a use. A `verdict` on a signature acts on nothing outside, so its
    /// record only has to be durable here: whoever waits for the verdict does not wait for the
    /// broker. For every other use the space has it before the caller goes on.
    async fn publish(
        &self,
        ledger: &Signed<rtk_custodian::UseLedgerEntry>,
        verdict: bool,
    ) -> Result<()> {
        let runtime = self.context.endpoint()?;
        let space = match ledger.statement.scope {
            Some(scope) if scope.principal == runtime.principal() => scope.space,
            Some(_) => return Err(Error::refused(Outcome::PolicyDenied, "use ledger owner")),
            None => usable(&self.context, ledger.statement.handle).await?.space,
        };
        if verdict {
            return crate::ops::secret::queue_ledger(runtime.endpoint(), space, ledger)
                .await
                .map(drop);
        }
        crate::secret_reception::tell_use(&runtime, space, ledger).await
    }
}
/// One use as the secret's policy names it (PRD §7.11): a bound one with its adapter's parameters, a
/// contained one with its request, or a veiled one, which takes nothing.
#[derive(Clone)]
pub(crate) struct BoundUse {
    name: String,
    parameters: rtk_custodian::adapter::ParamMap,
    content: Option<Vec<u8>>,
    model: Option<rtk_custodian::ModelReservation>,
    answers: Answers,
}
/// What the custodian's answer to a use is.
#[derive(Clone, Copy)]
enum Answers {
    /// The adapter's projection.
    Projection,
    /// The destination's response, scrubbed.
    #[cfg(feature = "egress-proxy")]
    Response,
    /// One charged symbol of the declared alphabet.
    Symbol,
}
impl Answers {
    fn read(self, clause: &UseClause, output: &[u8]) -> Option<serde_json::Value> {
        match self {
            Self::Projection => {
                serde_json::from_slice(&rtk_custodian::adapter::readable(clause, output)?).ok()
            }
            #[cfg(feature = "egress-proxy")]
            Self::Response => {
                let response: rtk_custodian::sidecar::HttpOutput =
                    rtk_codec::from_slice(output).ok()?;
                Some(serde_json::json!({
                    "status": response.status,
                    "headers": response.headers,
                    "body_base64": data_encoding::BASE64.encode(&response.body),
                }))
            }
            Self::Symbol => rtk_custodian::cells::released_symbol(output)
                .ok()
                .map(|symbol| serde_json::json!({ "symbol": symbol })),
        }
    }
}
impl BoundUse {
    pub(crate) fn new(
        adapter: &str,
        operation: &str,
        parameters: impl IntoIterator<Item = (&'static str, Parameter)>,
        content: Vec<u8>,
    ) -> Self {
        Self::typed(
            format!("bound:{adapter}:{operation}"),
            parameters
                .into_iter()
                .map(|(name, value)| (name.to_owned(), value))
                .collect(),
            Some(content),
        )
    }
    /// The use `name` of a policy with `parameters`, and the document it consumes, if it does.
    pub(crate) fn typed(
        name: String,
        mut parameters: rtk_custodian::adapter::ParamMap,
        content: Option<Vec<u8>>,
    ) -> Self {
        rtk_sdk::secret_driver::bound::sign_content(&mut parameters, content.as_deref());
        Self {
            name,
            parameters,
            content,
            model: None,
            answers: Answers::Projection,
        }
    }
    /// The contained use `name` with the request it makes (§7.11, MRA-4).
    #[cfg(feature = "egress-proxy")]
    pub(crate) fn contained(name: String, request: Vec<u8>) -> Self {
        Self {
            answers: Answers::Response,
            ..Self::typed(name, Default::default(), Some(request))
        }
    }
    /// The veiled use `name`: its program and arguments are the policy's.
    pub(crate) fn veiled(name: String) -> Self {
        Self {
            answers: Answers::Symbol,
            ..Self::typed(name, Default::default(), None)
        }
    }
    /// The same provider call under the reservation of its maximum (§14.3), which it signs too.
    pub(crate) fn under(mut self, reservation: rtk_custodian::ModelReservation) -> Result<Self> {
        self.parameters.insert(
            "reservation_sha256".into(),
            Parameter::Text(reservation.digest().map_err(crate::ops::domain)?),
        );
        self.model = Some(reservation);
        Ok(self)
    }
    pub(crate) fn content_digest(&self) -> Option<[u8; 32]> {
        self.content.as_deref().map(rtk_crypto::sha256)
    }
    /// What an attempt that makes this use of `handle` commits to (§7.11 step 4).
    pub(crate) fn digest(&self, handle: SecretHandleId) -> Option<[u8; 32]> {
        rtk_sdk::secret_driver::bound::uses(handle, &self.name, &self.parameters)
    }
    /// What the use signs: its parameters, a document by its digest.
    pub(crate) fn parameters(&self) -> &rtk_custodian::adapter::ParamMap {
        &self.parameters
    }
    /// The document the use consumes.
    pub(crate) fn content(&self) -> Option<&[u8]> {
        self.content.as_deref()
    }
}
/// Whether the use `name` only judges a signature someone presented.
fn verifies(name: &str) -> bool {
    name.ends_with(":verify")
}
/// The clause of `record` that permits `operation` of `adapter`.
pub(crate) fn permitted<'a>(
    record: &'a secret_state::Usable,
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
pub(crate) struct WebhookCheck<'a> {
    pub internal: bool,
    pub source: Option<std::net::IpAddr>,
    pub check: std::pin::Pin<Box<dyn Future<Output = rtk_webhooks::Result<()>> + Send + 'a>>,
}
/// A custodian's gate for a caller that need not know which one it is.
pub(crate) trait Custody: Send + Sync {
    fn webhook<'a>(
        &'a self,
        handle: SecretHandleId,
        wanted: BoundUse,
        permit: &'a rtk_sdk::EffectPermit,
        check: WebhookCheck<'a>,
    ) -> std::pin::Pin<Box<dyn Future<Output = Used> + Send + 'a>>;
    fn run<'a>(
        &'a self,
        handle: SecretHandleId,
        wanted: BoundUse,
        permit: Option<&'a rtk_sdk::EffectPermit>,
    ) -> std::pin::Pin<Box<dyn Future<Output = Used> + Send + 'a>>;
}
impl<G: Gate> Custody for SecretUse<G> {
    fn webhook<'a>(
        &'a self,
        handle: SecretHandleId,
        wanted: BoundUse,
        permit: &'a rtk_sdk::EffectPermit,
        check: WebhookCheck<'a>,
    ) -> std::pin::Pin<Box<dyn Future<Output = Used> + Send + 'a>> {
        Box::pin(async move {
            self.perform_checked(handle, wanted, Some(permit), Some(check))
                .await
                .used
        })
    }
    fn run<'a>(
        &'a self,
        handle: SecretHandleId,
        wanted: BoundUse,
        permit: Option<&'a rtk_sdk::EffectPermit>,
    ) -> std::pin::Pin<Box<dyn Future<Output = Used> + Send + 'a>> {
        Box::pin(async move { self.perform(handle, wanted, permit).await.used })
    }
}
/// A use's end, with what it returned.
pub(crate) struct Performed {
    pub used: Used,
    /// Nothing was sent for it to the destination, and it was charged to nobody there.
    pub nothing_sent: bool,
}
impl Performed {
    fn refused(outcome: Outcome) -> Self {
        Self {
            used: Used::Refused(outcome),
            nothing_sent: true,
        }
    }
}
impl<G: Gate> SecretUse<G> {
    /// Have the custodian perform `wanted`, and tell the secret's space of it.
    pub(crate) async fn perform(
        &self,
        handle: SecretHandleId,
        wanted: BoundUse,
        permit: Option<&rtk_sdk::EffectPermit>,
    ) -> Performed {
        self.perform_checked(handle, wanted, permit, None).await
    }
    async fn perform_checked(
        &self,
        handle: SecretHandleId,
        wanted: BoundUse,
        permit: Option<&rtk_sdk::EffectPermit>,
        check: Option<WebhookCheck<'_>>,
    ) -> Performed {
        let verdict = verifies(&wanted.name);
        let (call, record) = match self.authorized(handle, &wanted, permit).await {
            Ok(authorized) => authorized,
            Err(error) => return Performed::refused(error.outcome()),
        };
        // A budget shared through the sequencer is spent before the use (§7.11 `sequenced`).
        let refused = if record.policy.budget.mode == rtk_secrets::budget::BudgetMode::Sequenced {
            match self.win_slot(&call).await {
                Ok(refused) => refused,
                Err(error) => return Performed::refused(error.outcome()),
            }
        } else {
            None
        };
        let before = refused.is_some();
        let answer = match refused {
            Some(answer) => answer,
            None => {
                let wait = match wanted.answers {
                    Answers::Symbol => rtk_custodian::cells::VEILED_USE_WAIT,
                    _ => Duration::from_secs(30),
                };
                let work = async {
                    // Only direct, on-host veiled uses have a guest to authorize.
                    #[cfg(target_os = "linux")]
                    if matches!(wanted.answers, Answers::Symbol)
                        && let Some(peer) = self.context.custodian.as_ref()
                        && peer.ingests_locally().is_ok()
                    {
                        let gate = crate::custody::control::Gate {
                            context: &self.context,
                            record: &record,
                            name: &wanted.name,
                            enforcement: self.context.classes.enforcement,
                            behalf: self.behalf.as_deref(),
                        };
                        return peer.veiled(call, gate).await;
                    }
                    let gate = BridgeGate(self.gate.as_ref());
                    let Some(check) = check else {
                        return gate.ask(GateCall::Use(Box::new(call))).await;
                    };
                    let nonce = call.passport.statement.nonce;
                    let ready = gate
                        .ask(GateCall::ConnectWebhook {
                            call: Box::new(call),
                            internal: check.internal,
                            source: check.source,
                        })
                        .await?;
                    if ready != GateAnswer::Done {
                        return Ok(ready);
                    }
                    let allowed = check.check.await.is_ok();
                    gate.ask(GateCall::ReleaseWebhook { nonce, allowed }).await
                };
                let answer = tokio::time::timeout(wait, work).await;
                match answer {
                    Ok(Ok(GateAnswer::Use(answer))) => answer,
                    Ok(Ok(GateAnswer::Refused(outcome)))
                        if !matches!(outcome, Outcome::OutcomeUnknown { .. }) =>
                    {
                        return Performed::refused(outcome);
                    }
                    _ => {
                        return Performed {
                            used: Used::Unknown,
                            nothing_sent: false,
                        };
                    }
                }
            }
        };
        let in_doubt = answer.in_doubt();
        let nothing_sent = before || answer.before_call;
        let mut used = match answer.result {
            rtk_proto::UseResult::Done { output, .. } => record
                .policy
                .uses
                .iter()
                .find(|clause| clause.name == wanted.name)
                .and_then(|clause| wanted.answers.read(clause, &output))
                .map_or(Used::Unknown, Used::Done),
            _ if in_doubt => Used::Unknown,
            rtk_proto::UseResult::Refused(outcome) => Used::Refused(outcome),
        };
        if let Some(ledger) = answer.ledger {
            if verdict
                && !matches!(&used, Used::Done(answer) if answer["valid"] == serde_json::json!(true))
            {
                self.reject(ledger).await;
            } else if self.publish(&ledger, verdict).await.is_err() {
                // The use is on the custodian's record; unpublished, the space was not told of it.
                used = Used::Unknown;
            }
        }
        Performed { used, nothing_sent }
    }

    /// Win the next slot of the space's spend register for `call`, or the custodian's refusal of
    /// the use itself.
    async fn win_slot(&self, call: &UseCall) -> Result<Option<rtk_custodian::protocol::UseAnswer>> {
        let gate = BridgeGate(self.gate.as_ref());
        use rtk_sdk::secret_driver::bound::{Preflight, preflight};
        let answer = gate
            .ask(GateCall::PreflightReserve(Box::new(call.clone())))
            .await?;
        match preflight(answer).map_err(crate::ops::domain)? {
            Preflight::Admitted => return Ok(None),
            Preflight::Settled(answer) => return Ok(Some(*answer)),
            Preflight::Reserve => {}
        }
        let runtime = self.context.endpoint()?;
        let client = runtime.sequencer().await?;
        crate::secret_register::win(
            runtime.endpoint(),
            &client,
            &gate,
            call.passport.statement.space,
            &call.passport,
        )
        .await
        .map(|()| None)
    }

    async fn authorize(
        &self,
        handle: SecretHandleId,
        wanted: &BoundUse,
        permit: Option<&rtk_sdk::EffectPermit>,
    ) -> Result<UseCall> {
        self.authorized(handle, wanted, permit)
            .await
            .map(|(call, _)| call)
    }
    /// The signed call and the record whose policy and standing govern this use.
    async fn authorized(
        &self,
        handle: SecretHandleId,
        wanted: &BoundUse,
        permit: Option<&rtk_sdk::EffectPermit>,
    ) -> Result<(UseCall, secret_state::Usable)> {
        self.grant(handle, wanted).await?;
        let effect = permit.map_or(UseEffect::Internal, rtk_sdk::EffectPermit::custodian_effect);
        self.call(
            handle,
            wanted,
            effect,
            permit
                .map(|permit| (permit.space, permit.request))
                .or(self.request),
        )
        .await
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
            model: None,
            answers: Answers::Projection,
            parameters: profile
                .parameters(request)
                .map_err(|error| rtk_bridges::Error(error.outcome()))?,
            content: Some(
                request
                    .encode()
                    .map_err(|error| rtk_bridges::Error(error.outcome()))?,
            ),
        };
        self.authorize(handle, &wanted, permit)
            .await
            .map_err(|error| rtk_bridges::Error(error.outcome()))
    }
    async fn record_use(
        &self,
        ledger: Signed<rtk_custodian::UseLedgerEntry>,
    ) -> rtk_bridges::Result<()> {
        self.publish(&ledger, verifies(&ledger.statement.use_name))
            .await
            .map_err(|error| rtk_bridges::Error(error.outcome()))
    }
    async fn record_rejection(
        &self,
        ledger: Signed<rtk_custodian::UseLedgerEntry>,
    ) -> rtk_bridges::Result<()> {
        self.reject(ledger).await;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rtk_types::{Generation, PrincipalId, SpaceId, Timestamp};

    #[test]
    fn what_a_space_is_owed_survives_a_sudden_stop() {
        let state = tempfile::tempdir().unwrap();
        let handle = SecretHandleId::from_bytes([1; 16]);
        let forged = |generation, seq| Untold {
            readers: [PrincipalId::from_bytes([2; 16])].into(),
            scope: rtk_custodian::LedgerScope {
                space: SpaceId::from_bytes([3; 16]),
                principal: PrincipalId::from_bytes([2; 16]),
                generation: Generation(generation),
                grantee: None,
                grant_digest: None,
            },
            uses: RejectedUses {
                handle,
                use_name: "verify".into(),
                count: 1,
                first: Timestamp::from_millis(seq),
                last: Timestamp::from_millis(seq),
                first_seq: seq,
                last_seq: seq,
            },
        };
        for (generation, seq) in [(1, 5), (1, 7), (2, 9)] {
            // Each is counted by a program that knows only what was kept.
            let held = secret_state::load_rejected(state.path(), handle).unwrap();
            let mut held = held.unwrap_or_default();
            held.count(forged(generation, seq));
            secret_state::save_rejected(state.path(), handle, &held).unwrap();
        }
        let kept: Vec<_> = secret_state::rejected(state.path())
            .map(|handle| handle.unwrap())
            .collect();
        assert_eq!(kept, [handle]);
        let held = secret_state::load_rejected(state.path(), handle).unwrap();
        let owed: Vec<_> = held
            .unwrap()
            .since
            .into_iter()
            .map(|held| held.uses)
            .collect();
        let told: Vec<_> = owed
            .iter()
            .map(|uses| (uses.count, uses.first_seq, uses.last_seq))
            .collect();
        assert_eq!(told, [(2, 5, 7), (1, 9, 9)]);
    }
}
