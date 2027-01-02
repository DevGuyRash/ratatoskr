//! What a creator's daemon does for its links between requests (PRD §13.5, §13.7): it imports
//! the deposits of its secret drop boxes through the custodian, and it calls its shortener with
//! a key only the custodian holds.
use crate::{
    Error, Result,
    bound_use::BoundUses,
    custody::CustodianPeer,
    endpoint::EndpointRuntime,
    ops::{DispatchContext, secret},
};
use rtk_api::dto::SecretMetadataInput;
use rtk_custodian::protocol::{AttemptReport, GateAnswer, GateCall, IngestAnswer};
use rtk_env::log::{Step, note};
use rtk_sdk::links::{
    DepositRef, OpenShortening, SecretDeposit, ShortReleased, ShortenArgs, UnshortenArgs,
};
use rtk_sdk::{
    CallResult, EffectPermit, ExternalDeclaration, ExternalResponse, LookupAnswer, Shown,
};
use rtk_secrets::policy::{Parameter, UseClause};
use rtk_types::{DurationMs, HasOutcome, LinkId, Outcome, SecretHandleId};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, path::PathBuf, sync::Arc, time::Duration};

/// How often the daemon looks for deposits to import and short URLs to remove.
const TICK: Duration = Duration::from_secs(2);

fn domain(error: impl HasOutcome) -> Error {
    Error::refused(error.outcome(), "link duties")
}

/// What a secret drop box was created with: the name its custodian derives the receiver key
/// from, and the metadata every deposit is imported under.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Intake {
    pub drop_box: [u8; 32],
    pub metadata: SecretMetadataInput,
}

fn intake_path(context: &DispatchContext, link: LinkId) -> PathBuf {
    context
        .state_dir
        .join("drop-boxes")
        .join(format!("{}.json", link.to_bare_string()))
}

/// Keep `intake` durably before the box serves.
pub(crate) fn save_intake(context: &DispatchContext, link: LinkId, intake: &Intake) -> Result<()> {
    let path = intake_path(context, link);
    let directory = context.state_dir.join("drop-boxes");
    rtk_ipc::ensure_secure_socket_dir(&directory).map_err(domain)?;
    let bytes = serde_json::to_vec(intake).map_err(|_| Error::malformed("box intake"))?;
    crate::secret_state::write_durably(&directory, &path, &bytes)
}

fn custodian(context: &DispatchContext) -> Result<&CustodianPeer> {
    context
        .custodian
        .as_ref()
        .ok_or_else(|| Error::refused(Outcome::TargetUnavailable, "custodian peer"))
}

/// One owner of an endpoint's link duties. A fault in one deposit or one short URL is logged and
/// never stops the pass. `context` is the task's own (`DispatchContext::resume_joins`).
pub(crate) async fn run(context: Arc<DispatchContext>) {
    let uses = BoundUses::default();
    let mut retries = BTreeMap::new();
    let mut tick = tokio::time::interval(TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tick.tick().await;
        let Ok(endpoint) = context.endpoint() else {
            continue;
        };
        if let Err(error) = pass(&context, &endpoint, &uses, &mut retries).await {
            note!(
                Debug,
                Step::Maintenance,
                "link duties deferred to the next pass",
                retry = TICK,
                outcome = error.outcome()
            );
        }
    }
}

async fn pass(
    context: &Arc<DispatchContext>,
    endpoint: &Arc<EndpointRuntime>,
    uses: &BoundUses,
    retries: &mut BTreeMap<LinkId, (tokio::time::Instant, Duration)>,
) -> Result<()> {
    // A fault in one duty never keeps the others.
    let taken = take_deposits(context, endpoint).await;
    let cleared = clear_intakes(context, endpoint).await;
    let unshortened = unshorten(context, endpoint, uses, retries).await;
    taken.and(cleared).and(unshortened)
}

async fn unshorten(
    context: &Arc<DispatchContext>,
    endpoint: &Arc<EndpointRuntime>,
    uses: &BoundUses,
    retries: &mut BTreeMap<LinkId, (tokio::time::Instant, Duration)>,
) -> Result<()> {
    let client = endpoint.sequencer().await?;
    if let Err(error) = crate::identity::settle_enrollment_links(endpoint).await {
        note!(
            Debug,
            Step::Enrollment,
            "link enrollments deferred",
            outcome = error.outcome()
        );
    }
    let pending = endpoint
        .endpoint()
        .links_to_unshorten()
        .await
        .map_err(domain)?;
    retries.retain(|link, _| pending.contains(link));
    for link in pending {
        if retries
            .get(&link)
            .is_some_and(|(until, _)| *until > tokio::time::Instant::now())
        {
            continue;
        }
        let spec = endpoint
            .endpoint()
            .link_shortener(link)
            .await
            .map_err(domain)?
            .ok_or_else(|| Error::refused(Outcome::NotFound, "link shortener"))?;
        if let Ok(Some(end)) = key_end(context, endpoint, spec.credential).await
            && endpoint
                .endpoint()
                .stop_short_cleanup(link, end)
                .await
                .map_err(domain)?
        {
            retries.remove(&link);
            continue;
        }
        let system = shortener(context, endpoint, uses, &spec).for_deletion(endpoint.endpoint());
        if let Err(error) = client.unshorten_link(link, &system).await {
            let delay = retry_delay(retries.get(&link).map(|(_, delay)| *delay));
            retries.insert(link, (tokio::time::Instant::now() + delay, delay));
            note!(
                Debug,
                Step::Extension,
                "short URL cleanup deferred",
                retry = delay,
                outcome = error.outcome()
            );
        } else {
            retries.remove(&link);
        }
    }
    Ok(())
}

fn retry_delay(previous: Option<Duration>) -> Duration {
    (previous.unwrap_or(TICK) * 2).min(Duration::from_secs(3600))
}

// Only positive evidence ends retries. Missing records and stale authority
// cannot establish revocation, and every use still goes through the gate.
async fn key_end(
    context: &DispatchContext,
    endpoint: &EndpointRuntime,
    handle: SecretHandleId,
) -> Result<Option<rtk_sdk::SecretEnd>> {
    let state = &context.state_dir;
    if let Some(end) = crate::secret_state::load_end(state, handle)? {
        return Ok(Some(rtk_sdk::SecretEnd::Revoked { burned: end.burned }));
    }
    let gift = match crate::secret_state::load_received(state, handle)?.filter(|held| held.accepted)
    {
        Some(received) => received.gift,
        None => crate::secret_state::load(state, handle)?.gift()?,
    };
    Ok(
        match endpoint
            .endpoint()
            .secret_standing(gift)
            .await
            .map_err(domain)?
        {
            rtk_sdk::SecretStanding::Ended(end) => Some(end),
            _ => None,
        },
    )
}

/// Have the custodian import the secret deposits that wait, and let go of those whose link ended
/// first (§13.8).
async fn take_deposits(
    context: &Arc<DispatchContext>,
    endpoint: &Arc<EndpointRuntime>,
) -> Result<()> {
    // The SDK scopes both new and resumed deposits to their current sequencer.
    // A missing home must not stop the receiver on an appointed space.
    let mut clients = endpoint.appointed_clients().await;
    if let Ok(home) = endpoint.sequencer().await {
        clients.push(home);
    }
    for client in clients {
        if let Err(error) = collect(context, endpoint, &client).await {
            note!(
                Warn,
                Step::Custodian,
                "secret box collection deferred on one route; will retry",
                outcome = error.outcome()
            );
        }
    }
    Ok(())
}

async fn collect(
    context: &Arc<DispatchContext>,
    endpoint: &Arc<EndpointRuntime>,
    client: &rtk_sdk::BrokerClient,
) -> Result<()> {
    for deposit in client.secret_deposits().await.map_err(domain)? {
        if let Err(error) = import(context, endpoint, client, deposit).await {
            note!(
                Debug,
                Step::Reception,
                "secret deposit deferred",
                outcome = error.outcome()
            );
        }
    }
    for deposit in client.unannounced_deposits().await.map_err(domain)? {
        let handle = deposit_handle(endpoint, &deposit)?;
        if let Err(error) = secret::renew_deposit(handle, endpoint, context).await {
            note!(
                Debug,
                Step::Reception,
                "deposit proposal not renewed",
                handle,
                outcome = error.outcome()
            );
        }
    }
    for deposit in client.abandoned_deposits().await.map_err(domain)? {
        if let Err(error) = discard(context, endpoint, deposit).await {
            note!(
                Debug,
                Step::Reception,
                "abandoned deposit deferred",
                outcome = error.outcome()
            );
            continue;
        }
        client.forget_deposit(deposit).await.map_err(domain)?;
    }
    Ok(())
}

/// What a deposit's secret is made from, so that importing it again is the same secret.
fn deposit_nonce(link: LinkId, digest: [u8; 32]) -> Result<[u8; 32]> {
    rtk_proto::tagged_digest("ratatoskr.daemon.deposit-handle/1", &(link, digest)).map_err(domain)
}

/// The handle a deposit is imported under. The secret is its receiver's.
fn deposit_handle(endpoint: &EndpointRuntime, deposit: &DepositRef) -> Result<SecretHandleId> {
    let nonce = deposit_nonce(deposit.link, deposit.digest)?;
    rtk_proto::secret_handle_id(endpoint.principal(), &nonce).map_err(domain)
}

/// Have the custodian import one deposit, then accept it. What the custodian refuses is rejected;
/// a custodian or store that is not there leaves it waiting.
async fn import(
    context: &Arc<DispatchContext>,
    endpoint: &Arc<EndpointRuntime>,
    client: &rtk_sdk::BrokerClient,
    deposit: SecretDeposit,
) -> Result<()> {
    let task = &deposit.task;
    let link = task.declaration.link;
    let intake: Intake = match std::fs::read(intake_path(context, link)) {
        Ok(bytes) => serde_json::from_slice(&bytes).map_err(|_| Error::malformed("box intake"))?,
        Err(error) => return Err(error.into()),
    };
    let nonce = deposit_nonce(link, task.deposit.digest().map_err(domain)?)?;
    let handle = rtk_proto::secret_handle_id(endpoint.principal(), &nonce).map_err(domain)?;
    // Its owner ended this secret already: the deposit does not bring it back.
    if crate::secret_state::load_end(&context.state_dir, handle)?.is_some() {
        return client
            .reject_deposit(task, Outcome::PolicyDenied)
            .await
            .map_err(domain);
    }
    // A box made before a bridge's secrets had bound uses alone (§17.5) can take in nothing any more:
    // whoever left this is told, and the box ends.
    let uses = &intake.metadata.policy;
    let bound = uses.contained_uses.is_empty() && uses.veiled_uses.is_empty();
    if let Err(error) = crate::secret_state::require_bound(endpoint.enrolls_as(), bound) {
        note!(
            Refused,
            Step::Bridge,
            "a drop box asks for a use that a bridge may not make; it ends, make one with bound uses",
            space = task.declaration.space,
            outcome = error.outcome()
        );
        let refused = client.reject_deposit(task, error.outcome()).await;
        refused.map_err(domain)?;
        let ended = client.revoke_link(task.declaration.space, link).await;
        return ended.map(drop).map_err(domain);
    }
    let name = intake.metadata.display_name.clone();
    let custodian = custodian(context)?;
    custodian.ingests_locally()?;
    secret::renew_deposit(handle, endpoint, context).await?;
    let (record, request) =
        secret::plan_deposit(&intake.metadata, nonce, endpoint, context).await?;
    let proposal = record.proposal.id;
    // The creator may have activated it already, without the notice: it is held.
    if record.activation.is_none() {
        let answer = custodian
            .import_deposit(
                record.creator.clone(),
                request,
                intake.drop_box,
                deposit.certificate.principal,
                task.deposit.ciphertext.clone(),
            )
            .await?;
        match answer {
            IngestAnswer::PendingActivation { .. } => {}
            IngestAnswer::Refused(outcome) => {
                crate::secret_state::remove_unactivated(&context.state_dir, handle).await?;
                return client.reject_deposit(task, outcome).await.map_err(domain);
            }
            _ => return Err(Error::malformed("deposit import reply")),
        }
    }
    rtk_env::failpoint!("secret.deposit.imported").map_err(domain)?;
    let space = task.declaration.space;
    client
        .take_secret_deposit(deposit, name, proposal)
        .await
        .map_err(domain)?;
    note!(
        Info,
        Step::Custodian,
        "custodian holds the deposit; waiting for redemption on the space's sequencer",
        space = space
    );
    Ok(())
}

/// Remove what the custodian and this daemon hold of a deposit that is nobody's: its link ended
/// before it was redeemed for it, so the receiver was never told of it.
async fn discard(
    context: &Arc<DispatchContext>,
    endpoint: &EndpointRuntime,
    deposit: DepositRef,
) -> Result<()> {
    let handle = deposit_handle(endpoint, &deposit)?;
    match crate::secret_state::load(&context.state_dir, handle) {
        Ok(record) if record.activation.is_none() => {}
        // Never planned, or activated by its creator all the same.
        Ok(_) => return Ok(()),
        Err(error) if error.outcome() == Outcome::NotFound => return Ok(()),
        Err(error) => return Err(error),
    }
    match custodian(context)?.gate(GateCall::Burn { handle }).await? {
        GateAnswer::Done | GateAnswer::Refused(Outcome::NotFound) => {}
        GateAnswer::Refused(outcome) => {
            return Err(Error::refused(outcome, "abandoned deposit"));
        }
        _ => return Err(Error::malformed("custodian burn reply")),
    }
    crate::secret_state::remove_unactivated(&context.state_dir, handle).await
}

/// Remove the intakes of boxes that ended.
async fn clear_intakes(
    context: &Arc<DispatchContext>,
    endpoint: &Arc<EndpointRuntime>,
) -> Result<()> {
    let entries = match std::fs::read_dir(context.state_dir.join("drop-boxes")) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    for entry in entries {
        let path = entry?.path();
        let Some(link) = path
            .file_stem()
            .and_then(|name| name.to_str())
            .and_then(|name| LinkId::from_bare_str(name).ok())
        else {
            continue;
        };
        if endpoint.endpoint().link_over(link).await.map_err(domain)? {
            std::fs::remove_file(path)?;
        }
    }
    Ok(())
}

/// The adapter's one operation without an effect: whether a short URL is there.
const LOOKUP: &str = "lookup";

/// One bound use of the creator's shlink key: the custodian performs the adapter's `operation`
/// with `parameters` under the journaled `permit`, which a lookup only names.
pub trait ShlinkUse: Send + Sync {
    /// How the custodian says the call of `permit` ended.
    fn attempted(
        &self,
        permit: &EffectPermit,
    ) -> impl Future<Output = Result<AttemptReport>> + Send;

    fn clause(&self, operation: &'static str) -> impl Future<Output = Result<UseClause>> + Send;

    /// What the attempt of [`Self::send`] commits to. None where no custodian compares it.
    fn digest(
        &self,
        _clause: &UseClause,
        _parameters: &BTreeMap<String, Parameter>,
    ) -> Option<[u8; 32]> {
        None
    }

    fn send(
        &self,
        clause: &UseClause,
        parameters: BTreeMap<String, Parameter>,
        permit: &EffectPermit,
    ) -> impl Future<Output = Result<ShlinkAnswer>> + Send;
}

/// What the custodian answered, and whether it refused before the shortener was reached.
pub struct ShlinkAnswer {
    pub result: rtk_proto::UseResult,
    pub before_call: bool,
}

impl ShlinkAnswer {
    fn refused(outcome: Outcome) -> Self {
        Self {
            result: rtk_proto::UseResult::Refused(outcome),
            before_call: true,
        }
    }
}

/// The daemon's custodian as the shortener's key is used through it.
pub(crate) struct Custody<'a> {
    context: &'a Arc<DispatchContext>,
    endpoint: &'a Arc<EndpointRuntime>,
    uses: &'a BoundUses,
    credential: SecretHandleId,
}

impl ShlinkUse for Custody<'_> {
    async fn attempted(&self, permit: &EffectPermit) -> Result<AttemptReport> {
        crate::reconciler::custodian_report(self.context, permit).await
    }

    async fn clause(&self, operation: &'static str) -> Result<UseClause> {
        let record = crate::bound_use::usable(self.context, self.credential).await?;
        record
            .policy
            .clause(&format!("bound:shlink:{operation}"))
            .cloned()
            .map_err(domain)
    }

    fn digest(
        &self,
        clause: &UseClause,
        parameters: &BTreeMap<String, Parameter>,
    ) -> Option<[u8; 32]> {
        rtk_sdk::secret_driver::bound::uses(self.credential, &clause.name, parameters)
    }

    async fn send(
        &self,
        clause: &UseClause,
        parameters: BTreeMap<String, Parameter>,
        permit: &EffectPermit,
    ) -> Result<ShlinkAnswer> {
        let custodian = match custodian(self.context) {
            Ok(peer) => peer,
            Err(error) => return Ok(ShlinkAnswer::refused(error.outcome())),
        };
        let name = &clause.name;
        // Every other operation changes something at the shortener and is journaled.
        let (effect, request) = if name == "bound:shlink:lookup" {
            (rtk_proto::UseEffect::Internal, None)
        } else {
            (
                permit.custodian_effect(),
                Some((permit.space, permit.request)),
            )
        };
        let prepared = self
            .uses
            .call(
                self.context,
                custodian,
                self.credential,
                name,
                rtk_codec::to_vec(&parameters).map_err(domain)?,
                None,
                effect,
                request,
                None,
            )
            .await;
        let (call, record) = match prepared {
            Ok(value) => value,
            Err(error) => return Ok(ShlinkAnswer::refused(error.outcome())),
        };
        if record.policy.clause(name).ok() != Some(clause) {
            return Ok(ShlinkAnswer::refused(Outcome::PolicyDenied));
        }
        let GateAnswer::Use(answer) = custodian.gate(GateCall::Use(Box::new(call))).await? else {
            return Err(Error::malformed("shortener use reply"));
        };
        if let Some(ledger) = &answer.ledger {
            let client = self.endpoint.sequencer().await?;
            secret::post_ledger(self.endpoint.endpoint(), &client, record.space, ledger).await?;
        }
        Ok(ShlinkAnswer {
            result: answer.result,
            before_call: answer.before_call,
        })
    }
}

/// The creator's shortener as the effect runner calls it (§13.7, E5): the link's public URL
/// goes to the shortener under the creator's own shlink key, which never reaches this process.
pub struct Shortener<U> {
    uses: U,
    origin: String,
    deletions: Option<rtk_sdk::Endpoint>,
}

impl<U: ShlinkUse> Shortener<U> {
    pub fn new(uses: U, origin: String) -> Self {
        Self {
            uses,
            origin,
            deletions: None,
        }
    }

    /// Recover the original alias and mapping from the durable deletion request, even on restart.
    pub fn for_deletion(mut self, endpoint: &rtk_sdk::Endpoint) -> Self {
        self.deletions = Some(endpoint.clone());
        self
    }

    /// What the call returned, or would have.
    fn response(call: &OpenShortening, permit: &EffectPermit) -> Result<Option<ExternalResponse>> {
        let body = if call.deletes.is_some() {
            Vec::new()
        } else {
            ShortReleased {
                short_url: call.short_url(permit).as_str().to_owned(),
            }
            .body()
            .map_err(domain)?
        };
        Ok(Some(ExternalResponse {
            status: Some(200),
            body,
        }))
    }

    /// What the custodian's own record shows of how the call of `permit` ended.
    pub async fn recorded(
        &self,
        call: &OpenShortening,
        permit: &EffectPermit,
    ) -> Result<Option<Shown>> {
        Ok(match self.uses.attempted(permit).await? {
            AttemptReport::Done { .. } => {
                Some(crate::reconciler::answered(Self::response(call, permit)?))
            }
            _ => None,
        })
    }

    /// What the shortener itself shows, where the key's policy has the use `bound:shlink:lookup`.
    /// A short URL that is there was made, and one that is gone was deleted. The other way round
    /// shows nothing: the shortener may still be working on the request.
    pub async fn looked_up(
        &self,
        call: &OpenShortening,
        permit: &EffectPermit,
    ) -> Result<Option<Shown>> {
        let Some(found) = self.present(call, permit).await? else {
            return Ok(None);
        };
        if found == call.deletes.is_some() {
            return Ok(None);
        }
        Ok(Some(Shown {
            resolution: rtk_proto::Resolution::ConfirmedDone,
            response: Self::response(call, permit)?,
            note: if found {
                "the shortener has the short URL this call asked for"
            } else {
                "the short name no longer leads to this link"
            }
            .into(),
        }))
    }

    // Bind the request to the creator's signed hosting choice before handing it
    // to the gate. Reconciliation takes this same path.
    async fn use_key(
        &self,
        operation: &'static str,
        parameters: BTreeMap<String, Parameter>,
        permit: &EffectPermit,
    ) -> Result<ShlinkAnswer> {
        match self.hosted(operation, parameters).await {
            Ok((clause, parameters)) => self.uses.send(&clause, parameters, permit).await,
            Err(error) => Ok(ShlinkAnswer::refused(error.outcome())),
        }
    }

    /// The policy's clause for `operation`, and `parameters` with the hosting choice it names.
    async fn hosted(
        &self,
        operation: &'static str,
        mut parameters: BTreeMap<String, Parameter>,
    ) -> Result<(UseClause, BTreeMap<String, Parameter>)> {
        let clause = self.uses.clause(operation).await?;
        let denied = || Error::refused(Outcome::PolicyDenied, "shortener hosting");
        let Some(rtk_secrets::policy::ParameterRule::Enumeration(modes)) =
            clause.parameters.get("hosting")
        else {
            return Err(denied());
        };
        let Some(mode) = modes.first().filter(|_| modes.len() == 1) else {
            return Err(denied());
        };
        if !matches!(&clause.destination, rtk_secrets::policy::Destination::Origin {origin, ..} if origin == &self.origin)
        {
            return Err(denied());
        }
        if mode == "unlisted" {
            rtk_env::log::note!(
                Info,
                rtk_env::log::Step::Disclosure,
                "calling an unlisted personal shortener under its dedicated signed policy"
            );
        }
        parameters.insert("hosting".into(), Parameter::Text(mode.clone()));
        Ok((clause, parameters))
    }

    // The custodian compares the supplied long URL inside the adapter. Its
    // projection must never disclose a replacement destination to this process.
    async fn present(&self, call: &OpenShortening, permit: &EffectPermit) -> Result<Option<bool>> {
        let short_url = call.short_url(permit).as_str().to_owned();
        let text = Parameter::Text;
        let slug = short_url.rsplit('/').next().unwrap_or_default().to_owned();
        let parameters = BTreeMap::from([
            ("slug".into(), text(slug)),
            ("long_url".into(), text(call.args.long_url.clone())),
            ("expiry_ms".into(), milliseconds(call.args.expiry)?),
            (
                "max_visits".into(),
                Parameter::Integer(i64::from(call.args.max_visits)),
            ),
        ]);
        let answer = self.use_key(LOOKUP, parameters, permit).await?;
        let output = match answer.result {
            rtk_proto::UseResult::Done { output, .. } => output,
            rtk_proto::UseResult::Refused(outcome) if answer.before_call => {
                return Err(Error::refused(outcome, "shortener lookup refused"));
            }
            _ => return Ok(None),
        };
        #[derive(Deserialize)]
        struct Projected {
            found: bool,
        }
        let Projected { found } = serde_json::from_slice(&output)
            .map_err(|_| Error::malformed("shortener lookup answer"))?;
        Ok(Some(found))
    }

    /// What the custodian is asked for with the arguments of `op`.
    fn asked(op: &str, args: &[u8]) -> Result<(&'static str, BTreeMap<String, Parameter>)> {
        let text = Parameter::Text;
        let mut parameters = BTreeMap::new();
        let create = op == rtk_sdk::links::SHORTEN;
        if create {
            let args: ShortenArgs = rtk_codec::from_slice(args).map_err(domain)?;
            parameters.insert("long_url".into(), text(args.long_url));
            parameters.insert("expiry_ms".into(), milliseconds(args.expiry)?);
            parameters.insert(
                "max_visits".into(),
                Parameter::Integer(i64::from(args.max_visits)),
            );
            parameters.insert(
                "tags_json".into(),
                text(
                    serde_json::to_string(&args.tags)
                        .map_err(|_| Error::malformed("shortener tags"))?,
                ),
            );
        } else {
            let args: UnshortenArgs = rtk_codec::from_slice(args).map_err(domain)?;
            parameters.insert("short_url".into(), text(args.short_url));
        }
        Ok((if create { "create" } else { "delete" }, parameters))
    }

    async fn perform(&self, permit: &EffectPermit, op: &str, args: &[u8]) -> Result<CallResult> {
        let create = op == rtk_sdk::links::SHORTEN;
        let (operation, parameters) = Self::asked(op, args)?;
        let answer = self.use_key(operation, parameters, permit).await?;
        Ok(match answer.result {
            rtk_proto::UseResult::Done { output, .. } => {
                let body = if create {
                    #[derive(Deserialize)]
                    struct Projected {
                        short_url: String,
                    }
                    let projected: Projected = serde_json::from_slice(&output)
                        .map_err(|_| Error::malformed("shortener answer"))?;
                    ShortReleased {
                        short_url: projected.short_url,
                    }
                    .body()
                    .map_err(domain)?
                } else {
                    Vec::new()
                };
                CallResult::Done(ExternalResponse {
                    status: Some(200),
                    body,
                })
            }
            rtk_proto::UseResult::Refused(outcome) => {
                let response = ExternalResponse {
                    status: None,
                    body: outcome.to_string().into_bytes(),
                };
                if answer.before_call {
                    CallResult::Refused(response)
                } else {
                    CallResult::Ambiguous(response)
                }
            }
        })
    }
}

fn milliseconds(at: rtk_types::Timestamp) -> Result<Parameter> {
    i64::try_from(at.as_millis())
        .map(Parameter::Integer)
        .map_err(|_| Error::malformed("link expiry"))
}

impl<U: ShlinkUse> rtk_sdk::ExternalSystem for Shortener<U> {
    fn declaration(&self) -> ExternalDeclaration {
        let delete = self.deletions.is_some();
        ExternalDeclaration {
            durable_external_keys: false,
            external_lookup: delete,
            external_retention: DurationMs::ZERO,
            duplicate_tolerant: delete,
        }
    }

    fn target(&self) -> &str {
        &self.origin
    }

    async fn uses(
        &self,
        _: Option<rtk_proto::LedgerId>,
        op: &str,
        args: &[u8],
    ) -> Option<[u8; 32]> {
        let (operation, parameters) = Self::asked(op, args).ok()?;
        let (clause, parameters) = self.hosted(operation, parameters).await.ok()?;
        self.uses.digest(&clause, &parameters)
    }

    async fn call(&self, permit: &EffectPermit, op: &str, args: &[u8]) -> CallResult {
        match self.perform(permit, op, args).await {
            Ok(result) => result,
            // A fault here cannot tell whether the custodian reached the shortener.
            Err(error) => CallResult::Ambiguous(ExternalResponse {
                status: None,
                body: error.outcome().to_string().into_bytes(),
            }),
        }
    }

    async fn lookup(&self, permit: &EffectPermit) -> LookupAnswer {
        let Some(endpoint) = &self.deletions else {
            return LookupAnswer::Unknown;
        };
        let Ok(calls) = endpoint.open_shortenings().await else {
            return LookupAnswer::Unknown;
        };
        let Some(call) = calls.into_iter().find(|call| {
            call.space == permit.space
                && call.request == permit.request
                && call.deletes.is_some()
                && call.args.origin == self.origin
        }) else {
            return LookupAnswer::Unknown;
        };
        match self.present(&call, permit).await {
            Ok(Some(false)) => LookupAnswer::Found(ExternalResponse {
                status: Some(200),
                body: Vec::new(),
            }),
            Ok(Some(true)) => LookupAnswer::NotFound,
            Err(error) => LookupAnswer::Refused(error.outcome()),
            _ => LookupAnswer::Unknown,
        }
    }
}

/// The shortener of one link, through this daemon's custodian.
pub(crate) fn shortener<'a>(
    context: &'a Arc<DispatchContext>,
    endpoint: &'a Arc<EndpointRuntime>,
    uses: &'a BoundUses,
    spec: &rtk_sdk::links::ShortenSpec,
) -> Shortener<Custody<'a>> {
    shortener_at(
        context,
        endpoint,
        uses,
        spec.credential,
        spec.origin.clone(),
    )
}

/// The shortener at `origin`, used with the key `credential`.
pub(crate) fn shortener_at<'a>(
    context: &'a Arc<DispatchContext>,
    endpoint: &'a Arc<EndpointRuntime>,
    uses: &'a BoundUses,
    credential: SecretHandleId,
    origin: String,
) -> Shortener<Custody<'a>> {
    Shortener::new(
        Custody {
            context,
            endpoint,
            uses,
            credential,
        },
        origin,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cleanup_wait_doubles_then_stays_at_an_hour() {
        let mut last = None;
        for seconds in [4, 8, 16, 32, 64, 128, 256, 512, 1024, 2048, 3600, 3600] {
            let delay = retry_delay(last);
            assert_eq!(delay, Duration::from_secs(seconds));
            last = Some(delay);
        }
    }
}
