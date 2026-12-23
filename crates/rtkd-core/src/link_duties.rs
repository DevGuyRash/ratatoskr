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
use rtk_custodian::protocol::{GateAnswer, GateCall, IngestAnswer};
use rtk_sdk::links::{DepositTask, ShortReleased, ShortenArgs, UnshortenArgs};
use rtk_sdk::{CallResult, EffectPermit, ExternalDeclaration, ExternalResponse, LookupAnswer};
use rtk_secrets::policy::Parameter;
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
        .join(format!("{link}.json"))
}

/// Keep `intake` durably before the box serves.
pub(crate) fn save_intake(context: &DispatchContext, link: LinkId, intake: &Intake) -> Result<()> {
    let path = intake_path(context, link);
    let directory = context.state_dir.join("drop-boxes");
    rtk_ipc::ensure_secure_socket_dir(&directory).map_err(domain)?;
    let bytes = serde_json::to_vec(intake).map_err(|_| Error::malformed("box intake"))?;
    let temporary = path.with_extension("partial");
    std::fs::write(&temporary, bytes)?;
    std::fs::rename(temporary, path)?;
    Ok(())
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
    let mut tick = tokio::time::interval(TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tick.tick().await;
        let Ok(endpoint) = context.endpoint() else {
            continue;
        };
        if let Err(error) = pass(&context, &endpoint, &uses).await {
            tracing::debug!(outcome = %error.outcome(), "link duties deferred");
        }
    }
}

async fn pass(
    context: &Arc<DispatchContext>,
    endpoint: &Arc<EndpointRuntime>,
    uses: &BoundUses,
) -> Result<()> {
    let client = endpoint.sequencer().await?;
    for task in client.pending_secret_deposits().await.map_err(domain)? {
        if let Err(error) = import(context, endpoint, &task).await {
            tracing::debug!(outcome = %error.outcome(), "secret deposit deferred");
        }
    }
    for link in endpoint
        .endpoint()
        .links_to_unshorten()
        .await
        .map_err(domain)?
    {
        let spec = endpoint
            .endpoint()
            .link_shortener(link)
            .await
            .map_err(domain)?
            .ok_or_else(|| Error::refused(Outcome::NotFound, "link shortener"))?;
        let system = shortener(context, endpoint, uses, &spec);
        if let Err(error) = client.unshorten_link(link, &system).await {
            tracing::debug!(outcome = %error.outcome(), "short URL cleanup deferred");
        }
    }
    Ok(())
}

/// Have the custodian import one deposit, then screen the notice that it is held. What the
/// custodian or the creator's rules refuse is rejected; a custodian or store that is not there
/// leaves it waiting.
async fn import(
    context: &Arc<DispatchContext>,
    endpoint: &Arc<EndpointRuntime>,
    task: &DepositTask,
) -> Result<()> {
    let client = endpoint.sequencer().await?;
    let link = task.declaration.link;
    let intake: Intake = match std::fs::read(intake_path(context, link)) {
        Ok(bytes) => serde_json::from_slice(&bytes).map_err(|_| Error::malformed("box intake"))?,
        Err(error) => return Err(error.into()),
    };
    let certificate = client.secret_depositor(task).await.map_err(domain)?;
    let nonce = rtk_proto::tagged_digest(
        "ratatoskr.daemon.deposit-handle/1",
        &(link, task.deposit.digest().map_err(domain)?),
    )
    .map_err(domain)?;
    let handle = rtk_proto::secret_handle_id(endpoint.principal(), &nonce).map_err(domain)?;
    // Its owner ended this secret already: the deposit does not bring it back.
    if crate::secret_state::load_end(&context.state_dir, handle)?.is_some() {
        return client
            .reject_deposit(task, Outcome::PolicyDenied)
            .await
            .map_err(domain);
    }
    let name = intake.metadata.display_name.clone();
    let custodian = custodian(context)?;
    custodian.ingests_locally()?;
    let (record, request) =
        secret::plan_deposit(&intake.metadata, nonce, endpoint, context).await?;
    let answer = custodian
        .import_deposit(
            record.creator.clone(),
            request,
            intake.drop_box,
            certificate.principal,
            task.deposit.ciphertext.clone(),
        )
        .await?;
    match answer {
        IngestAnswer::PendingActivation { .. } => client
            .hold_secret_deposit(task.clone(), certificate, name, record.proposal.id)
            .await
            .map_err(domain),
        IngestAnswer::Refused(outcome) => {
            crate::secret_state::remove(&context.state_dir, handle)?;
            client.reject_deposit(task, outcome).await.map_err(domain)
        }
        _ => Err(Error::malformed("deposit import reply")),
    }
}

/// One bound use of the creator's shlink key: the custodian performs the adapter's `operation`
/// with `parameters` under the journaled `permit`.
pub trait ShlinkUse: Send + Sync {
    fn perform(
        &self,
        operation: &'static str,
        parameters: BTreeMap<String, Parameter>,
        permit: &EffectPermit,
    ) -> impl Future<Output = Result<ShlinkAnswer>> + Send;
}

/// What the custodian answered, and whether it refused before the shortener was reached.
pub struct ShlinkAnswer {
    pub result: rtk_proto::UseResult,
    pub before_call: bool,
}

/// The daemon's custodian as the shortener's key is used through it.
pub(crate) struct Custody<'a> {
    context: &'a Arc<DispatchContext>,
    endpoint: &'a Arc<EndpointRuntime>,
    uses: &'a BoundUses,
    credential: SecretHandleId,
}

impl ShlinkUse for Custody<'_> {
    async fn perform(
        &self,
        operation: &'static str,
        parameters: BTreeMap<String, Parameter>,
        permit: &EffectPermit,
    ) -> Result<ShlinkAnswer> {
        let custodian = custodian(self.context)?;
        let (call, record) = self
            .uses
            .call(
                self.context,
                custodian,
                self.credential,
                &format!("bound:shlink:{operation}"),
                rtk_codec::to_vec(&parameters).map_err(domain)?,
                None,
                permit.custodian_effect(),
                Some((permit.space, permit.request)),
            )
            .await?;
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
}

impl<U: ShlinkUse> Shortener<U> {
    pub fn new(uses: U, origin: String) -> Self {
        Self { uses, origin }
    }

    async fn perform(&self, permit: &EffectPermit, op: &str, args: &[u8]) -> Result<CallResult> {
        let text = Parameter::Text;
        let mut parameters =
            BTreeMap::from([("hosting".into(), text("principal-own-instance".into()))]);
        let create = op == rtk_sdk::links::SHORTEN;
        if create {
            let args: ShortenArgs = rtk_codec::from_slice(args).map_err(domain)?;
            parameters.insert("long_url".into(), text(args.long_url));
            parameters.insert(
                "expiry_ms".into(),
                Parameter::Integer(
                    i64::try_from(args.expiry.as_millis())
                        .map_err(|_| Error::malformed("link expiry"))?,
                ),
            );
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
        let operation = if create { "create" } else { "delete" };
        let answer = self.uses.perform(operation, parameters, permit).await?;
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

impl<U: ShlinkUse> rtk_sdk::ExternalSystem for Shortener<U> {
    fn declaration(&self) -> ExternalDeclaration {
        ExternalDeclaration {
            durable_external_keys: false,
            external_lookup: false,
            external_retention: DurationMs::ZERO,
            duplicate_tolerant: false,
        }
    }

    fn target(&self) -> &str {
        &self.origin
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

    async fn lookup(&self, _: &EffectPermit) -> LookupAnswer {
        LookupAnswer::Unknown
    }
}

/// The shortener of one link, through this daemon's custodian.
pub(crate) fn shortener<'a>(
    context: &'a Arc<DispatchContext>,
    endpoint: &'a Arc<EndpointRuntime>,
    uses: &'a BoundUses,
    spec: &rtk_sdk::links::ShortenSpec,
) -> Shortener<Custody<'a>> {
    Shortener::new(
        Custody {
            context,
            endpoint,
            uses,
            credential: spec.credential,
        },
        spec.origin.clone(),
    )
}
