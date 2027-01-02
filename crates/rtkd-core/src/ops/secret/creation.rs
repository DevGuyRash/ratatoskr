//! Secret creation paths other than import, through the local API (PRD §7.11 "Lifecycle:
//! create", §10.6, Appendix F; spec 07). `generate` has the custodian create the value itself
//! once the creator's confirming device has activated the policy and granted its pass-through
//! uses; only the value's public part ever leaves the custodian. `exchange` has the creator
//! upload an authorization code straight to the custodian; at activation the endpoint journals
//! the E3 creation and the custodian redeems the code at the issuer under that attempt's key, so
//! the issuer and the custodian alone see the credential. A [`MintTarget`] is the same creation with
//! a cloud provider's key in place of the code: the activation is the person's decision about this
//! one token, and the custodian checks it before it asks the provider.
//!
//! An exchange nobody knows the end of is not begun again. [`finish_exchange`] asks the custodian,
//! which keeps how it ended, and then the issuer, if that offers to close the exchange's key. It
//! then installs the secret as the person activated it, or lets the activation go.
//!
//! An import's activation proposal carries the bare policy (CI-3′). Any other path's carries a
//! [`CreationDecision`], so the confirming device renders what will be created and proposals
//! made before these paths existed still decode.
use super::*;
use crate::custody::{CustodianPeer, ExchangeTarget};
use crate::reconciler::Pass;
use crate::secret_state::{self, Exchanging, Record};
use rtk_custodian::protocol::{
    AttemptReport, CreatorContext, ExchangeEnd, GenerateSpec, IngestAnswer,
};
use rtk_proto::Resolution;
use rtk_sdk::{
    CallResult, EffectOutcome, EffectPermit, EffectRunner, EffectStanding, ExternalDeclaration,
    ExternalResponse, ExternalSystem, LookupAnswer, RequestSpec, Shown,
};
use serde::{Deserialize, Serialize};

/// How long a journaled exchange waits for its request to be sequenced.
const WAIT: std::time::Duration = std::time::Duration::from_secs(30);

/// What an activation proposal decides when the value does not come from an import.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CreationDecision {
    /// How the value is created.
    pub creation: Creation,
    /// The secret's display name.
    pub display_name: String,
    /// For an exchange, the entropy of the issuer's documented format, as the creator declared
    /// it; the custodian takes the lower of it and its own estimate (§7.11 "Where H comes
    /// from"). A generated value's entropy is the generator's.
    pub declared_entropy_bits: Option<u32>,
    /// The creator's policy for it.
    pub policy: UsePolicy,
}

/// A creation path the custodian performs at activation.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum Creation {
    /// The custodian generates the value (§7.11 "generate").
    Generate(GenerateSpec),
    /// The custodian redeems the uploaded authorization code at the issuer (§7.11 "exchange").
    Exchange(ExchangeTarget),
    /// The custodian has a cloud provider issue one token with a key it holds (§7.11 "exchange").
    Mint(Box<MintTarget>),
}

/// The key a token is issued with, and the one use of it that does.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MintTarget {
    pub key: SecretHandleId,
    pub key_name: String,
    pub generation: Generation,
    /// The use in the key's policy: its destination is the issuer, and its parameters name one
    /// account and one scope.
    pub clause: UseClause,
}

impl MintTarget {
    /// The use's parameters. The policy leaves no choice in any of them.
    fn parameters(&self) -> Result<rtk_custodian::adapter::ParamMap> {
        self.clause
            .parameters
            .iter()
            .filter(|(name, _)| *name != "content_sha256")
            .map(|(name, rule)| match rule {
                ParameterRule::Enumeration(values) if values.len() == 1 => {
                    Ok(values.iter().next().map(|value| {
                        (
                            name.clone(),
                            rtk_secrets::policy::Parameter::Text(value.clone()),
                        )
                    }))
                }
                _ => Err(Error::refused(
                    Outcome::PolicyDenied,
                    "an issuing key names one account and one scope",
                )),
            })
            .filter_map(Result::transpose)
            .collect()
    }
    fn shown(&self, name: &str) -> String {
        match self.clause.parameters.get(name) {
            Some(ParameterRule::Enumeration(values)) => {
                format!("{:?}", values.iter().next().map_or("", String::as_str))
            }
            _ => "(not named)".to_owned(),
        }
    }
    /// The issuer's token endpoint.
    fn issuer(&self) -> String {
        let origin = match &self.clause.destination {
            Destination::Origin { origin, .. } => origin.as_str(),
            _ => "",
        };
        let path = match self.clause.parameters.get("token_path") {
            Some(ParameterRule::Enumeration(values)) => {
                values.iter().next().map_or("", String::as_str)
            }
            _ => "",
        };
        format!("{origin}{path}")
    }
    /// The controllers' grant this token needs, which counts only inside the confirmation that
    /// shows it.
    pub(crate) fn grant(
        &self,
        creator: rtk_types::PrincipalId,
        expires: rtk_types::Timestamp,
    ) -> rtk_secrets::policy::ControllerGrant {
        rtk_secrets::policy::ControllerGrant {
            kind: rtk_secrets::policy::ControllerGrantKind::Issue,
            creator,
            handle: self.key,
            generation: self.generation,
            recipient: creator,
            destination: self.clause.destination.clone(),
            use_name: self.clause.name.clone(),
            expires,
            acknowledgment: rtk_secrets::policy::ISSUE_ACKNOWLEDGMENT.into(),
        }
    }
}

/// The key `input` names, if its creator may have a token issued with it for a secret that ends at
/// `expiry`.
pub(super) async fn mint_target(
    input: &rtk_api::dto::SecretMintInput,
    metadata: &rtk_api::dto::SecretMetadataInput,
    context: &DispatchContext,
) -> Result<MintTarget> {
    let refused = |reason: &'static str| Error::refused(Outcome::PolicyDenied, reason);
    if rtk_custodian::adapter::built("assertion-exchange").is_none() {
        return Err(Error::absent(
            "secret.adapter.assertion-exchange is not built",
        ));
    }
    let endpoint = context.endpoint()?;
    let key = crate::bound_use::usable(context, input.key).await?;
    if key.space != metadata.space {
        return Err(Error::refused(
            Outcome::NotFound,
            "the issuing key is not of this space",
        ));
    }
    if key.policy.creator != endpoint.principal() {
        return Err(refused("only the key's creator issues with it"));
    }
    if metadata.kind != rtk_types::SecretKind::Token {
        return Err(refused("a cloud provider issues a secret of kind token"));
    }
    let clause = key
        .policy
        .uses
        .iter()
        .find(|clause| clause.name == rtk_custodian::settle::ISSUE)
        .cloned()
        .ok_or_else(|| refused("the key's policy does not let it issue a token"))?;
    if metadata.policy.expiry > key.policy.expires
        || metadata.policy.expiry
            > endpoint
                .endpoint()
                .now()
                .saturating_add(rtk_custodian::settle::SHORTEST_TOKEN)
    {
        return Err(refused(
            "the provider's token may live only an hour: let the new secret end within 59 minutes, and not after its key",
        ));
    }
    let target = MintTarget {
        key: input.key,
        key_name: key
            .payload
            .as_ref()
            .map(|payload| payload.handle.display_name().to_owned())
            .unwrap_or_default(),
        generation: key.policy.generation,
        clause,
    };
    target.parameters()?;
    Ok(target)
}

impl Creation {
    /// What the confirming device shows for this path.
    pub(super) fn rendered(&self) -> String {
        match self {
            Self::Generate(spec) => format!(
                "The custodian generates the value ({}); nothing but its public part leaves it, and no one sees the value.",
                match spec {
                    GenerateSpec::Ed25519SigningKey => "an Ed25519 signing key".to_owned(),
                    GenerateSpec::Token { bytes } => format!("a random token of {bytes} bytes"),
                    GenerateSpec::MacKey => "a random 32-byte MAC key".to_owned(),
                }
            ),
            Self::Exchange(target) => {
                let mut text = format!(
                    "The custodian redeems the uploaded authorization code at {} for client {:?}, once; the issuer and the custodian alone see the credential.",
                    target.token_url, target.client_id
                );
                if let Some(other) = &target.companion {
                    text.push_str(&format!(" The second authorization code issues a separate credential for twin {} generation {} with the same subject and scope. Both replies are compared on every guarded read.",other.handle,other.generation.0));
                }
                if let Some(url) = &target.settlement_url {
                    text.push_str(&format!(
                        " If nobody learns how that ended, {url} is asked to revoke what it issued for this exchange."
                    ));
                }
                text
            }
            Self::Mint(target) => format!(
                "The custodian has {} issue one access token with your key {:?} ({} generation {}), for the {} account {} with scope {}. The issuer and the custodian alone see the token. You decide about this one token. Nobody can list or revoke it at the issuer: it works until it expires there, which is an hour or more and at most 28 hours after it is issued, even if you end this secret sooner.",
                target.issuer(),
                target.key_name,
                target.key,
                target.generation.0,
                target.shown("profile"),
                target.shown("client_id"),
                target.shown("scope"),
            ),
        }
    }
}

/// The policy an activation proposal decides, with its creation path (`None` for an import).
pub fn activation_decision(decision: &[u8]) -> Result<(UsePolicy, Option<CreationDecision>)> {
    if let Ok(policy) = rtk_codec::from_slice::<UsePolicy>(decision) {
        return Ok((policy, None));
    }
    let created: CreationDecision = rtk_codec::from_slice(decision)
        .map_err(|_| Error::malformed("secret activation decision"))?;
    Ok((created.policy.clone(), Some(created)))
}

/// How a secret this endpoint created got its value, for the handle's creation-path label.
pub(crate) fn origin(record: &crate::secret_state::Record) -> Result<IngestOrigin> {
    Ok(match activation_decision(&record.proposal.decision)?.1 {
        None => record
            .authority
            .as_ref()
            .map_or(IngestOrigin::Import, |authority| authority.statement.origin),
        Some(created) => match created.creation {
            Creation::Generate(_) => IngestOrigin::Generate,
            Creation::Exchange(_) | Creation::Mint(_) => IngestOrigin::Exchange,
        },
    })
}

pub(super) fn generate_spec(input: rtk_api::dto::SecretGenerateInput) -> GenerateSpec {
    match input {
        rtk_api::dto::SecretGenerateInput::Ed25519SigningKey {} => GenerateSpec::Ed25519SigningKey,
        rtk_api::dto::SecretGenerateInput::Token { bytes } => GenerateSpec::Token { bytes },
        rtk_api::dto::SecretGenerateInput::MacKey {} => GenerateSpec::MacKey,
    }
}

/// An exchange's issuer: an exact HTTPS token endpoint, a client and a redirect URI of bounded
/// size. The custodian's network policy decides whether it may be reached.
pub(super) fn exchange_target(input: &rtk_api::dto::SecretExchangeInput) -> Result<ExchangeTarget> {
    let token = rtk_net::Destination::parse(&input.token_url).map_err(domain)?;
    if token.protocol() != rtk_net::Protocol::Https
        || token.url() != input.token_url
        || input.client_id.is_empty()
        || input.client_id.len() > 256
        || input.redirect_uri.is_empty()
        || input.redirect_uri.len() > 2048
        || input
            .settlement_url
            .as_ref()
            .is_some_and(|url| !rtk_custodian::settle::closes_at_issuer(url, &input.token_url))
    {
        return Err(Error::malformed("secret exchange issuer"));
    }
    Ok(ExchangeTarget {
        companion: None,
        token_url: input.token_url.clone(),
        client_id: input.client_id.clone(),
        redirect_uri: input.redirect_uri.clone(),
        settlement_url: input.settlement_url.clone(),
    })
}

/// Create the value of an activated proposal in the creator's custodian, sealed under the
/// creator's signed policy to the recipient custodians it names.
///
/// `activation` is the person's; only a generated value may need none.
pub(super) async fn create(
    record: &Record,
    decision: CreationDecision,
    context: &Arc<DispatchContext>,
    activation: Option<&Activation>,
) -> Result<IngestAnswer> {
    let endpoint = context.endpoint()?;
    let custodian = peer(context)?;
    let request = IngestRequest {
        space: record.space,
        display_name: decision.display_name,
        kind: record.policy.evidence.kind,
        origin: match decision.creation {
            Creation::Generate(_) => IngestOrigin::Generate,
            Creation::Exchange(_) | Creation::Mint(_) => IngestOrigin::Exchange,
        },
        declared_entropy_bits: decision.declared_entropy_bits,
        policy: crate::secret_state::policy_bundle(
            &record.policy,
            &crate::secret_state::issuer(endpoint.policy_keys(false).await?.as_ref(), record)?,
            endpoint.endpoint().now(),
            endpoint
                .endpoint()
                .security_bounds()
                .await
                .map_err(domain)?,
        )?,
        recipients: record.recipients.clone(),
        value_len: 0,
    };
    let (approval, agreed) = if let Some(activation) = activation {
        let device = activation.confirmation.statement.device;
        let device_key = endpoint
            .endpoint()
            .secret_activating_device(activation.confirmation.statement.clone())
            .await
            .map_err(domain)?;
        let (delivery, agreed) =
            recipients::activation_evidence(&endpoint, custodian, record, device).await?;
        let approval = rtk_custodian::ingest::CreationApproval {
            confirmation: activation.confirmation.clone(),
            device_key,
            grants: activation.signed.clone(),
            delivery,
        };
        (Some(approval), agreed)
    } else {
        Default::default()
    };
    match decision.creation {
        Creation::Generate(spec) => {
            custodian
                .generate(record.creator.clone(), request, spec, approval)
                .await
        }
        Creation::Exchange(target) => {
            let activation = activation
                .ok_or_else(|| Error::refused(Outcome::CeremonyRequired, "secret exchange"))?;
            exchange(
                record,
                request,
                Way::Code(target),
                context,
                activation,
                (approval, agreed),
            )
            .await
        }
        Creation::Mint(target) => {
            let activation = activation
                .ok_or_else(|| Error::refused(Outcome::CeremonyRequired, "secret issuance"))?;
            exchange(
                record,
                request,
                Way::Key(*target),
                context,
                activation,
                (approval, agreed),
            )
            .await
        }
    }
}

/// What the issuer takes for the new credential.
enum Way {
    Code(ExchangeTarget),
    Key(MintTarget),
}
impl Way {
    /// What the journal binds: the creation and its issuer, never the code or the credential.
    fn arguments(&self, record: &Record) -> Result<Vec<u8>> {
        let policy = record.policy.digest().map_err(domain)?;
        match self {
            Self::Code(target) => rtk_codec::to_vec(&(
                record.policy.handle,
                record.policy.generation,
                &target.token_url,
                &target.client_id,
                policy,
                target
                    .companion
                    .as_ref()
                    .map(|p| p.digest())
                    .transpose()
                    .map_err(domain)?,
            )),
            Self::Key(target) => rtk_codec::to_vec(&(
                record.policy.handle,
                record.policy.generation,
                target.issuer(),
                policy,
                target.key,
                target.generation,
            )),
        }
        .map_err(domain)
    }
}

/// The document of the key's one use (`rtk_custodian::adapter::cloud`).
#[cfg(feature = "adapter-cloud")]
async fn issuance(
    record: &Record,
    child: IngestRequest,
    approval: Option<rtk_custodian::ingest::CreationApproval>,
    target: &MintTarget,
    sdk: &rtk_sdk::Endpoint,
) -> Result<crate::notify_worker::BoundUse> {
    let controllers = sdk.controller_set().await.map_err(domain)?;
    let document = rtk_codec::to_vec(&rtk_custodian::adapter::cloud::Exchange {
        child,
        creator: record.creator.clone(),
        approval,
        controllers: controllers
            .keys()
            .iter()
            .filter_map(|material| match material {
                rtk_proto::KeyMaterial::Ed25519(key) => Some(*key),
                _ => None,
            })
            .collect(),
    })
    .map_err(domain)?;
    Ok(crate::notify_worker::BoundUse::typed(
        target.clause.name.clone(),
        target.parameters()?,
        Some(document),
    ))
}

fn read_answer(response: &ExternalResponse) -> Result<IngestAnswer> {
    rtk_codec::from_slice(&response.body).map_err(|_| Error::malformed("secret exchange answer"))
}

/// How `record` gets its credential from an issuer.
fn way_of(record: &Record) -> Result<Way> {
    match activation_decision(&record.proposal.decision)?.1 {
        Some(CreationDecision {
            creation: Creation::Exchange(target),
            ..
        }) => Ok(Way::Code(target)),
        Some(CreationDecision {
            creation: Creation::Mint(target),
            ..
        }) => Ok(Way::Key(*target)),
        _ => Err(Error::malformed("secret exchange decision")),
    }
}

/// Whether the person's decision about `record` has the custodian use one of their keys, which it
/// checks as it checks the activation of an import.
pub(super) fn mints(record: &Record) -> Result<bool> {
    Ok(matches!(
        activation_decision(&record.proposal.decision)?.1,
        Some(CreationDecision {
            creation: Creation::Mint(_),
            ..
        })
    ))
}

/// Under the handle lock, carry outstanding receipts forward across a rotation.
/// The activation wrote its request to the waiting record before redemption.
pub(super) fn prepare_receipts(state: &std::path::Path, record: &mut Record) -> Result<()> {
    let handle = record.policy.handle;
    let active = secret_state::load(state, handle)?;
    record.retire_exchanges = active.retire_exchanges;
    let pending = if active.proposal.id == record.proposal.id {
        active.exchanging
    } else {
        secret_state::load_rotation(state, handle)?
            .filter(|rotation| rotation.proposal.id == record.proposal.id)
            .and_then(|rotation| rotation.exchanging)
    };
    if let Some(exchange) = pending {
        record.retire_exchanges.push(exchange.request);
    }
    Ok(())
}

async fn retire_copy(
    context: &DispatchContext,
    endpoint: &crate::endpoint::EndpointRuntime,
    handle: SecretHandleId,
    permit: &EffectPermit,
) -> Result<()> {
    use rtk_custodian::protocol::{GateAnswer, GateCall};
    match peer(context)?
        .gate(GateCall::RetireExchange {
            principal: endpoint.principal(),
            handle,
            ext_key: permit.ext_key,
        })
        .await?
    {
        GateAnswer::Done => Ok(()),
        GateAnswer::Refused(outcome) => Err(Error::refused(outcome, "exchange acknowledgement")),
        _ => Err(Error::malformed("exchange acknowledgement")),
    }
}

/// The active record and the spent key survive a crash on either side of this acknowledgement.
pub(super) async fn retire_installed(
    context: &DispatchContext,
    endpoint: &crate::endpoint::EndpointRuntime,
    record: &mut Record,
) -> Result<()> {
    let runner = EffectRunner::new(endpoint.endpoint().clone());
    let handle = record.policy.handle;
    let mut deferred = None;
    for request in record.retire_exchanges.clone() {
        let result = async {
            runner
                .forget_exchange_response(record.space, request)
                .await
                .map_err(domain)?;
            let permit = runner
                .attempt_permit(record.space, request)
                .await
                .map_err(domain)?
                .ok_or_else(|| Error::refused(Outcome::TargetUnavailable, "exchange permit"))?;
            retire_copy(context, endpoint, handle, &permit).await
        }
        .await;
        match result {
            Ok(()) => record.retire_exchanges.retain(|id| *id != request),
            Err(error) => deferred = Some(error),
        }
    }
    secret_state::save(&context.state_dir, record)?;
    deferred.map_or(Ok(()), Err)
}

/// Go on with the exchange `request` of the secret `handle` (§10.6). It is settled once the secret
/// is installed, or it is known that this exchange leaves no credential behind. `ask_issuer` is
/// whether the issuer may be asked too.
pub(crate) async fn finish_exchange(
    handle: SecretHandleId,
    request: rtk_types::RequestId,
    ask_issuer: bool,
    context: &Arc<DispatchContext>,
    endpoint: &Arc<crate::endpoint::EndpointRuntime>,
) -> Result<Pass> {
    let _write = secret_state::lock(handle).await;
    let Some(mut record) = secret_state::load_exchanging(&context.state_dir, handle, request)?
    else {
        // The activation finished it meanwhile.
        return Ok(Pass::Settled);
    };
    if record.creator.principal != endpoint.principal() {
        return Ok(Pass::Open);
    }
    if record.retire_exchanges.contains(&request) {
        // A crash after replacing the active record can leave the same proposal
        // beside it. Never mistake that copy for a second installation.
        if secret_state::load_rotation(&context.state_dir, handle)?
            .is_some_and(|rotation| rotation.proposal.id == record.proposal.id)
        {
            secret_state::finish_rotation(&context.state_dir, handle)?;
        }
        retire_installed(context, endpoint, &mut record).await?;
        return Ok(Pass::Settled);
    }
    rtk_env::failpoint!("secret.exchange.recover")
        .map_err(|_| Error::refused(Outcome::Failed, "recover exchange"))?;
    let answer = match how_ended(&record, request, ask_issuer, context, endpoint).await? {
        Ended::Unknown { asked: true } => return Ok(Pass::Unanswered),
        Ended::Unknown { asked: false } => return Ok(Pass::Open),
        Ended::Created(answer) => Some(*answer),
        Ended::Nothing => None,
    };
    let over = secret_state::load_end(&context.state_dir, handle)?.is_some();
    match (answer, record.exchanging.take()) {
        (Some(answer), Some(exchanging)) if !over => {
            crate::secret_ends::require_givable(context, endpoint, &record).await?;
            install(
                context,
                endpoint,
                record,
                answer,
                Some(exchanging.activation),
            )
            .await?;
        }
        _ if secret_state::load_rotation(&context.state_dir, handle)?
            .is_some_and(|rotation| rotation.proposal.id == record.proposal.id) =>
        {
            if over {
                secret_state::finish_rotation(&context.state_dir, handle)?;
            } else {
                // Clearing exchanging alone would make this spent code look
                // like a rotation still waiting for its first confirmation.
                record.spent_rotation = true;
                secret_state::save_rotation(&context.state_dir, &record)?;
            }
        }
        _ => secret_state::save_waiting(&context.state_dir, &record)?,
    }
    Ok(Pass::Settled)
}

/// Refuse to replace the waiting `record` while its exchange may have left a credential: that
/// record alone leads to it. The caller holds the handle's lock.
pub(super) async fn require_exchange_over(
    record: &Record,
    context: &DispatchContext,
    endpoint: &crate::endpoint::EndpointRuntime,
) -> Result<()> {
    let Some(exchanging) = &record.exchanging else {
        return Ok(());
    };
    match how_ended(record, exchanging.request, true, context, endpoint).await? {
        Ended::Nothing => Ok(()),
        Ended::Created(_) => Err(Error::refused(
            Outcome::CasConflict,
            "the rotation before this one is activated and is being finished: try again shortly",
        )),
        Ended::Unknown { .. } => Err(open_exchange(record, exchanging.request)),
    }
}

/// What a person can do about an exchange that neither the custodian nor the issuer settles.
fn open_exchange(record: &Record, request: rtk_types::RequestId) -> Error {
    Error::Explained {
        outcome: Outcome::OutcomeUnknown { reason: None },
        reason: if matches!(way_of(record), Ok(Way::Key(_))) {
            format!(
                "the issuer may have issued a token that nobody holds. It cannot be revoked there, and it expires by itself within 28 hours. Settle request {request} as `abandoned` with rtk reconcile, then put a new secret"
            )
        } else {
            format!(
                "the issuer may have issued a credential that nobody holds. Once you revoked it there, or found none, settle request {request} as `abandoned` with rtk reconcile"
            )
        },
    }
}

enum Ended {
    Created(Box<IngestAnswer>),
    /// It leaves no credential behind.
    Nothing,
    /// Nobody knows, or a person knows of a credential that nothing here holds. `asked` is whether
    /// the issuer was asked.
    Unknown {
        asked: bool,
    },
}

/// How the exchange `request` of `record` ended. What this endpoint or its custodian holds comes
/// before anything a person or a reconciler decided about the attempt: a credential in custody is
/// there, whatever was thought of the call that brought it.
async fn how_ended(
    record: &Record,
    request: rtk_types::RequestId,
    ask_issuer: bool,
    context: &DispatchContext,
    endpoint: &crate::endpoint::EndpointRuntime,
) -> Result<Ended> {
    let runner = EffectRunner::new(endpoint.endpoint().clone());
    let space = record.space;
    // An ended secret cannot take the answer. Its exchange now needs proof that
    // nothing remains at the issuer, including when the answer arrived in custody.
    let over = secret_state::load_end(&context.state_dir, record.policy.handle)?.is_some();
    if over {
        runner
            .forget_exchange_response(space, request)
            .await
            .map_err(domain)?;
    }
    if !over
        && let Some(response) = runner.done_response(space, request).await.map_err(domain)?
        && let Ok(answer @ IngestAnswer::Sealed { .. }) = read_answer(&response)
    {
        return Ok(Ended::Created(Box::new(answer)));
    }
    let mut asked = false;
    if let Some(permit) = runner
        .attempt_permit(space, request)
        .await
        .map_err(domain)?
    {
        match crate::reconciler::custodian_report(context, &permit).await? {
            AttemptReport::Done {
                created: Some(answer),
            } if !over && matches!(*answer, IngestAnswer::Sealed { .. }) => {
                let shown = crate::reconciler::answered(None);
                // The secret does not wait for the journal, which a later pass of the reconciler
                // settles from the same record.
                recorded(&runner, endpoint, &permit, shown).await;
                return Ok(Ended::Created(answer));
            }
            AttemptReport::Done { created: Some(_) } if over => {
                retire_copy(context, endpoint, record.policy.handle, &permit).await?;
                if matches!(way_of(record)?, Way::Key(_)) {
                    let shown = nothing_returned(
                        Resolution::Abandoned,
                        "the secret ended first: the custodian dropped the token unused, and it expires at the issuer",
                    );
                    return Ok(if recorded(&runner, endpoint, &permit, shown).await {
                        Ended::Nothing
                    } else {
                        Ended::Unknown { asked }
                    });
                }
            }
            AttemptReport::ExchangeRevoked => {
                let shown = nothing_returned(
                    Resolution::Abandoned,
                    "the issuer revoked the exchanged credential",
                );
                return Ok(if recorded(&runner, endpoint, &permit, shown).await {
                    Ended::Nothing
                } else {
                    Ended::Unknown { asked }
                });
            }
            AttemptReport::Refused(_) => {
                let shown = nothing_returned(
                    Resolution::ConfirmedNotDone,
                    "the custodian's record shows that the issuer refused the exchange",
                );
                return Ok(if recorded(&runner, endpoint, &permit, shown).await {
                    Ended::Nothing
                } else {
                    Ended::Unknown { asked }
                });
            }
            AttemptReport::Done { .. }
            | AttemptReport::Kept { .. }
            | AttemptReport::Webhook { .. }
            | AttemptReport::Absent
            | AttemptReport::Unknown => {}
        }
        if ask_issuer
            && let Way::Code(target) = way_of(record)?
            && let Some(url) = target.settlement_url
        {
            asked = true;
            let end = peer(context)?
                .close_exchange(endpoint.principal(), permit.ext_key, url, target.client_id)
                .await?;
            let shown = match end {
                ExchangeEnd::Revoked => Some(nothing_returned(
                    Resolution::Abandoned,
                    "the issuer revoked the exchanged credential",
                )),
                ExchangeEnd::NeverIssued => Some(nothing_returned(
                    Resolution::ConfirmedNotDone,
                    "the issuer issued nothing for this exchange and will not",
                )),
                ExchangeEnd::Unknown => None,
            };
            if let Some(shown) = shown {
                // The issuer says the same again, should the journal not take it now.
                return Ok(if recorded(&runner, endpoint, &permit, shown).await {
                    Ended::Nothing
                } else {
                    Ended::Unknown { asked }
                });
            }
        }
    }
    Ok(
        match runner.standing(space, request).await.map_err(domain)? {
            // No call was started, it failed for certain, or a person says that it left nothing.
            EffectStanding::NotDone | EffectStanding::Ended => Ended::Nothing,
            // Also where a person confirmed that the issuer issued: nothing here holds that.
            EffectStanding::Done | EffectStanding::Started | EffectStanding::AwaitsReconciler => {
                Ended::Unknown { asked }
            }
        },
    )
}

fn nothing_returned(resolution: Resolution, note: &str) -> Shown {
    Shown {
        resolution,
        response: None,
        note: note.into(),
    }
}

/// Settle the attempt in the journal. Says whether nothing is left for this endpoint to record: it
/// is settled, or it waits for somebody else, because this principal does not hold `reconcile` or
/// the evidence has a gap.
async fn recorded(
    runner: &EffectRunner,
    endpoint: &crate::endpoint::EndpointRuntime,
    permit: &EffectPermit,
    shown: Shown,
) -> bool {
    let settled = async {
        let client = endpoint.sequencer().await?;
        runner
            .settle_shown(&client, permit, shown)
            .await
            .map_err(domain)
    }
    .await;
    if matches!(settled, Ok(true)) {
        return true;
    }
    endpoint
        .endpoint()
        .unknown_effects(Some(permit.space))
        .await
        .is_ok_and(|inbox| {
            !inbox.effects.iter().any(|effect| {
                effect.request == permit.request
                    && effect.may_reconcile
                    && !effect.evidence_gap
                    && effect.held_answer.is_none()
            })
        })
}

/// `exchange` at activation (§10.6): an E3 at-most-once effect under the creator's
/// `secret:create` right. The attempt is journaled before the custodian is asked to redeem the
/// code, and an ambiguous redemption is `outcome-unknown`, never redeemed again.
///
/// Activated again, it goes on with the exchange that is under way and begins another one only
/// once that one is known to have left nothing behind.
async fn exchange(
    record: &Record,
    request: IngestRequest,
    way: Way,
    context: &Arc<DispatchContext>,
    activation: &Activation,
    (approval, agreed): (
        Option<rtk_custodian::ingest::CreationApproval>,
        Option<recipients::Agreed>,
    ),
) -> Result<IngestAnswer> {
    let endpoint = context.endpoint()?;
    if let Some(earlier) = &record.exchanging {
        match how_ended(record, earlier.request, true, context, &endpoint).await? {
            Ended::Created(answer) => return Ok(*answer),
            Ended::Nothing => {}
            Ended::Unknown { .. } => return Err(open_exchange(record, earlier.request)),
        }
    }
    let client = endpoint.sequencer().await?;
    client
        .refresh_authority()
        .await
        .map_err(|error| crate::endpoint::assembly(error, "secret exchange authority refresh"))?;
    let sdk = endpoint.endpoint();
    sdk.secret_gate_state(record.space, "secret:create".into())
        .await
        .and_then(|state| state.require())
        .map_err(|error| Error::refused(error.outcome(), "secret exchange authority"))?;
    let info = sdk.space_info(record.space).await.map_err(domain)?;
    let deadline = sdk
        .now()
        .saturating_add(rtk_types::DurationMs::from_mins(1))
        .min(record.policy.expires);
    let capability = sdk
        .request_capability(
            record.space,
            "secret.create".into(),
            deadline.saturating_since(sdk.now()),
        )
        .await
        .map_err(|error| Error::refused(error.outcome(), "secret exchange capability"))?;
    let arguments = way.arguments(record)?;
    let id = rtk_types::RequestId::from_bytes(random());
    // Before anything leaves: a crash from here on leaves an exchange that is found again.
    secret_state::save_waiting(
        &context.state_dir,
        &Record {
            exchanging: Some(Exchanging {
                request: id,
                activation: activation.clone(),
            }),
            ..record.clone()
        },
    )?;
    let (outbox, _) = sdk
        .request_with_id(
            RequestSpec {
                space: record.space,
                thread: info.main_thread,
                op: "secret.create".into(),
                args: arguments,
                capability,
                deadline,
                parent: None,
                audience: rtk_proto::Audience::Principals(
                    [record.creator.principal].into_iter().collect(),
                ),
                wake: rtk_types::WakeLevel::None,
                wake_targets: Default::default(),
            },
            id,
        )
        .await
        .map_err(|error| Error::refused(error.outcome(), "secret exchange request"))?;
    client
        .wait_accepted(outbox, WAIT)
        .await
        .map_err(|error| Error::refused(error.outcome(), "secret exchange acceptance"))?;
    let runner = EffectRunner::new(sdk.clone());
    runner
        .claim(&client, record.space, id, Generation(1))
        .await
        .map_err(|error| Error::refused(error.outcome(), "secret exchange claim"))?;
    let (target, asked) = match way {
        Way::Code(target) => {
            let companion = if let Some(other) = &target.companion {
                let issuer =
                    secret_state::issuer(endpoint.policy_keys(false).await?.as_ref(), record)?;
                Some(Box::new(IngestRequest {
                    policy: secret_state::policy_bundle(
                        other,
                        &issuer,
                        sdk.now(),
                        sdk.security_bounds().await.map_err(domain)?,
                    )?,
                    ..request.clone()
                }))
            } else {
                None
            };
            (
                target.token_url.clone(),
                Asked::Code {
                    companion,
                    approval,
                    request: Box::new(request),
                    target,
                },
            )
        }
        #[cfg(not(feature = "adapter-cloud"))]
        Way::Key(_) => {
            return Err(Error::absent(
                "secret.adapter.assertion-exchange is not built",
            ));
        }
        #[cfg(feature = "adapter-cloud")]
        Way::Key(target) => (
            target.issuer(),
            Asked::Key {
                handle: target.key,
                wanted: issuance(record, request, approval, &target, sdk).await?,
                uses: crate::notify_worker::SecretUse::new(
                    context.clone(),
                    Arc::new(peer(context)?.clone()),
                ),
            },
        ),
    };
    let system = Issuer {
        agreed,
        sdk: sdk.clone(),
        sealed: std::sync::OnceLock::new(),
        peer: peer(context)?,
        creator: record.creator.clone(),
        target,
        asked,
    };
    rtk_env::failpoints::rendezvous("secret.exchange.claimed").await;
    let outcome = Box::pin(runner.run(&client, record.space, id, &system))
        .await
        .map_err(|error| Error::refused(error.outcome(), "secret exchange effect"))?;
    match outcome {
        EffectOutcome::Done { .. } => system
            .sealed
            .into_inner()
            .ok_or_else(|| Error::malformed("missing exchange answer")),
        EffectOutcome::FailedDefinite {
            response,
            result: Some(_),
            ..
        } => match read_answer(&response)? {
            IngestAnswer::Refused(outcome) => Err(Error::refused(
                outcome,
                "the custodian's exchange was refused",
            )),
            _ => Err(Error::malformed("secret exchange answer")),
        },
        EffectOutcome::OutcomeUnknown { reason } => Err(Error::refused(
            Outcome::OutcomeUnknown { reason },
            "the issuer may have issued a credential",
        )),
        EffectOutcome::DoneWithoutAnswer { .. } => Err(Error::refused(
            Outcome::OutcomeUnknown { reason: None },
            "the issuer answered the exchange, and its answer is not available here",
        )),
        EffectOutcome::FailedDefinite { result: None, .. }
        | EffectOutcome::Recovered { .. }
        | EffectOutcome::Abandoned => Err(Error::refused(
            Outcome::OutcomeUnknown { reason: None },
            "the exchange ended without this activation's call",
        )),
    }
}

/// The issuer an exchange reaches, through the custodian: its code and credential stay there.
struct Issuer<'a> {
    /// The recipients' yes, and where it is looked at again right before the call.
    agreed: Option<recipients::Agreed>,
    sdk: rtk_sdk::Endpoint,
    // Only the custodian persists the sealed recovery result. The effect journal
    // and the completion message need the outcome alone.
    sealed: std::sync::OnceLock<IngestAnswer>,
    peer: &'a CustodianPeer,
    creator: CreatorContext,
    target: String,
    asked: Asked,
}

/// What the custodian is asked to do at the issuer.
enum Asked {
    Code {
        companion: Option<Box<IngestRequest>>,
        approval: Option<rtk_custodian::ingest::CreationApproval>,
        request: Box<IngestRequest>,
        target: ExchangeTarget,
    },
    #[cfg(feature = "adapter-cloud")]
    Key {
        handle: SecretHandleId,
        wanted: crate::notify_worker::BoundUse,
        uses: crate::notify_worker::SecretUse<CustodianPeer>,
    },
}

impl Issuer<'_> {
    /// The answer to the call `permit` allows. The use of a key shows only how it went, and the
    /// sealed token waits in custody under the same attempt.
    async fn ask(&self, permit: &EffectPermit) -> Result<IngestAnswer> {
        match &self.asked {
            Asked::Code {
                companion,
                approval,
                request,
                target,
            } => {
                self.peer
                    .exchange(
                        self.creator.clone(),
                        ((**request).clone(), companion.clone()),
                        approval.clone(),
                        target.clone(),
                        permit.attempt,
                        permit.ext_key,
                    )
                    .await
            }
            #[cfg(feature = "adapter-cloud")]
            Asked::Key {
                handle,
                wanted,
                uses,
            } => self.ask_with_key(permit, *handle, wanted, uses).await,
        }
    }

    #[cfg(feature = "adapter-cloud")]
    async fn ask_with_key(
        &self,
        permit: &EffectPermit,
        handle: SecretHandleId,
        wanted: &crate::notify_worker::BoundUse,
        uses: &crate::notify_worker::SecretUse<CustodianPeer>,
    ) -> Result<IngestAnswer> {
        use crate::notify_worker::Used;
        let unknown = IngestAnswer::Refused(Outcome::OutcomeUnknown { reason: None });
        Ok(
            match uses
                .perform_once(handle, wanted.clone(), Some(permit))
                .await
                .used
            {
                Used::Refused(outcome) => IngestAnswer::Refused(outcome),
                Used::Unknown => unknown,
                Used::Done(_) => {
                    match self
                        .peer
                        .attempted(self.creator.principal, permit.ext_key)
                        .await?
                    {
                        AttemptReport::Done {
                            created: Some(answer),
                        } => *answer,
                        AttemptReport::Refused(outcome) => IngestAnswer::Refused(outcome),
                        _ => unknown,
                    }
                }
            },
        )
    }
}

impl ExternalSystem for Issuer<'_> {
    fn declaration(&self) -> ExternalDeclaration {
        // An authorization-code redemption has no idempotency key or lookup: E3 at-most-once.
        ExternalDeclaration {
            durable_external_keys: false,
            external_lookup: false,
            external_retention: rtk_types::DurationMs::ZERO,
            duplicate_tolerant: false,
        }
    }
    fn target(&self) -> &str {
        &self.target
    }
    #[cfg(feature = "adapter-cloud")]
    async fn uses(&self, _: Option<rtk_proto::LedgerId>, _: &str, _: &[u8]) -> Option<[u8; 32]> {
        match &self.asked {
            Asked::Key { handle, wanted, .. } => wanted.digest(*handle),
            Asked::Code { .. } => None,
        }
    }
    async fn call(&self, permit: &EffectPermit, _: &str, _: &[u8]) -> CallResult {
        let response = |answer: &IngestAnswer| ExternalResponse {
            status: None,
            body: rtk_codec::to_vec(answer).unwrap_or_default(),
        };
        // The space sequenced the request, its claim and this attempt since the recipients said
        // yes. Nothing has reached the custodian or the issuer yet.
        if let Some(agreed) = &self.agreed
            && let Err(error) = agreed.stands(&self.sdk).await
        {
            return CallResult::Refused(response(&IngestAnswer::Refused(error.outcome())));
        }
        match self.ask(permit).await {
            Ok(answer @ IngestAnswer::Sealed { .. }) => {
                let _ = self.sealed.set(answer);
                CallResult::Done(ExternalResponse {
                    status: None,
                    body: Vec::new(),
                })
            }
            // The custodian decides whether the code may have reached the issuer.
            Ok(
                answer @ IngestAnswer::Refused(
                    Outcome::OutcomeUnknown { .. }
                    | Outcome::TwinNotIndependent
                    | Outcome::TwinNotDistinct,
                ),
            ) => CallResult::Ambiguous(response(&answer)),
            Ok(answer @ IngestAnswer::Refused(_)) => CallResult::Refused(response(&answer)),
            // An answer this path never produces, or a lost one, leaves the effect unknown.
            Ok(answer) => CallResult::Ambiguous(response(&answer)),
            Err(_) => CallResult::Ambiguous(ExternalResponse {
                status: None,
                body: Vec::new(),
            }),
        }
    }
    async fn lookup(&self, _: &EffectPermit) -> LookupAnswer {
        LookupAnswer::Unknown
    }
}
