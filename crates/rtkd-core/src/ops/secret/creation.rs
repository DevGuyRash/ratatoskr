//! Secret creation paths other than import, through the local API (PRD §7.11 "Lifecycle:
//! create", §10.6, Appendix F; spec 07). `generate` has the custodian create the value itself
//! once the creator's confirming device has activated the policy and granted its pass-through
//! uses; only the value's public part ever leaves the custodian. `exchange` has the creator
//! upload an authorization code straight to the custodian; at activation the endpoint journals
//! the E3 creation and the custodian redeems the code at the issuer under that attempt's key, so
//! the issuer and the custodian alone see the credential.
//!
//! An import's activation proposal carries the bare policy (CI-3′). Any other path's carries a
//! [`CreationDecision`], so the confirming device renders what will be created and proposals
//! made before these paths existed still decode.
use super::*;
use crate::custody::{CustodianPeer, ExchangeTarget};
use rtk_custodian::protocol::{CreatorContext, GenerateSpec, IngestAnswer};
use rtk_sdk::{
    CallResult, EffectOutcome, EffectPermit, EffectRunner, ExternalDeclaration, ExternalResponse,
    ExternalSystem, LookupAnswer, RequestSpec,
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
            Self::Exchange(target) => format!(
                "The custodian redeems the uploaded authorization code at {} for client {:?}, once; the issuer and the custodian alone see the credential.",
                target.token_url, target.client_id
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
            Creation::Exchange(_) => IngestOrigin::Exchange,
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
    {
        return Err(Error::malformed("secret exchange issuer"));
    }
    Ok(ExchangeTarget {
        token_url: input.token_url.clone(),
        client_id: input.client_id.clone(),
        redirect_uri: input.redirect_uri.clone(),
    })
}

/// Create the value of an activated proposal in the creator's custodian, sealed under the
/// creator's signed policy to the recipient custodians it names.
pub(super) async fn create(
    record: &crate::secret_state::Record,
    decision: CreationDecision,
    context: &Arc<DispatchContext>,
) -> Result<IngestAnswer> {
    let endpoint = context.endpoint()?;
    let custodian = peer(context)?;
    let request = IngestRequest {
        space: record.space,
        display_name: decision.display_name,
        kind: record.policy.evidence.kind,
        origin: match decision.creation {
            Creation::Generate(_) => IngestOrigin::Generate,
            Creation::Exchange(_) => IngestOrigin::Exchange,
        },
        declared_entropy_bits: decision.declared_entropy_bits,
        policy: crate::secret_state::policy_bundle(
            &record.policy,
            &crate::secret_state::issuer(endpoint.policy_keys(false).await?.as_ref(), record)?,
            record
                .authority
                .clone()
                .ok_or_else(|| Error::malformed("secret policy authority"))?,
            endpoint.endpoint().now(),
        )?,
        recipients: record.recipients.clone(),
        value_len: 0,
    };
    match decision.creation {
        Creation::Generate(spec) => {
            custodian
                .generate(record.creator.clone(), request, spec)
                .await
        }
        Creation::Exchange(target) => exchange(record, request, target, context).await,
    }
}

/// `exchange` at activation (§10.6): an E3 at-most-once effect under the creator's
/// `secret:create` right. The attempt is journaled before the custodian is asked to redeem the
/// code, and an ambiguous redemption is `outcome-unknown`, never redeemed again.
async fn exchange(
    record: &crate::secret_state::Record,
    request: IngestRequest,
    target: ExchangeTarget,
    context: &Arc<DispatchContext>,
) -> Result<IngestAnswer> {
    let endpoint = context.endpoint()?;
    let client = endpoint.sequencer().await?;
    client
        .refresh_authority()
        .await
        .map_err(|error| Error::refused(error.outcome(), "secret exchange authority refresh"))?;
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
    // The journal binds the creation and its issuer, never the code or the credential.
    let arguments = rtk_codec::to_vec(&(
        record.policy.handle,
        record.policy.generation,
        &target.token_url,
        &target.client_id,
    ))
    .map_err(domain)?;
    let id = rtk_types::RequestId::from_bytes(random());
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
    let system = Issuer {
        peer: peer(context)?,
        creator: record.creator.clone(),
        request,
        target,
    };
    let answer = |response: &ExternalResponse| {
        rtk_codec::from_slice::<IngestAnswer>(&response.body)
            .map_err(|_| Error::malformed("secret exchange answer"))
    };
    match Box::pin(runner.run(&client, record.space, id, &system))
        .await
        .map_err(|error| Error::refused(error.outcome(), "secret exchange effect"))?
    {
        EffectOutcome::Done { response, .. } => answer(&response),
        EffectOutcome::FailedDefinite { response, .. } => match answer(&response)? {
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
        EffectOutcome::Recovered { .. } | EffectOutcome::Abandoned => Err(Error::refused(
            Outcome::Failed,
            "the exchange ended without this activation's call",
        )),
    }
}

/// The issuer an exchange reaches, through the custodian: its code and credential stay there.
struct Issuer<'a> {
    peer: &'a CustodianPeer,
    creator: CreatorContext,
    request: IngestRequest,
    target: ExchangeTarget,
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
        &self.target.token_url
    }
    async fn call(&self, permit: &EffectPermit, _: &str, _: &[u8]) -> CallResult {
        let response = |answer: &IngestAnswer| ExternalResponse {
            status: None,
            body: rtk_codec::to_vec(answer).unwrap_or_default(),
        };
        match self
            .peer
            .exchange(
                self.creator.clone(),
                self.request.clone(),
                self.target.clone(),
                permit.attempt,
                permit.ext_key,
            )
            .await
        {
            Ok(answer @ IngestAnswer::Sealed { .. }) => CallResult::Done(response(&answer)),
            // The custodian decides whether the code may have reached the issuer.
            Ok(answer @ IngestAnswer::Refused(Outcome::OutcomeUnknown { .. })) => {
                CallResult::Ambiguous(response(&answer))
            }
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
