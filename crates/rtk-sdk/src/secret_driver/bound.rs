//! Bound-use passports, admission and effect journals (PRD §7.11, §10.2, §12.5).
use super::domain;
use crate::{Endpoint, Result, SecretGateState};
use rtk_crypto::SigningKey;
use rtk_custodian::{
    adapter::{OperationManifest, ParamMap},
    protocol::{GateFacts, GrantFacts, UseCall},
};
use rtk_proto::{Signed, UseRequest};
use rtk_secrets::policy::{Parameter, PolicyCredential, UseClause, UsePolicy};
use rtk_types::{
    DurationMs, EnforcementClass, MraClass, PrincipalId, RequestId, SpaceId, Timestamp, UseClass,
};
use std::collections::BTreeSet;

pub const CELL_LIFETIME: DurationMs = DurationMs::from_mins(15);

pub fn charges(operation: &OperationManifest) -> bool {
    operation
        .params
        .iter()
        .any(|param| param.name == "reservation_sha256")
}

pub fn sign_content(parameters: &mut ParamMap, content: Option<&[u8]>) {
    if let Some(content) = content {
        parameters.insert(
            "content_sha256".into(),
            Parameter::Text(data_encoding::HEXLOWER.encode(&rtk_crypto::sha256(content))),
        );
    }
}

pub fn needs_grant(clause: &UseClause, grant: Option<&GrantFacts>) -> bool {
    clause.class == UseClass::Mediated(MraClass::Mra4) && grant.is_none()
}

pub fn received_token(
    policy: &UsePolicy,
    me: PrincipalId,
    issuer: &rtk_policy::CapabilityIssuer,
    holder: [u8; 32],
    now: Timestamp,
) -> Result<Vec<u8>> {
    let credential = PolicyCredential::mint_received(
        policy.clone(),
        me,
        issuer,
        holder,
        now,
        policy
            .expires
            .min(now.saturating_add(rtk_types::defaults::CAPABILITY_TOKEN_LIFETIME)),
        &mut rtk_crypto::OsRng,
    )
    .map_err(domain)?;
    Ok(credential.token().to_bytes())
}

/// A request signed by the registered execution cell, carrying only current gate facts.
#[allow(clippy::too_many_arguments)]
pub fn signed_call(
    key: &SigningKey,
    request: UseRequest,
    state: SecretGateState,
    enforcement: EnforcementClass,
    revoked: Vec<Vec<u8>>,
    grant: Option<GrantFacts>,
    token: Vec<u8>,
    content: Option<Vec<u8>>,
) -> Result<UseCall> {
    let passport = Signed::sign(request, key).map_err(domain)?;
    Ok(UseCall {
        passport,
        token,
        facts: GateFacts {
            model_reservation: None,
            caller_is_agent: state.caller_is_agent,
            enforcement,
            authority_allowed: state.authority_allowed,
            approvals_satisfied: state.approvals_satisfied,
            andon_clear: state.andon_clear,
            revoked: [state.revoked, revoked].concat(),
            revocation_as_of: state.revocation_as_of,
            grant,
        },
        content: content.map(Into::into),
        register: None,
    })
}

/// Journal the caller's exact arguments. Only the endpoint itself receives the request.
#[allow(clippy::too_many_arguments)]
pub async fn submit(
    endpoint: &Endpoint,
    principal: PrincipalId,
    delegated: Option<crate::DelegatedEndpoint>,
    space: SpaceId,
    thread: rtk_types::ThreadId,
    request: RequestId,
    deadline: Timestamp,
    arguments: Vec<u8>,
    intent: [u8; 32],
) -> Result<crate::OutboxId> {
    let mut spec = crate::RequestSpec {
        space,
        thread,
        op: "secret.use".into(),
        args: arguments,
        capability: rtk_proto::CapabilityRef(Vec::new()),
        deadline,
        parent: None,
        audience: rtk_proto::Audience::Principals(BTreeSet::from([principal])),
        wake: rtk_types::WakeLevel::None,
        wake_targets: BTreeSet::new(),
    };
    let submitted = match delegated {
        Some(delegated) => delegated.request_idempotent(request, spec, intent).await?,
        None => {
            spec.capability = endpoint
                .request_capability(
                    space,
                    "secret.use".into(),
                    deadline
                        .saturating_since(endpoint.now())
                        .min(rtk_types::defaults::CAPABILITY_TOKEN_LIFETIME),
                )
                .await?;
            endpoint
                .request_with_id_idempotent(spec, Some(request), request, intent)
                .await?
        }
    };
    Ok(submitted.0)
}

/// Ask the space's named approvers about this exact private request when
/// §6.9 requires it. The runner rechecks and consumes their signatures at
/// commit. The observation here never authorizes a call by itself.
pub async fn approved(
    endpoint: &Endpoint,
    broker: &crate::BrokerClient,
    space: SpaceId,
    request: RequestId,
) -> Result<bool> {
    use rtk_types::{HasOutcome, Outcome};
    let ready = endpoint
        .run(move |ctx| {
            let held = crate::request::require(ctx.tx, space, request)?;
            if held.op != "secret.use" || held.requester != ctx.principal()? {
                return Err(Outcome::TargetMismatch.into());
            }
            let record = crate::space::load(ctx.tx, space)?;
            let args = crate::request::args(ctx.tx, space, request)?;
            match crate::approval::plan(ctx, &record, &held, &held.op, &args) {
                Ok(_) => Ok(true),
                Err(error) if error.outcome() == Outcome::PolicyDenied => Ok(false),
                Err(error) => Err(error),
            }
        })
        .await?;
    if !ready {
        let status = endpoint
            .approval_status(rtk_api::dto::RequestRef { space, request })
            .await?;
        if status.questions.is_empty() {
            let question = endpoint.ask_approval(status.ask).await?;
            broker
                .wait_accepted(question, std::time::Duration::from_secs(30))
                .await?;
        }
    }
    Ok(ready)
}

/// Having lost contact with a running journal is never permission for a fresh call.
pub async fn begun(runner: &crate::EffectRunner, space: SpaceId, request: RequestId) -> bool {
    !matches!(
        runner.standing(space, request).await,
        Ok(crate::EffectStanding::NotDone)
    )
}

/// Scope an agent's request ID to the authenticated credential.
pub fn gateway_request(
    credential: [u8; 32],
    delegate: PrincipalId,
    space: SpaceId,
    request: RequestId,
) -> Result<RequestId> {
    let digest = rtk_proto::tagged_digest(
        "ratatoskr.gateway.secret-request/1",
        &(credential, delegate, space, request),
    )?;
    let request = RequestId::from_bytes(
        digest[..16]
            .try_into()
            .map_err(|_| rtk_types::Outcome::Malformed)?,
    );
    Ok(request)
}

/// Bind what the caller asked for before consulting a gift or doing any I/O.
/// The caller can renew the wait, but cannot change the handle, operation or arguments.
pub fn gateway_intent(input: &rtk_api::dto::SecretUseRequest) -> Result<[u8; 32]> {
    Ok(rtk_proto::tagged_digest(
        "ratatoskr.gateway.secret-intent/1",
        &(
            input.handle,
            &input.use_name,
            crate::encode_json(&input.args)?,
        ),
    )?)
}

/// How a use that began ended, by its record alone. Current checks no longer let its output out, or
/// nobody can say how it ended. It never reads as a refusal of something that may have happened: only a
/// definite failure on record keeps its own outcome.
pub async fn recorded(
    runner: &crate::EffectRunner,
    space: SpaceId,
    request: RequestId,
) -> (rtk_types::Outcome, &'static str) {
    let completed = (
        rtk_types::Outcome::OutcomeUnknown { reason: None },
        "the use was performed, and its output can no longer be released",
    );
    if matches!(
        runner.standing(space, request).await,
        Ok(crate::EffectStanding::Done)
    ) {
        return completed;
    }
    let unknown = (
        rtk_types::Outcome::OutcomeUnknown { reason: None },
        "the use began, and how it ended is not on record",
    );
    let Ok(records) = runner.outcome_records(space, request).await else {
        return unknown;
    };
    // One success settles the action, but a refusal settles only its own
    // attempt. A later refusal cannot speak for an earlier missing answer.
    let mut failed = BTreeSet::new();
    for record in records {
        match record.statement.status {
            rtk_proto::OutcomeStatus::Done => return completed,
            rtk_proto::OutcomeStatus::FailedDefinite => {
                failed.insert(record.statement.attempt_id);
            }
            rtk_proto::OutcomeStatus::Unknown => {}
        }
    }
    let Ok(attempts) = runner.possibly_sent_attempts(space, request).await else {
        return unknown;
    };
    if attempts.is_empty() || !attempts.iter().all(|id| failed.contains(id)) {
        return unknown;
    }
    let response = runner.last_response(space, request).await.ok().flatten();
    (
        response.map_or(rtk_types::Outcome::Failed, |response| refusal(&response)),
        "the use ended in this definite failure",
    )
}

/// The outcome that an adapter's definite failure was recorded with.
pub fn refusal(response: &crate::ExternalResponse) -> rtk_types::Outcome {
    std::str::from_utf8(&response.body)
        .ok()
        .and_then(|text| text.parse().ok())
        .unwrap_or(rtk_types::Outcome::Failed)
}

/// Every adapter destination has the at-most-once contract (§10.2).
pub fn declaration() -> crate::ExternalDeclaration {
    crate::ExternalDeclaration {
        durable_external_keys: false,
        external_lookup: false,
        external_retention: DurationMs::ZERO,
        duplicate_tolerant: false,
    }
}

/// A reconciler can prove the effect without recovering its private output.
pub fn projection(ended: crate::EffectOutcome) -> std::result::Result<Vec<u8>, rtk_types::Outcome> {
    released_projection(ended, true)
}

/// Apply the current release decision only to a successful projection. An
/// ambiguous transport reply retained across reconciliation is not one.
pub fn released_projection(
    ended: crate::EffectOutcome,
    may_release: bool,
) -> std::result::Result<Vec<u8>, rtk_types::Outcome> {
    use crate::EffectOutcome;
    use rtk_types::Outcome;
    match ended {
        EffectOutcome::Done { response, .. }
            if may_release && response.status.is_none() && !response.body.is_empty() =>
        {
            Ok(response.body)
        }
        EffectOutcome::Done { .. } => Err(Outcome::OutcomeUnknown { reason: None }),
        EffectOutcome::Recovered { record } => match record.statement.status {
            rtk_proto::OutcomeStatus::FailedDefinite => Err(Outcome::Failed),
            rtk_proto::OutcomeStatus::Done | rtk_proto::OutcomeStatus::Unknown => {
                Err(Outcome::OutcomeUnknown { reason: None })
            }
        },
        EffectOutcome::FailedDefinite { response, .. } => Err(refusal(&response)),
        EffectOutcome::Abandoned => Err(Outcome::Failed),
        EffectOutcome::OutcomeUnknown { reason } => Err(Outcome::OutcomeUnknown { reason }),
    }
}

/// The preflight either settles a use itself, admits it, or asks for a sequenced slot.
pub enum Preflight {
    Settled(Box<rtk_custodian::protocol::UseAnswer>),
    Admitted,
    Reserve,
}
pub fn preflight(answer: rtk_custodian::protocol::GateAnswer) -> Result<Preflight> {
    use rtk_custodian::protocol::GateAnswer;
    match answer {
        GateAnswer::Done => Ok(Preflight::Admitted),
        GateAnswer::Use(answer) if answer.reserve.is_none() => {
            Ok(Preflight::Settled(Box::new(answer)))
        }
        GateAnswer::Use(_) => Ok(Preflight::Reserve),
        GateAnswer::Refused(outcome) => Err(outcome.into()),
        _ => Err(rtk_types::Outcome::Malformed.into()),
    }
}
