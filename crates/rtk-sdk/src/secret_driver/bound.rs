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
use rtk_types::{DurationMs, EnforcementClass, PrincipalId, RequestId, SpaceId, Timestamp};
use std::collections::BTreeSet;

pub const CELL_LIFETIME: DurationMs = DurationMs::from_mins(15);

pub fn charges(operation: &OperationManifest) -> bool {
    operation
        .params
        .iter()
        .any(|param| param.name == "reservation_sha256")
}

/// What an attempt commits to when it uses `handle` this way ([`crate::ExternalSystem::uses`]).
/// Parameters that have no encoding are refused by the use itself.
pub fn uses(
    handle: rtk_types::SecretHandleId,
    name: &str,
    parameters: &ParamMap,
) -> Option<[u8; 32]> {
    rtk_custodian::adapter::use_digest(handle, name, parameters).ok()
}

pub fn sign_content(parameters: &mut ParamMap, content: Option<&[u8]>) {
    if let Some(content) = content {
        parameters.insert(
            "content_sha256".into(),
            Parameter::Text(data_encoding::HEXLOWER.encode(&rtk_crypto::sha256(content))),
        );
    }
}

pub fn needs_grant(policy: &UsePolicy, clause: &UseClause, grant: Option<&GrantFacts>) -> bool {
    policy.needed_grant(clause).is_some() && grant.is_none()
}

pub fn received_token(
    policy: &UsePolicy,
    me: PrincipalId,
    issuer: &rtk_policy::CapabilityIssuer,
    holder: [u8; 32],
    now: Timestamp,
    longest: rtk_types::DurationMs,
) -> Result<Vec<u8>> {
    let credential = PolicyCredential::mint_received(
        policy.clone(),
        me,
        issuer,
        holder,
        now,
        policy.expires.min(now.saturating_add(longest)),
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
    attempt: Option<Box<rtk_proto::custody::AttemptProof>>,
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
            confirmed: None,
        },
        content: content.map(Into::into),
        register: None,
        attempt,
        taken_in: None,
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
                        .min(endpoint.security_bounds().await?.longest_token(true)),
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

/// Requests that a person was asked to approve and that have not done anything yet, by what they are
/// for and their identity. A cancelled run and a restarted daemon leave them behind, and the same run
/// finds the answer there.
const ASKED: &str = "secret-approval-asked";

fn asked_key(purpose: &[u8; 32], request: RequestId) -> [u8; 48] {
    let mut key = [0; 48];
    key[..32].copy_from_slice(purpose);
    key[32..].copy_from_slice(request.as_bytes());
    key
}

/// Keep `request` for whoever asks for the same `purpose` again before its deadline.
pub async fn keep_asked(
    endpoint: &Endpoint,
    purpose: [u8; 32],
    request: RequestId,
    deadline: Timestamp,
) -> Result<()> {
    endpoint
        .run(move |ctx| {
            ctx.tx
                .put(ASKED, &asked_key(&purpose, request), &(request, deadline))
        })
        .await
}

/// `request` has run: it serves its purpose once.
pub async fn forget_asked(
    endpoint: &Endpoint,
    purpose: [u8; 32],
    request: RequestId,
) -> Result<()> {
    endpoint
        .run(move |ctx| ctx.tx.delete(ASKED, &asked_key(&purpose, request)))
        .await
}

/// The requests kept for `purpose`. Those past their deadline go, whatever they were for.
pub async fn asked(endpoint: &Endpoint, purpose: [u8; 32]) -> Result<Vec<(RequestId, Timestamp)>> {
    endpoint
        .run(move |ctx| {
            let now = ctx.now;
            let mut kept = Vec::new();
            for (key, (request, deadline)) in ctx.tx.scan::<(RequestId, Timestamp)>(ASKED, &[])? {
                if deadline <= now {
                    ctx.tx.delete(ASKED, &key)?;
                } else if key.starts_with(&purpose) {
                    kept.push((request, deadline));
                }
            }
            Ok(kept)
        })
        .await
}

/// Whether every use in `space` needs an approval of its own (§6.9), and with it a request of its own.
pub async fn asks_approval(endpoint: &Endpoint, space: SpaceId) -> Result<bool> {
    endpoint
        .run(move |ctx| {
            Ok(crate::space::load(ctx.tx, space)?
                .policy
                .policy
                .approvals_on_e3)
        })
        .await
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

/// An adapter alone declares no key that its destination keeps and no lookup, so its uses are at
/// most once (§10.2).
pub fn declaration() -> crate::ExternalDeclaration {
    crate::ExternalDeclaration {
        durable_external_keys: false,
        external_lookup: false,
        external_retention: DurationMs::ZERO,
        duplicate_tolerant: false,
    }
}

/// The custodian itself keeps a charged release under its key for as long as it keeps the secret
/// (PRD §7.11 CI-4′), so the same call gets the same bytes.
pub fn kept_declaration() -> crate::ExternalDeclaration {
    crate::ExternalDeclaration {
        durable_external_keys: true,
        external_lookup: true,
        external_retention: DurationMs::from_millis(u64::MAX),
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
        // It was performed, or an earlier attempt may have been, and nothing here says what came of it.
        EffectOutcome::Done { .. }
        | EffectOutcome::DoneWithoutAnswer { .. }
        | EffectOutcome::Recovered { .. }
        | EffectOutcome::FailedDefinite {
            earlier_open: true, ..
        } => Err(Outcome::OutcomeUnknown { reason: None }),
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

/// Record a use refused before submission. The cell signs no parameters, token
/// or journal claim and this call can only add a refusal to the use ledger.
pub async fn record_denial(
    endpoint: &Endpoint,
    gate: &impl super::Gate,
    (space, handle): (SpaceId, rtk_types::SecretHandleId),
    name: &str,
    request_id: RequestId,
    on_behalf_of: Option<PrincipalId>,
) -> Result<()> {
    use rtk_custodian::protocol::{GateAnswer, GateCall};
    use rtk_types::Outcome;

    let principal = endpoint.identity().await?.certificate.statement.principal;
    let key = SigningKey::generate(&mut rtk_crypto::OsRng, rtk_crypto::KeyClass::Session);
    let nonce = endpoint.run(|ctx| Ok(ctx.random::<32>())).await?;
    let answer = gate
        .ask(GateCall::RegisterCell {
            kind: rtk_custodian::CellKind::Execution,
            principal,
            key: key.verifying_key(),
            valid_until: endpoint.now().saturating_add(CELL_LIFETIME),
            need_bits: 0,
        })
        .await?;
    let GateAnswer::Cell { cell, attestation } = answer else {
        return Err(match answer {
            GateAnswer::Refused(outcome) => outcome,
            _ => Outcome::Malformed,
        }
        .into());
    };
    let request = UseRequest {
        handle,
        use_name: name.to_owned(),
        parameters: Vec::new(),
        space,
        request_id,
        effect: rtk_proto::UseEffect::Internal,
        clause: name.to_owned(),
        nonce,
        cell_key: key.verifying_key(),
        attestation,
        on_behalf_of,
    };
    let result = async {
        let passport = Signed::sign(request, &key).map_err(domain)?;
        gate.ask(GateCall::RecordDenial(Box::new(passport))).await
    }
    .await;
    let _ = gate.ask(GateCall::DestroyCell { cell }).await;
    let entries = match result? {
        GateAnswer::Ledger(entries) => entries,
        GateAnswer::Refused(outcome) => return Err(outcome.into()),
        _ => return Err(Outcome::Malformed.into()),
    };
    let [entry] = entries.as_slice() else {
        return Err(Outcome::Malformed.into());
    };
    super::queue_ledger(endpoint, space, entry).await.map(drop)
}
