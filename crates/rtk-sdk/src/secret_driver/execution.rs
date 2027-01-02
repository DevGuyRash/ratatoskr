//! Gateway bound uses through the endpoint effect runner (§7.11, §10.2, §17.4).
use super::{Delivery, Gate, bound, domain, queue_ledger, register};
use crate::{
    BrokerClient, CallResult, DelegateScope, EffectPermit, EffectRunner, Endpoint,
    ExternalDeclaration, ExternalResponse, ExternalSystem, KtSource, LookupAnswer, Result,
    SdkError, SecretGift,
};
use rtk_api::dto::{SecretUseRequest, SecretUseResult};
use rtk_crypto::{KeyClass, OsRng, SigningKey};
use rtk_custodian::{
    CellKind,
    protocol::{GateAnswer, GateCall, UseAnswer},
};
use rtk_env::log::{Step, note};
use rtk_proto::{UseEffect, UseRequest, UseResult};
use rtk_secrets::{
    budget::BudgetMode,
    policy::{Destination, UseForm},
};
use rtk_types::{
    EffectClass, EnforcementClass, Generation, HasOutcome, MraClass, Outcome, PrincipalId,
    RequestId, SecretUseDeniedReason, UseClass,
};
use std::{collections::BTreeMap, sync::atomic::Ordering, time::Duration};

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Parameters {
    #[serde(default)]
    parameters: BTreeMap<String, serde_json::Value>,
    content_base64: Option<String>,
    budget: Option<serde_json::Value>,
}

fn unknown() -> SdkError {
    Outcome::OutcomeUnknown { reason: None }.into()
}

/// One authenticated registration, scoped by the digest of its credential. No bearer
/// or caller-selected request ID is used as an endpoint-wide replay key.
struct Use<'a, G> {
    endpoint: &'a Endpoint,
    broker: &'a BrokerClient,
    source: &'a KtSource,
    gate: &'a G,
    principal: PrincipalId,
    delegate: PrincipalId,
    delivery: Delivery,
    name: String,
    parameters: Vec<u8>,
    content: Option<Vec<u8>>,
    request: RequestId,
    arguments: Vec<u8>,
    target: String,
    deadline: rtk_types::Timestamp,
    attempted: std::sync::atomic::AtomicBool,
}

impl Endpoint {
    #[allow(clippy::too_many_arguments)]
    pub async fn use_gateway_secret(
        &self,
        broker: &BrokerClient,
        source: &KtSource,
        gate: &(impl Gate + Send),
        delegate: PrincipalId,
        credential: [u8; 32],
        scope: DelegateScope,
        gift: SecretGift,
        input: SecretUseRequest,
    ) -> Result<SecretUseResult> {
        let space = input.space;
        let handle = input.handle;
        if space != scope.space || gift.handle != handle || !scope.secrets.contains(&handle) {
            return Err(Outcome::NotFound.into());
        }
        let intent = bound::gateway_intent(&input)?;
        let request = bound::gateway_request(credential, delegate, space, input.request)?;
        let earlier = self.request_submission(space, request, intent).await?;
        broker.refresh_secret_authority(space).await?;
        self.require_secret_standing(gift).await?;
        let delivery = self.gateway_secret(space, handle).await?;
        if delivery.gift != gift {
            return Err(Outcome::SecretUseDenied { reason: None }.into());
        }
        let outside = || Outcome::SecretUseDenied {
            reason: Some(SecretUseDeniedReason::OutsideAdapter),
        };
        let denied = async || {
            if let Err(failure) = bound::record_denial(
                self,
                gate,
                (delivery.space(), handle),
                &input.use_name,
                input.request,
                Some(delegate),
            )
            .await
            {
                note!(
                    Error,
                    Step::Gateway,
                    "a refused gateway use is missing from the record",
                    space = delivery.space(),
                    handle,
                    request = input.request,
                    outcome = failure.outcome()
                );
            }
        };
        let Some(clause) = delivery
            .policy
            .uses
            .iter()
            .find(|c| c.name == input.use_name)
        else {
            denied().await;
            return Err(outside().into());
        };
        let UseForm::Bound {
            adapter, operation, ..
        } = &clause.form
        else {
            return Err(Outcome::UnsupportedForReachClass.into());
        };
        let manifest = rtk_custodian::adapter::built(adapter)
            .ok_or(Outcome::CapabilityAbsent)?
            .operation(operation)
            .map_err(domain)?;
        let args: Parameters =
            serde_json::from_value(input.args).map_err(|_| Outcome::Malformed)?;
        if args.budget.is_some() {
            return Err(Outcome::UnsupportedForReachClass.into());
        }
        if bound::charges(manifest) {
            return Err(Outcome::BudgetDenied.into());
        }
        let mut params = match rtk_custodian::adapter::typed_parameters(args.parameters) {
            Err(error) if matches!(error.outcome, Outcome::SecretUseDenied { .. }) => {
                denied().await;
                return Err(domain(error));
            }
            result => result.map_err(domain)?,
        };
        let content = args
            .content_base64
            .map(|text| data_encoding::BASE64.decode(text.as_bytes()))
            .transpose()
            .map_err(|_| Outcome::Malformed)?;
        bound::sign_content(&mut params, content.as_deref());
        if manifest.content_max.is_some() != content.is_some()
            || clause.validate_before_reservation(&params).is_err()
        {
            denied().await;
            return Err(outside().into());
        }
        let arguments = rtk_codec::to_vec(&(handle, &input.use_name, &params))?;
        let deadline = input.deadline.min(gift.expires).min(scope.expires);
        let grant = delivery
            .grants
            .iter()
            .find(|grant| grant.grant.statement.use_name == clause.name);
        if bound::needs_grant(&delivery.policy, clause, grant) {
            return Err(Outcome::SecretUseDenied { reason: None }.into());
        }
        self.require_secret_enforcement(space).await?;
        self.secret_delivery_constraints(space).await?.admits(
            EnforcementClass::X1,
            &clause.name,
            clause.class,
        )?;
        self.secret_use_state(gift).await?.require()?;
        let use_class = clause.class;
        let external = clause.effect != EffectClass::E1;
        let target = match &clause.destination {
            Destination::Origin { origin, .. } => origin.clone(),
            _ if !external => String::new(),
            _ => return Err(outside().into()),
        };
        let principal = self.identity().await?.certificate.statement.principal;
        let main = self.space_position(space).await?.main_thread;
        let thread = if scope.threads.contains(&main) {
            main
        } else {
            *scope.threads.first().ok_or(Outcome::PolicyDenied)?
        };
        let delegated = self
            .gateway_use_request(delegate, scope, handle, request)
            .await?;
        let system = Use {
            endpoint: self,
            broker,
            gate,
            source,
            principal,
            delegate,
            delivery,
            name: input.use_name,
            parameters: rtk_codec::to_vec(&params)?,
            content,
            request,
            arguments,
            target,
            deadline,
            attempted: Default::default(),
        };
        let (output, attempt) = if external {
            let runner = EffectRunner::new(self.clone());
            let begun = earlier.is_some() && bound::begun(&runner, space, request).await;
            if !begun {
                if deadline <= self.now() {
                    return Err(Outcome::TimedOut.into());
                }
                let outbox = match earlier {
                    Some((id, _)) => id,
                    None => {
                        bound::submit(
                            self,
                            principal,
                            Some(delegated),
                            space,
                            thread,
                            request,
                            deadline,
                            system.arguments.clone(),
                            intent,
                        )
                        .await?
                    }
                };
                broker
                    .wait_accepted(outbox, Duration::from_secs(30))
                    .await?;
                if !bound::approved(self, broker, space, request).await? {
                    return Err(Outcome::PolicyDenied.into());
                }
                let claimed = runner.claim(broker, space, request, Generation(1)).await;
                if earlier.is_none() {
                    claimed?;
                }
            }
            let ended = Box::pin(runner.run(broker, space, request, &system))
                .await
                .map_err(|e| {
                    if begun || system.attempted.load(Ordering::Acquire) {
                        unknown()
                    } else {
                        e
                    }
                })?;
            let output = bound::projection(ended)?;
            (
                output,
                runner
                    .attempts(space, request)
                    .await
                    .ok()
                    .and_then(|a| a.last().copied()),
            )
        } else {
            let answer = system
                .perform(UseEffect::Internal)
                .await
                .map_err(|error| system.stopped(error))?;
            match answer.result {
                UseResult::Done { output, .. } => (output.to_vec(), None),
                UseResult::Refused(outcome) => return Err(outcome.into()),
            }
        };
        if external {
            broker.refresh_authority().await.map_err(|_| unknown())?;
        }
        if let Err(error) = self.require_secret_standing(gift).await {
            return Err(if external { unknown() } else { error });
        }
        Ok(SecretUseResult {
            handle,
            output: serde_json::from_slice(&output).map_err(|_| unknown())?,
            use_class,
            attempt,
            reveal_equivalent: use_class == UseClass::Mediated(MraClass::Mra4),
        })
    }
}

impl<G: Gate + Send> Use<'_, G> {
    async fn perform(&self, effect: UseEffect) -> Result<UseAnswer> {
        let gift = self.delivery.gift;
        super::tell_of_restore(self.endpoint, self.gate).await?;
        super::carry_standing(self.endpoint, self.gate, gift).await?;
        let carry = || {
            super::carry_feed(self.gate, gift.handle, |query| {
                self.broker.custodian_feed(query)
            })
        };
        if let Err(error) = carry().await {
            if !super::may_have_moved(&error)
                || !super::follow_space(self.endpoint, self.gate, gift.space).await?
            {
                return Err(error);
            }
            carry().await?;
        }
        let now = self.endpoint.now();
        if self.deadline <= now {
            return Err(Outcome::TimedOut.into());
        }
        let key = SigningKey::generate(&mut OsRng, KeyClass::Session);
        let answer = self
            .gate
            .ask(GateCall::RegisterCell {
                kind: CellKind::Execution,
                principal: self.principal,
                key: key.verifying_key(),
                valid_until: now.saturating_add(bound::CELL_LIFETIME),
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
        let answer = self.invoke(effect, &key, attestation).await;
        let _ = self.gate.ask(GateCall::DestroyCell { cell }).await;
        let answer = answer?;
        if answer.before_call {
            // The custodian began nothing, whatever becomes of its record of the refusal.
            self.attempted.store(false, Ordering::Release);
        }
        if let Some(ledger) = &answer.ledger {
            let id = queue_ledger(self.endpoint, self.delivery.space(), ledger)
                .await
                .map_err(|_| unknown())?;
            self.broker
                .wait_accepted(id, Duration::from_secs(30))
                .await
                .map_err(|_| unknown())?;
        } else if matches!(&answer.result, UseResult::Done { .. }) {
            return Err(unknown());
        }
        if answer.in_doubt() {
            return Err(unknown());
        }
        Ok(answer)
    }

    async fn invoke(
        &self,
        effect: UseEffect,
        key: &SigningKey,
        attestation: Vec<u8>,
    ) -> Result<UseAnswer> {
        let gift = self.delivery.gift;
        let issuer = self.endpoint.recipient_issuer(gift.handle).await?;
        let nonce = self.endpoint.run(|ctx| Ok(ctx.random::<32>())).await?;
        let request = UseRequest {
            handle: gift.handle,
            use_name: self.name.clone(),
            parameters: self.parameters.clone(),
            space: self.delivery.space(),
            request_id: self.request,
            effect,
            clause: self.name.clone(),
            nonce,
            cell_key: key.verifying_key(),
            attestation,
            on_behalf_of: Some(self.delegate),
        };
        let revoked = self
            .endpoint
            .revoked_among(self.delivery.sources.clone(), Some(self.source))
            .await?;
        let state = self.endpoint.secret_use_state(gift).await?;
        let token = bound::received_token(
            &self.delivery.policy,
            self.principal,
            &issuer,
            key.verifying_key().to_bytes(),
            self.endpoint.now(),
            self.endpoint.security_bounds().await?.longest_token(true),
        )?;
        let grant = self
            .delivery
            .grants
            .iter()
            .find(|g| g.grant.statement.use_name == self.name)
            .cloned();
        let attempt = self.endpoint.attempt_proof(&request).await?;
        let call = bound::signed_call(
            key,
            request,
            state,
            EnforcementClass::X1,
            revoked,
            grant,
            token,
            self.content.clone(),
            attempt,
        )?;
        if self.delivery.policy.budget.mode == BudgetMode::Sequenced {
            let answer = self
                .gate
                .ask(GateCall::PreflightReserve(Box::new(call.clone())))
                .await?;
            match bound::preflight(answer)? {
                bound::Preflight::Admitted => {}
                bound::Preflight::Settled(answer) => return Ok(*answer),
                bound::Preflight::Reserve => {
                    register::win(
                        self.endpoint,
                        self.broker,
                        self.gate,
                        self.delivery.space(),
                        &call.passport,
                    )
                    .await?
                }
            }
        }
        self.endpoint.require_secret_standing(gift).await?;
        if self.deadline <= self.endpoint.now() {
            return Err(Outcome::TimedOut.into());
        }
        // From here on only the custodian can say that nothing left.
        self.attempted.store(true, Ordering::Release);
        match self.gate.ask(GateCall::Use(Box::new(call))).await {
            Ok(GateAnswer::Use(answer)) => Ok(answer),
            Ok(GateAnswer::Refused(outcome)) => Err(outcome.into()),
            Err(error) if error.outcome() == Outcome::Overloaded => {
                // No place in the queue to the custodian: the call never left this process.
                self.attempted.store(false, Ordering::Release);
                Err(error)
            }
            _ => Err(unknown()),
        }
    }

    /// Why a use did not happen. A step before it may have ended unknown, such as the registration
    /// of its cell. The use itself then certainly did not begin (P8).
    fn stopped(&self, error: SdkError) -> SdkError {
        if !self.attempted.load(Ordering::Acquire)
            && matches!(error.outcome(), Outcome::OutcomeUnknown { .. })
        {
            return Outcome::TargetUnavailable.into();
        }
        error
    }
}

impl<G: Gate + Send> ExternalSystem for Use<'_, G> {
    fn declaration(&self) -> ExternalDeclaration {
        bound::declaration()
    }
    fn target(&self) -> &str {
        &self.target
    }
    fn private(&self) -> bool {
        true
    }
    async fn uses(&self, _: Option<rtk_proto::LedgerId>, _: &str, _: &[u8]) -> Option<[u8; 32]> {
        let parameters = rtk_codec::from_slice(&self.parameters).ok()?;
        bound::uses(self.delivery.gift.handle, &self.name, &parameters)
    }
    async fn call(&self, permit: &EffectPermit, op: &str, args: &[u8]) -> CallResult {
        if op != "secret.use" || args != self.arguments || permit.request != self.request {
            return CallResult::NotSent;
        }
        let response = |body| ExternalResponse { status: None, body };
        let mut answer = self.perform(permit.custodian_effect()).await;
        // Retry once under the very same permit. Each pass checks the deadline,
        // credential and current authority again.
        if answer.as_ref().is_ok_and(|a| a.retry_ready) {
            self.attempted.store(false, Ordering::Release);
            tokio::time::sleep(Duration::from_millis(250)).await;
            answer = self.perform(permit.custodian_effect()).await;
        }
        // Preflight can report a failure either as a gate error or as a
        // settled refusal. Neither sends a use to the destination.
        let outcome = match answer {
            Ok(answer) if answer.retry_ready => {
                self.attempted.store(false, Ordering::Release);
                return CallResult::NotSent;
            }
            Ok(answer) => match answer.result {
                UseResult::Done { output, .. } => {
                    return CallResult::Done(response(output.to_vec()));
                }
                UseResult::Refused(outcome) => outcome,
            },
            Err(error) => self.stopped(error).outcome(),
        };
        match outcome {
            Outcome::OutcomeUnknown { .. } => CallResult::Ambiguous(response(Vec::new())),
            Outcome::TargetUnavailable
            | Outcome::Overloaded
            | Outcome::PolicyInputStale
            | Outcome::SecretBudgetUnreachable
            | Outcome::JournalUnavailable
            | Outcome::Fenced
            | Outcome::TimedOut
                if !self.attempted.load(Ordering::Acquire) =>
            {
                CallResult::NotSent
            }
            _ => CallResult::Refused(response(outcome.to_string().into_bytes())),
        }
    }
    async fn lookup(&self, _: &EffectPermit) -> LookupAnswer {
        LookupAnswer::Unknown
    }
}
