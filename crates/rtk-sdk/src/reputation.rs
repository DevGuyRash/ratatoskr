//! Local, explainable reputation (§13.3). Individual observations retain their evidence and
//! the subject's signed response. There is no global score or authority derived from signals.
use crate::endpoint::Endpoint;
use crate::{Result, SdkError};
use rtk_crypto::{KeyClass, StatementClass};
use rtk_proto::{Signed, Statement};
use rtk_types::{DeviceId, DurationMs, MessageRef, Outcome, PrincipalId, Timestamp};
use serde::{Deserialize, Serialize};
const SIGNAL: &str = "reputation-signal";
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct SignalId(pub [u8; 16]);
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SignalKind {
    ObservedMessage,
    DefectReport,
    DeniedDelivery,
    Report,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReputationResponse {
    pub signal: SignalId,
    pub subject: PrincipalId,
    pub device: DeviceId,
    pub text: String,
    pub at: Timestamp,
}
impl Statement for ReputationResponse {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.sdk.reputation-response", KeyClass::Device)
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReputationSignal {
    pub id: SignalId,
    pub subject: PrincipalId,
    pub observer: DeviceId,
    pub evidence: MessageRef,
    pub kind: SignalKind,
    pub observed_at: Timestamp,
    pub half_life: DurationMs,
    pub response: Option<Signed<ReputationResponse>>,
}
impl Statement for ReputationSignal {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.sdk.reputation-signal", KeyClass::Device)
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReputationView {
    pub signal: ReputationSignal,
    /// Number of completed half-lives: the local policy weight is multiplied by 2^-n.
    pub half_lives: u64,
    /// Burned evidence is usable only as an attestation, never as verifiable evidence.
    pub evidence_unavailable: bool,
}
fn key(subject: PrincipalId, id: SignalId) -> Vec<u8> {
    let mut key = subject.as_bytes().to_vec();
    key.extend_from_slice(&id.0);
    key
}
impl Endpoint {
    /// Export this observer's inputs for the subject to inspect and answer (§13.3).
    /// Transport belongs to the caller; each observation carries its observer's signature.
    pub async fn reputation_inputs(
        &self,
        subject: PrincipalId,
        after: Option<SignalId>,
        limit: usize,
    ) -> Result<Vec<Signed<ReputationSignal>>> {
        if limit == 0 || limit > 128 {
            return Err(Outcome::Overloaded.into());
        }
        self.run(move |ctx| {
            let after = after.map(|id| key(subject, id));
            ctx.tx
                .scan_after::<ReputationSignal>(
                    SIGNAL,
                    subject.as_bytes(),
                    after.as_deref(),
                    limit,
                )?
                .into_iter()
                .map(|(_, signal)| {
                    if signal.observer != ctx.inner.device {
                        return Err(Outcome::PolicyDenied.into());
                    }
                    Ok(Signed::sign(signal, ctx.inner.keys.signing())?)
                })
                .collect()
        })
        .await
    }

    /// Verify an observer's input addressed to this subject before presenting it for response.
    pub async fn inspect_reputation_input(
        &self,
        signed: Signed<ReputationSignal>,
    ) -> Result<ReputationView> {
        self.run_changed(move |ctx| {
            let signal = &signed.statement;
            let observer = crate::facts::principal_of(ctx.tx, signal.observer)
                .ok_or(SdkError::Outcome(Outcome::NotAdmitted))?;
            signed.verify(&crate::facts::device_key(
                ctx.tx,
                ctx.now,
                observer,
                signal.observer,
            )?)?;
            if signal.subject != ctx.principal()?
                || signal.observed_at > ctx.now
                || signal.half_life == DurationMs::ZERO
            {
                return Err(Outcome::PolicyDenied.into());
            }
            if let Some(response) = &signal.response {
                let value = &response.statement;
                if value.signal != signal.id
                    || value.subject != signal.subject
                    || value.text.len() > 4096
                    || value.at > ctx.now
                {
                    return Err(Outcome::Malformed.into());
                }
                response.verify(&crate::facts::device_key(
                    ctx.tx,
                    ctx.now,
                    value.subject,
                    value.device,
                )?)?;
            }
            let evidence_unavailable =
                crate::dispatch::retention_gate(ctx, signal.evidence)?.is_err();
            Ok(ReputationView {
                half_lives: ctx.now.saturating_since(signal.observed_at).as_millis()
                    / signal.half_life.as_millis(),
                evidence_unavailable,
                signal: signed.statement,
            })
        })
        .await
    }

    /// Derive a local signal from an event this endpoint actually holds. Decay is the local
    /// org's explicit policy input. The signal never grants a right or changes a global score.
    pub async fn observe_reputation(
        &self,
        subject: PrincipalId,
        evidence: MessageRef,
        half_life: DurationMs,
    ) -> Result<SignalId> {
        if half_life == DurationMs::ZERO {
            return Err(Outcome::Malformed.into());
        }
        self.run(move |ctx| {
            let held = crate::receive::message(ctx.tx, evidence.space, evidence.seq)?
                .filter(|m| m.reference() == evidence && m.sender == subject)
                .ok_or(SdkError::Outcome(Outcome::NotVisible))?;
            let kind = if matches!(held.status, crate::receive::MessageStatus::Denied(_)) {
                SignalKind::DeniedDelivery
            } else {
                match held.header.statement.kind {
                    rtk_types::Kind::DefectReport => SignalKind::DefectReport,
                    rtk_types::Kind::Report => SignalKind::Report,
                    _ => SignalKind::ObservedMessage,
                }
            };
            let id = SignalId(ctx.random());
            ctx.tx.put(
                SIGNAL,
                &key(subject, id),
                &ReputationSignal {
                    id,
                    subject,
                    observer: ctx.inner.device,
                    evidence,
                    kind,
                    observed_at: ctx.now,
                    half_life,
                    response: None,
                },
            )?;
            Ok(id)
        })
        .await
    }
    /// The subject sees every input and response, with current decay and evidence availability.
    pub async fn reputation(&self, subject: PrincipalId) -> Result<Vec<ReputationView>> {
        self.run_changed(move |ctx| {
            let rows = ctx
                .tx
                .scan::<ReputationSignal>(SIGNAL, subject.as_bytes())?;
            let mut out = Vec::new();
            for (_, signal) in rows {
                let availability = crate::dispatch::retention_gate(ctx, signal.evidence)?;
                out.push(ReputationView {
                    half_lives: ctx
                        .now
                        .saturating_since(signal.observed_at)
                        .as_millis()
                        .checked_div(signal.half_life.as_millis())
                        .ok_or(SdkError::Outcome(Outcome::Malformed))?,
                    evidence_unavailable: availability.is_err(),
                    signal,
                });
            }
            Ok(out)
        })
        .await
    }
    /// Sign a response as the subject; it remains untrusted prose and conveys no authority.
    pub async fn respond_reputation(
        &self,
        signal: SignalId,
        text: String,
    ) -> Result<Signed<ReputationResponse>> {
        if text.len() > 4096 {
            return Err(Outcome::Malformed.into());
        }
        self.run(move |ctx| {
            Ok(Signed::sign(
                ReputationResponse {
                    signal,
                    subject: ctx.principal()?,
                    device: ctx.inner.device,
                    text,
                    at: ctx.now,
                },
                ctx.inner.keys.signing(),
            )?)
        })
        .await
    }
    /// Attach only the actual subject's authenticated response to the local observation.
    pub async fn attach_reputation_response(
        &self,
        response: Signed<ReputationResponse>,
    ) -> Result<()> {
        self.run(move |ctx| {
            let r = &response.statement;
            if r.text.len() > 4096 || r.at > ctx.now {
                return Err(Outcome::Malformed.into());
            }
            response.verify(&crate::facts::device_key(
                ctx.tx, ctx.now, r.subject, r.device,
            )?)?;
            let at = key(r.subject, r.signal);
            let mut signal: ReputationSignal = ctx
                .tx
                .get(SIGNAL, &at)?
                .ok_or(SdkError::Outcome(Outcome::NotFound))?;
            signal.response = Some(response);
            ctx.tx.put(SIGNAL, &at, &signal)
        })
        .await
    }
}
