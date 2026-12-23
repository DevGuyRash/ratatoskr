//! Preserved, franked reports (§9.4), with a declared moderator and write-before-disclosure.
use crate::endpoint::Ctx;
use crate::{
    CallResult, Disclosure, EffectPermit, Endpoint, ExternalDeclaration, ExternalResponse,
    ExternalSystem, LookupAnswer, Result, SdkError,
};
use rtk_crypto::{HpkeEnvelope, KeyClass, StatementClass, X25519Public, X25519Secret};
use rtk_proto::{DisclosedObject, DisclosurePath, RecipientClass, Signed, Statement};
use rtk_types::{DeviceId, DurationMs, MessageRef, Outcome, PrincipalId, SpaceId, Timestamp};
use serde::{Deserialize, Serialize};

pub const REPORT_OPERATION: &str = "rtk.sdk.report";
pub(crate) const CONTROL: &str = "rtk-sdk.reporting";
const POLICY: &str = "report-policy";
const DONE: &str = "report-effect";
const PRESERVED: &str = "preserved-report";
const KEY: &str = "rtk-sdk.moderator";
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportRecipient {
    pub principal: PrincipalId,
    pub device: DeviceId,
    pub key: X25519Public,
    pub host_operated: bool,
    pub retention: DurationMs,
    pub expires: Timestamp,
}
impl Statement for ReportRecipient {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.sdk.report-recipient", KeyClass::Device)
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportingPolicy {
    pub space: SpaceId,
    pub recipient: Signed<ReportRecipient>,
    pub enabled: bool,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportPlan {
    pub source: MessageRef,
    pub preserve: bool,
    pub audit: Option<Signed<rtk_retention::audit::AuditRecord>>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedReport {
    pub source: MessageRef,
    pub recipient: DeviceId,
    pub expires: Timestamp,
    pub envelope: HpkeEnvelope,
}
fn check_recipient(ctx: &Ctx<'_>, value: &Signed<ReportRecipient>) -> Result<()> {
    let c = &value.statement;
    value.verify(&crate::facts::device_key(
        ctx.tx,
        ctx.now,
        &ctx.inner.trust,
        c.principal,
        c.device,
    )?)?;
    if c.expires <= ctx.now || c.retention == DurationMs::ZERO {
        return Err(Outcome::PolicyInputStale.into());
    }
    Ok(())
}
pub(crate) fn apply(
    ctx: &Ctx<'_>,
    space: SpaceId,
    sender: PrincipalId,
    bytes: &[u8],
) -> Result<()> {
    let value: ReportingPolicy = rtk_codec::from_slice(bytes)?;
    let record = crate::space::load(ctx.tx, space)?;
    if value.space != space || !record.policy.holds_at(sender, "space:admin", ctx.now) {
        return Err(Outcome::PolicyDenied.into());
    }
    check_recipient(ctx, &value.recipient)?;
    if value.recipient.statement.host_operated {
        crate::space::host_export_for(&record, sender)?;
    }
    ctx.tx.put(POLICY, space.as_bytes(), &value)
}
impl Endpoint {
    pub async fn accept_reports(
        &self,
        host_operated: bool,
        retention: DurationMs,
        expires: Timestamp,
    ) -> Result<Signed<ReportRecipient>> {
        self.run(move |ctx| {
            if retention == DurationMs::ZERO || expires <= ctx.now {
                return Err(Outcome::Malformed.into());
            }
            let key = match ctx.inner.keystore.agreement_key(KEY)? {
                Some(k) => k,
                None => {
                    let k = X25519Secret::generate(ctx.rng);
                    ctx.inner.keystore.put_agreement_key(KEY, &k)?;
                    k
                }
            };
            Ok(Signed::sign(
                ReportRecipient {
                    principal: ctx.principal()?,
                    device: ctx.inner.device,
                    key: key.public_key(),
                    host_operated,
                    retention,
                    expires,
                },
                ctx.inner.keys().signing(),
            )?)
        })
        .await
    }
    pub async fn declare_reporting(&self, policy: ReportingPolicy) -> Result<crate::OutboxId> {
        self.run_changed(move |ctx| {
            crate::facts::require_fresh_authority(ctx.tx, ctx.now)?;
            let bytes = rtk_codec::to_vec(&policy)?;
            // Validate without publishing an unsequenced policy.
            let record = crate::space::load(ctx.tx, policy.space)?;
            if !record
                .policy
                .holds_at(ctx.principal()?, "space:admin", ctx.now)
            {
                return Err(Outcome::PolicyDenied.into());
            }
            check_recipient(ctx, &policy.recipient)?;
            if policy.recipient.statement.host_operated {
                crate::space::host_export_gate(ctx, &record)?;
            }
            crate::outbox::queue(
                ctx,
                crate::Compose::new(
                    policy.space,
                    record.main_thread,
                    rtk_proto::Payload::Control(rtk_proto::ControlPayload::Domain {
                        name: CONTROL.into(),
                        body: bytes,
                    }),
                ),
            )
        })
        .await
    }
    pub async fn report_system(&self, plan: ReportPlan) -> Result<ReportSystem> {
        let source = plan.source;
        let policy = self
            .run(move |ctx| {
                ctx.tx
                    .get::<ReportingPolicy>(POLICY, source.space.as_bytes())?
                    .ok_or(SdkError::Outcome(Outcome::PolicyDenied))
            })
            .await?;
        Ok(ReportSystem {
            endpoint: self.clone(),
            target: format!("ratatoskr:moderator/{}", policy.recipient.statement.device),
            plan,
            policy,
        })
    }
    /// Prepare a report only for the currently declared moderator. A caller cannot replace
    /// the disclosure recipient by naming another principal in its surface request.
    pub async fn report_system_to(
        &self,
        plan: ReportPlan,
        moderator: PrincipalId,
    ) -> Result<ReportSystem> {
        let system = self.report_system(plan).await?;
        if !system.policy.enabled || system.policy.recipient.statement.principal != moderator {
            return Err(Outcome::PolicyDenied.into());
        }
        Ok(system)
    }

    /// Queue the already journaled report ciphertext to its declared member moderator.
    /// Plaintext and franking keys remain inside each moderator-encrypted packet.
    #[allow(clippy::too_many_arguments)]
    pub async fn send_report_packets(
        &self,
        space: SpaceId,
        moderator: PrincipalId,
        packets: Vec<EncryptedReport>,
        reason: String,
        key: rtk_types::RequestId,
        intent: [u8; 32],
    ) -> Result<crate::OutboxId> {
        self.run_changed(move |ctx| {
            let record = crate::space::load(ctx.tx, space)?;
            if !record.policy.holds_at(ctx.principal()?, "report", ctx.now)
                || !record.policy.rights.contains_key(&moderator)
            {
                return Err(Outcome::PolicyDenied.into());
            }
            let policy: ReportingPolicy = ctx
                .tx
                .get(POLICY, space.as_bytes())?
                .ok_or(SdkError::Outcome(Outcome::PolicyDenied))?;
            check_recipient(ctx, &policy.recipient)?;
            if !policy.enabled
                || policy.recipient.statement.principal != moderator
                || reason.len() > 4096
                || packets.is_empty()
                || packets.len() > 64
                || packets.iter().any(|packet| {
                    packet.source.space != space
                        || packet.recipient != policy.recipient.statement.device
                        || packet.expires <= ctx.now
                })
            {
                return Err(Outcome::PolicyDenied.into());
            }
            let completed = ctx.tx.scan::<Vec<u8>>(DONE, &[])?;
            for packet in &packets {
                crate::dispatch::retention_gate(ctx, packet.source)?.map_err(SdkError::Outcome)?;
                let encoded = rtk_codec::to_vec(packet)?;
                if !completed.iter().any(|(_, known)| known == &encoded) {
                    return Err(Outcome::JournalUnavailable.into());
                }
            }
            crate::outbox::submit_idempotent(ctx, space, key, intent, |ctx| {
                let mut compose = crate::Compose::new(
                    space,
                    record.main_thread,
                    rtk_proto::Payload::Report(rtk_codec::to_vec(&(reason, packets))?),
                );
                compose.audience = rtk_proto::Audience::Principals([moderator].into());
                crate::outbox::queue(ctx, compose)
            })
        })
        .await
    }
    /// Only an explicitly preserved ciphertext survives the source's burn; it is bound to
    /// the previously declared moderator and cannot become an unledgered arbitrary export.
    pub async fn preserved_report(&self, source: MessageRef) -> Result<EncryptedReport> {
        self.run(move |ctx| {
            let packet: EncryptedReport = ctx
                .tx
                .get(PRESERVED, &crate::store::seq_key(source.space, source.seq))?
                .ok_or(SdkError::Outcome(Outcome::NotFound))?;
            if packet.expires <= ctx.now {
                return Err(Outcome::TargetBurned.into());
            }
            Ok(packet)
        })
        .await
    }
    pub async fn open_report(
        &self,
        packet: EncryptedReport,
    ) -> Result<rtk_retention::report::FrankedReport> {
        self.run(move |ctx| open(ctx, &packet)).await
    }
}

/// Open a packet sealed to this device's moderator key.
pub(crate) fn open(
    ctx: &Ctx<'_>,
    packet: &EncryptedReport,
) -> Result<rtk_retention::report::FrankedReport> {
    if packet.recipient != ctx.inner.device || packet.expires <= ctx.now {
        return Err(Outcome::NotVisible.into());
    }
    let key = ctx
        .inner
        .keystore
        .agreement_key(KEY)?
        .ok_or(SdkError::Outcome(Outcome::NotVisible))?;
    let aad = rtk_codec::to_vec(&(packet.source, packet.recipient, packet.expires))?;
    let bytes = rtk_crypto::hpke_open(&key, b"ratatoskr.report", &aad, &packet.envelope)?;
    let report = rtk_retention::report::FrankedReport::decode(&bytes)?;
    if report.annotation().statement.message_ref() != packet.source {
        return Err(Outcome::TargetMismatch.into());
    }
    Ok(report)
}
pub struct ReportSystem {
    endpoint: Endpoint,
    plan: ReportPlan,
    policy: ReportingPolicy,
    target: String,
}
impl ExternalSystem for ReportSystem {
    fn declaration(&self) -> ExternalDeclaration {
        ExternalDeclaration {
            durable_external_keys: true,
            external_lookup: true,
            external_retention: DurationMs::from_days(3650),
            duplicate_tolerant: true,
        }
    }
    fn target(&self) -> &str {
        &self.target
    }
    fn disclosure(&self) -> Option<Disclosure> {
        Some(Disclosure {
            object: DisclosedObject::Message(self.plan.source),
            path: DisclosurePath::Report,
            recipient_class: RecipientClass::NamedSink,
            host_operated: self.policy.recipient.statement.host_operated,
            expiry: Some(self.policy.recipient.statement.expires),
        })
    }
    async fn call(&self, permit: &EffectPermit, op: &str, args: &[u8]) -> CallResult {
        let plan = self.plan.clone();
        let policy = self.policy.clone();
        let target = self.target.clone();
        let permit = *permit;
        let op = op.to_owned();
        let args = args.to_vec();
        let result = self
            .endpoint
            .run_changed(move |ctx| {
                crate::effect::verify_local_permit(ctx, &permit, &op, &args, &target)?;
                if op != REPORT_OPERATION
                    || permit.space != plan.source.space
                    || rtk_codec::from_slice::<ReportPlan>(&args)? != plan
                {
                    return Err(Outcome::PolicyDenied.into());
                }
                if let Some(body) = ctx.tx.get::<Vec<u8>>(DONE, &permit.ext_key.0)? {
                    return Ok(body);
                }
                // The policy this system was made with was found in the record: where the record
                // is gone the storage failed, and only a policy that changed refuses.
                let current: ReportingPolicy =
                    ctx.tx
                        .require(POLICY, plan.source.space.as_bytes(), "reporting policy")?;
                if current != policy || !current.enabled {
                    return Err(Outcome::PolicyDenied.into());
                }
                check_recipient(ctx, &current.recipient)?;
                let record = crate::space::load(ctx.tx, plan.source.space)?;
                let right = if record.policy.holds_at(ctx.principal()?, "report", ctx.now) {
                    Ok(())
                } else {
                    Err(Outcome::PolicyDenied)
                };
                right.clone().map_err(SdkError::Outcome)?;
                // The source was checked against the record this endpoint holds when the system
                // was made: a record that is gone now is a fault of its storage.
                crate::receive::held(ctx.tx, plan.source)?;
                crate::dispatch::retention_gate(ctx, plan.source)?.map_err(SdkError::Outcome)?;
                let held = crate::receive::message(ctx.tx, plan.source.space, plan.source.seq)?
                    .filter(|m| m.reference() == plan.source && m.has_content())
                    .ok_or(SdkError::Outcome(Outcome::NotVisible))?;
                // The source is this endpoint's own record of a message it validated: its body is
                // read, and opened against the commitment it was validated under, as the
                // storage returns it.
                let (_, body) = crate::receive::held_opened(ctx.tx, &held)?;
                let recipient = &current.recipient.statement;
                let report_policy = rtk_retention::report::ReportPolicy {
                    enabled: true,
                    moderator: Some(if recipient.host_operated {
                        rtk_retention::report::ModeratorOperator::Host
                    } else {
                        rtk_retention::report::ModeratorOperator::Independent
                    }),
                    label: record.policy.label,
                };
                let mut reportability =
                    rtk_retention::report::Reportability::new(plan.source, ctx.principal()?);
                let roster = crate::dispatch::roster(ctx.tx, ctx.now, &ctx.inner.trust)?;
                if plan.preserve {
                    reportability.preserve(
                        right,
                        &report_policy,
                        plan.audit.as_ref(),
                        &ctx.inner.trust.broker,
                        &roster,
                    )?;
                }
                let intent = crate::effect::local_disclosure(ctx, &permit)?;
                reportability.authorize(&report_policy, Some(&intent), &roster)?;
                let report = rtk_retention::report::FrankedReport::from_body(
                    body,
                    held.header,
                    held.annotation,
                )?;
                let expires = ctx
                    .now
                    .saturating_add(recipient.retention)
                    .min(recipient.expires);
                let aad = rtk_codec::to_vec(&(plan.source, recipient.device, expires))?;
                let packet = EncryptedReport {
                    source: plan.source,
                    recipient: recipient.device,
                    expires,
                    envelope: rtk_crypto::hpke_seal(
                        &recipient.key,
                        b"ratatoskr.report",
                        &aad,
                        &report.encode()?,
                    )?,
                };
                if plan.preserve {
                    ctx.tx.put(
                        PRESERVED,
                        &crate::store::seq_key(plan.source.space, plan.source.seq),
                        &packet,
                    )?;
                }
                let bytes = rtk_codec::to_vec(&packet)?;
                ctx.tx.put(DONE, &permit.ext_key.0, &bytes)?;
                Ok(bytes)
            })
            .await;
        match result {
            Ok(body) => CallResult::Done(ExternalResponse {
                status: Some(200),
                body,
            }),
            Err(error) => CallResult::local_error(error),
        }
    }
    async fn lookup(&self, permit: &EffectPermit) -> LookupAnswer {
        let key = permit.ext_key;
        match self
            .endpoint
            .run(move |ctx| ctx.tx.get::<Vec<u8>>(DONE, &key.0))
            .await
        {
            Ok(Some(body)) => LookupAnswer::Found(ExternalResponse {
                status: Some(200),
                body,
            }),
            Ok(None) => LookupAnswer::NotFound,
            Err(_) => LookupAnswer::Unknown,
        }
    }
}
