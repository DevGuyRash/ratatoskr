//! Franked reports to a declared moderator (§9.4), written to the ledger before they disclose.
//!
//! * **Who receives them.** A member offers its device as a report recipient, with how long it
//!   keeps a report and whether the host operates it. A holder of `space:admin` then declares that
//!   member the space's moderator, or turns reporting off. The declaration is part of the space's
//!   own state ([`crate::state_control`]): every member applies the same one, a newcomer is handed
//!   it, and the space's label says it. While a moderator is declared every member holds `report`.
//! * **What a report is.** Each message is sealed to the moderator's device on its own, as a
//!   journaled disclosure, and verifies on its own. Messages given as context are marked so.
//! * **Preserving.** Before its copy burns, a member may seal the report and keep only that: the
//!   sealed packet opens for the declared moderator alone, and can be sent after the burn.
use crate::endpoint::Ctx;
use crate::{
    CallResult, Disclosure, EffectPermit, Endpoint, ExternalDeclaration, ExternalResponse,
    ExternalSystem, HistoryEntry, LookupAnswer, Result, SdkError, SealedBodyView,
};
use rtk_crypto::{HpkeEnvelope, KeyClass, StatementClass, X25519Public, X25519Secret};
use rtk_proto::{
    ControlPayload, DeviceCertificate, DisclosedObject, DisclosurePath, Payload, RecipientClass,
    Signed, Statement,
};
use rtk_retention::report::{FrankedReport, ModeratorOperator, ReportPolicy, Reportability};
use rtk_types::{DeviceId, DurationMs, MessageRef, Outcome, PrincipalId, SpaceId, Timestamp};
use serde::{Deserialize, Serialize};

pub const REPORT_OPERATION: &str = "rtk.sdk.report";
/// The declaration of who receives a space's reports.
pub(crate) const CONTROL: &str = "rtk-sdk.reporting/1";
/// A member's offer to receive them.
pub(crate) const OFFER_CONTROL: &str = "rtk-sdk.report-offer/1";
const OFFER: &str = "report-offer";
pub(crate) const EVIDENCE: &str = "header-mismatch-evidence";
// One authorization per journaled send, consumed atomically with outbox submission.
const READY: &str = "report-ready";
const DONE: &str = "report-effect";
const PRESERVED: &str = "preserved-report";
const KEY: &str = "rtk-sdk.moderator";
const REASON: &[u8] = b"ratatoskr.report-reason";
/// The most messages one report carries, context included.
pub const MAX_REPORTED: usize = 64;
/// The longest reason a reporter may give.
pub const MAX_REASON: usize = 4096;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportRecipient {
    pub principal: PrincipalId,
    pub device: DeviceId,
    pub key: X25519Public,
    pub host_operated: bool,
    pub onward_policy: String,
    pub retention: DurationMs,
    pub expires: Timestamp,
}
impl ReportRecipient {
    fn matches(&self, member: &DeviceCertificate) -> bool {
        self.principal == member.principal && self.device == member.device
    }

    fn check_terms(&self) -> Result<()> {
        if self.onward_policy.trim().is_empty()
            || !rtk_labels::inventory::valid_text(&self.onward_policy, 128)
        {
            return Err(Outcome::Malformed.into());
        }
        Ok(())
    }

    fn destination(&self) -> Result<rtk_labels::inventory::Destination> {
        use rtk_labels::inventory::{Destination, DestinationId, DestinationKind, Placement};
        let mut route = Destination {
            id: DestinationId([0; 16]),
            name: format!(
                "Moderator {} on {} ({})",
                self.principal, self.device, self.onward_policy
            ),
            kind: DestinationKind::Moderator,
            placement: Placement::Service {
                // Unnamed service parties are classified as host-operated.
                operator: if self.host_operated {
                    None
                } else {
                    Some(
                        self.principal
                            .to_string()
                            .parse()
                            .map_err(|_| Outcome::Malformed)?,
                    )
                },
                infrastructure: if self.host_operated {
                    None
                } else {
                    Some(
                        self.device
                            .to_string()
                            .parse()
                            .map_err(|_| Outcome::Malformed)?,
                    )
                },
            },
        };
        route.id = route.expected_id().map_err(|_| Outcome::Malformed)?;
        Ok(route)
    }
}
impl Statement for ReportRecipient {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.sdk.report-recipient", KeyClass::Device)
    }
}
/// Who receives a space's reports; nobody when reporting is turned off.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportingPolicy {
    pub space: SpaceId,
    pub recipient: Option<Signed<ReportRecipient>>,
}
/// Where reporting stands in a space (§9.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reporting<'a> {
    /// Turned off, or never turned on.
    Off,
    /// The space's policy wants reports, and no moderator is declared to receive them.
    NoModerator,
    /// Members report to this recipient.
    To(&'a Signed<ReportRecipient>),
}
impl crate::SpacePolicy {
    /// Where reporting stands: the declaration in force, unless the retention envelope turns
    /// reporting off.
    pub fn reporting(&self) -> Reporting<'_> {
        let envelope = self.retention_options.as_ref().map(|o| o.reporting);
        match (envelope, &self.reporting) {
            (Some(false), _) => Reporting::Off,
            (_, Some(declared)) => declared
                .recipient
                .as_ref()
                .map_or(Reporting::Off, Reporting::To),
            (Some(true), None) => Reporting::NoModerator,
            (None, None) if self.policy.community_reporting => Reporting::NoModerator,
            (None, None) => Reporting::Off,
        }
    }
    pub(crate) fn moderator_route(
        &self,
        now: Timestamp,
    ) -> Result<Option<rtk_labels::inventory::Destination>> {
        match self.reporting() {
            Reporting::To(to) if to.statement.expires > now => to.statement.destination().map(Some),
            _ => Ok(None),
        }
    }
    /// Whether anybody said where reports go, or that they go nowhere. Until then a member that was
    /// given `report` by name keeps it.
    pub(crate) fn reporting_declared(&self) -> bool {
        self.reporting.is_some() || self.retention_options.is_some()
    }
}
/// What the space's label says about reporting (§9.4: a space that disables it says so).
impl crate::SpacePolicy {
    /// The current moderation model and costs of reporting (§9.4, §12.7).
    pub fn reporting_label(&self) -> String {
        let line = label_line(self);
        if self.policy.confidentiality == rtk_types::Confidentiality::Sealed {
            format!(
                "{line} Sealed-space moderation through member reports provides {}.",
                rtk_policy::SEALED_MODERATION
            )
        } else {
            line
        }
    }
}
fn label_line(policy: &crate::SpacePolicy) -> String {
    use rtk_labels::{ReportingMode, reporting_label};
    let r = match policy.reporting() {
        Reporting::Off => {
            return format!(
                "Reporting: {}.",
                reporting_label(ReportingMode::DeniabilityKept)
            );
        }
        Reporting::NoModerator => {
            return "Reporting: no moderator is declared to receive reports, so none can be made yet.".into();
        }
        Reporting::To(recipient) => &recipient.statement,
    };
    format!(
        "Reporting: {}. Members can report messages to {} (device {}), who receives their plaintext and every file key, including keys for expired files that may still open other copies, keeps a report for {} hours (longer only where the space has to) and stops receiving at {} (milliseconds since the epoch). The sequencer learns which messages the moderator checks. Declared onward disclosure policy: {:?}.{}",
        reporting_label(ReportingMode::Enabled),
        r.principal,
        r.device,
        r.retention
            .as_millis()
            .div_ceil(DurationMs::from_hours(1).as_millis()),
        r.expires.as_millis(),
        r.onward_policy,
        if r.host_operated {
            " The host operates this moderator: each report is a disclosure the host can read."
        } else {
            ""
        },
    )
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportPlan {
    pub source: MessageRef,
    pub preserve: bool,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedReport {
    pub source: MessageRef,
    pub recipient: DeviceId,
    pub expires: Timestamp,
    // RCE rejects an old packet when decoding the whole bundle, before
    // verifying any item or recording evidence, even for mixed context.
    #[serde(rename = "envelope_v2")]
    pub envelope: HpkeEnvelope,
}
/// What a member reports.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReportDraft {
    /// The reporter's own words. They are a claim, and nothing signs them but the reporter.
    pub reason: String,
    pub reported: Vec<EncryptedReport>,
    /// Messages given only to show what surrounded the reported ones.
    pub context: Vec<EncryptedReport>,
}
impl ReportDraft {
    fn packets(&self) -> impl Iterator<Item = &EncryptedReport> {
        self.reported.iter().chain(&self.context)
    }
}
/// What a report message carries to the moderator. Every member's group key opens the message, so
/// all of it but which messages it is about is sealed to the moderator as well.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportBundle {
    reason: HpkeEnvelope,
    pub reported: Vec<EncryptedReport>,
    pub context: Vec<EncryptedReport>,
}
impl ReportBundle {
    fn packets(&self) -> impl Iterator<Item = &EncryptedReport> {
        self.reported.iter().chain(&self.context)
    }
    fn seal(draft: ReportDraft, space: SpaceId, recipient: &ReportRecipient) -> Result<Self> {
        Ok(Self {
            reason: rtk_crypto::hpke_seal(
                &recipient.key,
                REASON,
                &rtk_codec::to_vec(&(space, recipient.device))?,
                draft.reason.as_bytes(),
            )?,
            reported: draft.reported,
            context: draft.context,
        })
    }
    /// The reporter's words, on the device they are sealed to.
    pub(crate) fn reason(&self, ctx: &Ctx<'_>, space: SpaceId) -> Result<String> {
        let aad = rtk_codec::to_vec(&(space, ctx.inner.device))?;
        let bytes = rtk_crypto::hpke_open(&moderator_key(ctx)?, REASON, &aad, &self.reason)
            .map_err(|_| Outcome::NotVisible)?;
        String::from_utf8(bytes.to_vec()).map_err(|_| Outcome::Malformed.into())
    }
}
/// A report as its moderator received it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReceivedReport {
    /// The report message, its sender the reporter.
    pub entry: HistoryEntry,
    pub reason: String,
    pub items: Vec<ReportedMessage>,
}
/// One message of a report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReportedMessage {
    pub message: MessageRef,
    /// Whether it was given as context, not reported.
    pub context: bool,
    /// The message, once its opening, its sender's signature and the broker's acceptance were
    /// verified (§9.4); otherwise why nothing in it may be held against anybody.
    pub verified: std::result::Result<VerifiedMessage, Outcome>,
}
/// A reported message whose sender, header and content are proved.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedMessage {
    pub evidence: rtk_api::dto::ReportEvidence,
    /// The reported policy as sent, without the capability token or any envelope.
    #[cfg(feature = "surface")]
    pub use_policy: Option<serde_json::Value>,
    pub sender_device: DeviceId,
    /// The sender's delegate that wrote it, where this endpoint knows of one (§12.5).
    pub on_behalf_of: Option<PrincipalId>,
    pub entry: HistoryEntry,
    /// What it says; nothing when the sender's plaintext does not decode as a message body, which
    /// is itself what a report of a malformed message shows.
    pub body: Option<SealedBodyView>,
}

fn check_recipient(ctx: &Ctx<'_>, value: &Signed<ReportRecipient>) -> Result<()> {
    let c = &value.statement;
    c.check_terms()?;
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
/// The recipient in `policy` is a device of the group, by the roster every member holds.
fn check_member(policy: &ReportingPolicy, roster: &[DeviceCertificate]) -> Result<()> {
    let Some(recipient) = &policy.recipient else {
        return Ok(());
    };
    let named = &recipient.statement;
    named.check_terms()?;
    let member = roster
        .iter()
        .find(|m| named.matches(m))
        .ok_or(Outcome::NotAdmitted)?;
    recipient.verify(&member.device_key)?;
    if named.retention == DurationMs::ZERO {
        return Err(Outcome::Malformed.into());
    }
    Ok(())
}
/// The declaration as a control of the space's state: judged by the sequence alone.
pub(crate) fn apply(
    ctx: &Ctx<'_>,
    space: SpaceId,
    author: &crate::state_control::Author,
    roster: &[DeviceCertificate],
    bytes: &[u8],
) -> Result<()> {
    let value: ReportingPolicy = rtk_codec::from_slice(bytes)?;
    let mut record = crate::space::load(ctx.tx, space)?;
    if value.space != space
        || !record
            .policy
            .holds_at(author.principal, "space:admin", ctx.now)
    {
        return Err(Outcome::PolicyDenied.into());
    }
    check_member(&value, roster)?;
    if let Some(recipient) = &value.recipient {
        if recipient.statement.expires <= ctx.now {
            return Err(Outcome::PolicyInputStale.into());
        }
        if recipient.statement.host_operated {
            crate::space::host_export_for(&record, author.principal)?;
        }
    }
    record.policy.reporting = Some(value);
    crate::space::store(ctx.tx, &record)
}
/// A declaration in the state a newcomer is handed. That an administrator made it is for a second
/// holder to confirm; that its recipient agreed is checked here.
pub(crate) fn verify_held(
    space: SpaceId,
    policy: &crate::SpacePolicy,
    roster: &[DeviceCertificate],
) -> Result<()> {
    let Some(declared) = &policy.reporting else {
        return Ok(());
    };
    if declared.space != space || check_member(declared, roster).is_err() {
        return Err(Outcome::HeaderMismatch.into());
    }
    Ok(())
}
/// A moderator whose device left the group receives nothing more.
pub(crate) fn follow_roster(policy: &mut crate::SpacePolicy, roster: &[DeviceCertificate]) {
    if let Some(declared) = &mut policy.reporting
        && let Some(recipient) = &declared.recipient
        && !roster
            .iter()
            .any(|member| recipient.statement.matches(member))
    {
        rtk_env::log::note!(
            Change,
            rtk_env::log::Step::Disclosure,
            "reporting device in the space",
            from = true,
            to = false,
            space = declared.space
        );
        declared.recipient = None;
    }
}
/// A member's offer to receive reports. It changes nothing until an administrator declares it.
pub(crate) fn receive_offer(
    ctx: &Ctx<'_>,
    space: SpaceId,
    sender: PrincipalId,
    bytes: &[u8],
) -> Result<()> {
    let offer: Signed<ReportRecipient> = rtk_codec::from_slice(bytes)?;
    if offer.statement.principal != sender {
        return Err(Outcome::PolicyDenied.into());
    }
    check_recipient(ctx, &offer)?;
    ctx.tx
        .put(OFFER, &offer_key(space, &offer.statement), &offer)
}
fn offer_key(space: SpaceId, recipient: &ReportRecipient) -> Vec<u8> {
    [
        space.as_bytes().as_slice(),
        recipient.principal.as_bytes(),
        recipient.device.as_bytes(),
    ]
    .concat()
}
fn offers(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<Vec<Signed<ReportRecipient>>> {
    let roster = crate::space::shown_roster(ctx, space)?;
    Ok(ctx
        .tx
        .scan::<Signed<ReportRecipient>>(OFFER, space.as_bytes())?
        .into_iter()
        .map(|(_, offer)| offer)
        .filter(|offer| {
            offer.statement.expires > ctx.now
                && roster.iter().any(|member| offer.statement.matches(member))
        })
        .collect())
}
fn recipient(
    ctx: &mut Ctx<'_>,
    host_operated: bool,
    retention: DurationMs,
    expires: Timestamp,
    onward_policy: String,
) -> Result<Signed<ReportRecipient>> {
    if retention == DurationMs::ZERO || expires <= ctx.now {
        return Err(Outcome::Malformed.into());
    }
    let key = match ctx.inner.keystore.agreement_key(KEY)? {
        Some(key) => key,
        None => {
            let key = X25519Secret::generate(ctx.rng);
            ctx.inner.keystore.put_agreement_key(KEY, &key)?;
            key
        }
    };
    let terms = ReportRecipient {
        principal: ctx.principal()?,
        device: ctx.inner.device,
        key: key.public_key(),
        host_operated,
        onward_policy,
        retention,
        expires,
    };
    terms.check_terms()?;
    Ok(Signed::sign(terms, ctx.inner.keys().signing())?)
}
fn queue(ctx: &mut Ctx<'_>, space: SpaceId, name: &str, body: Vec<u8>) -> Result<crate::OutboxId> {
    let thread = crate::space::load(ctx.tx, space)?.main_thread;
    let name = name.to_owned();
    crate::outbox::queue(
        ctx,
        crate::Compose::new(
            space,
            thread,
            Payload::Control(ControlPayload::Domain { name, body }),
        ),
    )
}
pub(crate) fn declare(ctx: &mut Ctx<'_>, policy: ReportingPolicy) -> Result<crate::OutboxId> {
    crate::facts::require_fresh_in(ctx, policy.space)?;
    // Validate without publishing an unsequenced policy.
    let record = crate::space::load(ctx.tx, policy.space)?;
    if !record
        .policy
        .holds_at(ctx.principal()?, "space:admin", ctx.now)
    {
        return Err(Outcome::PolicyDenied.into());
    }
    if let Some(recipient) = &policy.recipient {
        check_recipient(ctx, recipient)?;
        check_member(&policy, &crate::space::roster(ctx, policy.space)?)?;
        if recipient.statement.host_operated {
            crate::space::host_export_gate(ctx, &record)?;
        }
        // It would change nothing: the envelope is changed first.
        if record
            .policy
            .retention_options
            .as_ref()
            .is_some_and(|options| !options.reporting)
        {
            return Err(Outcome::PolicyDenied.into());
        }
    }
    queue(ctx, policy.space, CONTROL, rtk_codec::to_vec(&policy)?)
}
/// Who besides its author may burn a message on request: whoever holds `burn`, except that a report
/// is evidence. Only the moderators it was made to can let go of that.
pub(crate) fn burns_as_reader(
    policy: &crate::SpacePolicy,
    header: &rtk_proto::PublicHeader,
    principal: PrincipalId,
    at: Timestamp,
) -> bool {
    match header.reports_to() {
        Some(moderators) => moderators.contains(&principal),
        None => policy.holds_at(principal, "burn", at),
    }
}
pub(crate) fn addressed_to_moderator(
    policy: &crate::SpacePolicy,
    header: &rtk_proto::PublicHeader,
) -> bool {
    matches!((policy.reporting(), header.reports_to()), (Reporting::To(moderator), Some(to))
        if to.iter().eq([&moderator.statement.principal]))
}
fn moderator_key(ctx: &Ctx<'_>) -> Result<X25519Secret> {
    ctx.inner
        .keystore
        .agreement_key(KEY)?
        .ok_or(SdkError::Outcome(Outcome::NotVisible))
}
/// The recipient members report to now, if this device may report to it. A moderator's report to
/// itself would only keep it a copy past a burn.
fn current(ctx: &Ctx<'_>, space: SpaceId) -> Result<Signed<ReportRecipient>> {
    let record = crate::space::load(ctx.tx, space)?;
    let Reporting::To(recipient) = record.policy.reporting() else {
        return Err(Outcome::PolicyDenied.into());
    };
    check_recipient(ctx, recipient)?;
    let me = ctx.principal()?;
    if recipient.statement.principal == me || !record.policy.holds_at(me, "report", ctx.now) {
        return Err(Outcome::PolicyDenied.into());
    }
    Ok(recipient.clone())
}
/// The sealed copy kept of `source` that can be reported now. One that only a former moderator can
/// open is of no use to anybody.
fn preserved(ctx: &Ctx<'_>, source: MessageRef) -> Result<Option<EncryptedReport>> {
    let Ok(recipient) = crate::receive::verdict(current(ctx, source.space))? else {
        return Ok(None);
    };
    Ok(ctx
        .tx
        .get::<(ReportRecipient, EncryptedReport)>(
            PRESERVED,
            &crate::store::seq_key(source.space, source.seq),
        )?
        .filter(|(terms, _)| terms == &recipient.statement)
        .map(|(_, packet)| packet)
        .filter(|packet| {
            packet.source == source
                && packet.recipient == recipient.statement.device
                && packet.expires > ctx.now
        }))
}
/// A raw Compose must spend exactly the same journal authorizations as a ReportDraft.
pub(crate) fn check_packets(
    ctx: &Ctx<'_>,
    space: SpaceId,
    bytes: &[u8],
    queueing: bool,
) -> Result<()> {
    let bundle: ReportBundle = rtk_codec::from_slice(bytes)?;
    if bundle.packets().next().is_none() {
        return Ok(());
    }
    let recipient = current(ctx, space)?.statement;
    crate::egress::authorize(ctx, space, recipient.destination()?.id)?;
    for packet in bundle.packets() {
        if packet.source.space != space
            || packet.recipient != recipient.device
            || packet.expires <= ctx.now
        {
            return Err(Outcome::PolicyDenied.into());
        }
        if !queueing {
            continue;
        }
        if preserved(ctx, packet.source)?.as_ref() != Some(packet) {
            crate::dispatch::report_gate(ctx, packet.source)?.map_err(SdkError::Outcome)?;
        }
        let digest = rtk_crypto::sha256(&rtk_codec::to_vec(&(packet, &recipient))?);
        let key = ctx
            .tx
            .keys_after(READY, &digest, &[], 1)?
            .into_iter()
            .next()
            .ok_or(SdkError::Outcome(Outcome::JournalUnavailable))?;
        ctx.tx.delete(READY, &key)?;
    }

    Ok(())
}

/// Open a packet sealed to this device's moderator key.
fn open(ctx: &Ctx<'_>, packet: &EncryptedReport) -> Result<FrankedReport> {
    if packet.recipient != ctx.inner.device || packet.expires <= ctx.now {
        return Err(Outcome::NotVisible.into());
    }
    let key = moderator_key(ctx)?;
    let aad = rtk_codec::to_vec(&(packet.source, packet.recipient, packet.expires))?;
    let bytes = rtk_crypto::hpke_open(&key, b"ratatoskr.report", &aad, &packet.envelope)?;
    let report = FrankedReport::decode(&bytes)?;
    if report.annotation().statement.message_ref() != packet.source {
        return Err(Outcome::TargetMismatch.into());
    }
    Ok(report)
}
const TAG_CHECK: &str = "report-tag-check";

/// Check locally before asking the sequencer about any delivery metadata.
fn authenticated(
    ctx: &Ctx<'_>,
    packet: &EncryptedReport,
) -> Result<(
    FrankedReport,
    PrincipalId,
    [u8; 32],
    rtk_crypto::VerifyingKey,
)> {
    let report = open(ctx, packet)?;
    let header = report.header();
    let device = header.statement.sender_device;
    let sender =
        crate::facts::sender(ctx.tx, header)?.ok_or(SdkError::Outcome(Outcome::NotAdmitted))?;
    // The sender may have rotated its key or left since.
    let key = crate::evidence::historical_signer(ctx, device, header)?;
    let roster = [(
        device,
        rtk_retention::integrity::DeviceAuthority {
            principal: sender,
            key,
        },
    )]
    .into();
    let sequencer = crate::sequencer::key_of(ctx, report.annotation())?;
    rtk_retention::report::verify_signed_report(&report, &roster, &sequencer)?;
    let digest = rtk_crypto::sha256(&rtk_codec::to_vec(report.annotation())?);
    // A rotation preserves the franking key. A different server appointed by
    // the members must rely on the former server's verified signature (§9.4, §18.4).
    let maker = crate::server_keys::newest(ctx.tx, sequencer)?;
    Ok((report, sender, digest, maker))
}

/// `authenticated` checked this exact position and the server's key history. Only an
/// installed appointment can retire its MAC check. A failed connection never does.
fn former_server(
    ctx: &Ctx<'_>,
    source: MessageRef,
    maker: rtk_crypto::VerifyingKey,
) -> Result<bool> {
    let space = source.space;
    if maker == crate::succession::retention_key(ctx, space)? {
        return Ok(false);
    }
    if let Some((_, through, _)) = crate::succession::archive(ctx.tx, space)? {
        return Ok(source.seq <= through);
    }
    let moves = crate::succession::moves(ctx.tx, space)?;
    Ok(crate::sequencer::intervals(&moves).any(|(end, _)| source.seq <= end))
}

/// Show which evidence established acceptance, independently for each item.
pub(crate) fn verify(ctx: &Ctx<'_>, packet: &EncryptedReport) -> Result<VerifiedMessage> {
    use rtk_api::dto::ReportEvidence;
    let (report, sender, digest, maker) = authenticated(ctx, packet)?;
    let check = ctx
        .tx
        .get::<Signed<rtk_broker::report_tag::Check>>(TAG_CHECK, &digest)?;
    let evidence = match check {
        Some(check) => {
            let checked = check.verify(&crate::server_keys::of_kept(ctx.tx, maker, &check)?)?;
            if checked.annotation_digest != digest || !checked.valid {
                return Err(Outcome::SignatureInvalid.into());
            }
            ReportEvidence::TagChecked
        }
        None if former_server(ctx, packet.source, maker)? => {
            ReportEvidence::FormerServerSignedDeliveryTagNotRechecked
        }
        None => return Err(Outcome::PolicyInputStale.into()),
    };
    let header = report.header();
    let device = header.statement.sender_device;
    let statement = &report.annotation().statement;
    // A report carries the bytes its sender committed to. A message's plaintext has them behind
    // their length.
    let mut plaintext = zeroize::Zeroizing::new(Vec::new());
    rtk_codec::write_bytes(&mut plaintext, report.plaintext());
    let decoded = rtk_proto::SealedBody::from_plaintext(&plaintext).ok();
    Ok(VerifiedMessage {
        evidence,
        #[cfg(feature = "surface")]
        use_policy: decoded.as_ref().and_then(|body| {
            let Payload::Secret(secret) = &body.payload else {
                return None;
            };
            let bundle = rtk_custodian::PolicyBundle::decode(&secret.policy).ok()?;
            if bundle.policy.handle != secret.handle.id() {
                return None;
            }
            serde_json::to_value(bundle.policy).ok()
        }),
        sender_device: device,
        on_behalf_of: crate::delegate::writer(ctx, &header.statement)?,
        entry: HistoryEntry {
            message: statement.message_ref(),
            sender,
            kind: header.statement.kind.clone(),
            at: statement.delivered_at,
            thread: header.statement.thread,
            status: crate::HistoryStatus::Validated,
            host_readable: crate::transparent::travels(
                &crate::space::load(ctx.tx, header.statement.space)?,
                &header.statement.kind,
            )?,
        },
        body: decoded.as_ref().map(|body| {
            let mut view = SealedBodyView::of(body, None, None);
            for (file, source) in view.attachments.iter_mut().zip(&body.attachments) {
                file.expires_at = source.deadline(statement.delivered_at);
                file.erased = file.expires_at.is_some_and(|end| end <= ctx.clock);
            }
            view
        }),
    })
}

impl Endpoint {
    /// This device's signed agreement to receive reports, for an administrator to declare.
    pub async fn accept_reports(
        &self,
        host_operated: bool,
        retention: DurationMs,
        expires: Timestamp,
        onward_policy: String,
    ) -> Result<Signed<ReportRecipient>> {
        self.run(move |ctx| recipient(ctx, host_operated, retention, expires, onward_policy))
            .await
    }
    /// Offer this device to the members of `space` as the recipient of their reports.
    pub async fn offer_reports(
        &self,
        space: SpaceId,
        host_operated: bool,
        retention: DurationMs,
        expires: Timestamp,
        onward_policy: String,
    ) -> Result<crate::OutboxId> {
        self.run_changed(move |ctx| {
            let offer = recipient(ctx, host_operated, retention, expires, onward_policy)?;
            ctx.tx
                .put(OFFER, &offer_key(space, &offer.statement), &offer)?;
            queue(ctx, space, OFFER_CONTROL, rtk_codec::to_vec(&offer)?)
        })
        .await
    }
    /// The offers of `space` an administrator can declare now.
    pub async fn report_offers(&self, space: SpaceId) -> Result<Vec<ReportRecipient>> {
        self.run(move |ctx| {
            crate::space::load(ctx.tx, space)?;
            Ok(offers(ctx, space)?
                .into_iter()
                .map(|offer| offer.statement)
                .collect())
        })
        .await
    }
    /// Declare `moderator`, who offered to be, the recipient of the space's reports, or turn
    /// reporting off. Requires `space:admin`.
    pub async fn declare_moderator(
        &self,
        space: SpaceId,
        moderator: Option<PrincipalId>,
    ) -> Result<crate::OutboxId> {
        self.run_changed(move |ctx| {
            let recipient = moderator
                .map(|moderator| {
                    offers(ctx, space)?
                        .into_iter()
                        .filter(|offer| offer.statement.principal == moderator)
                        .max_by_key(|offer| offer.statement.expires)
                        .ok_or(SdkError::Outcome(Outcome::NotFound))
                })
                .transpose()?;
            declare(ctx, ReportingPolicy { space, recipient })
        })
        .await
    }
    /// Declare exactly `policy`. Requires `space:admin`.
    pub async fn declare_reporting(&self, policy: ReportingPolicy) -> Result<crate::OutboxId> {
        self.run_changed(move |ctx| declare(ctx, policy)).await
    }
    /// Who receives the reports of `space`, if anybody does.
    pub async fn report_recipient(&self, space: SpaceId) -> Result<Option<ReportRecipient>> {
        self.run(move |ctx| {
            Ok(
                match crate::space::load(ctx.tx, space)?.policy.reporting() {
                    Reporting::To(recipient) => Some(recipient.statement.clone()),
                    Reporting::Off | Reporting::NoModerator => None,
                },
            )
        })
        .await
    }
    /// The moderator this device could still preserve a report of `message` for: another
    /// member's message or verified header mismatch, in a space whose moderator receives reports from it.
    pub async fn preservable(&self, message: MessageRef) -> Result<Option<PrincipalId>> {
        self.run(move |ctx| {
            let me = ctx.principal()?;
            let recipient = match crate::receive::verdict(current(ctx, message.space))? {
                Ok(recipient) => recipient.statement.principal,
                Err(_) => return Ok(None),
            };
            let other = crate::receive::message(ctx.tx, message.space, message.seq)?
                .is_some_and(|held| held.reference() == message && held.sender != me);
            Ok((other
                && preserved(ctx, message)?.is_none()
                && crate::dispatch::report_gate(ctx, message)?.is_ok())
            .then_some(recipient))
        })
        .await
    }
    pub async fn report_system(&self, plan: ReportPlan) -> Result<ReportSystem> {
        let space = plan.source.space;
        let recipient = self.run(move |ctx| current(ctx, space)).await?;
        Ok(ReportSystem {
            endpoint: self.clone(),
            target: format!("ratatoskr:moderator/{}", recipient.statement.device),
            plan,
            recipient,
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
        if system.recipient.statement.principal != moderator {
            return Err(Outcome::PolicyDenied.into());
        }
        Ok(system)
    }

    /// Queue the already journaled report ciphertext to its declared member moderator.
    /// Plaintext and franking keys remain inside each moderator-encrypted packet. A packet
    /// preserved before its source burned goes out all the same.
    pub async fn send_report_packets(
        &self,
        space: SpaceId,
        moderator: PrincipalId,
        report: ReportDraft,
        key: rtk_types::RequestId,
        intent: [u8; 32],
    ) -> Result<crate::OutboxId> {
        self.run_changed(move |ctx| {
            let recipient = current(ctx, space)?.statement;
            let record = crate::space::load(ctx.tx, space)?;
            if recipient.principal != moderator
                || !record.policy.rights.contains_key(&moderator)
                || report.reason.len() > MAX_REASON
                || report.reported.is_empty()
                || report.packets().count() > MAX_REPORTED
                || report.packets().any(|packet| {
                    packet.source.space != space
                        || packet.recipient != recipient.device
                        || packet.expires <= ctx.now
                })
            {
                return Err(Outcome::PolicyDenied.into());
            }
            for packet in report.packets() {
                if preserved(ctx, packet.source)?.as_ref() != Some(packet) {
                    crate::dispatch::report_gate(ctx, packet.source)?.map_err(SdkError::Outcome)?;
                }
            }
            // The moderator's devices let go of the report when its recipient said they would, or
            // when the space lets anything go, where that is later.
            let floor = record.policy.envelope()?.retention.floor();
            let keep = recipient.retention.max(floor);
            let bundle = ReportBundle::seal(report, space, &recipient)?;
            crate::outbox::submit_idempotent(ctx, space, key, intent, |ctx| {
                let mut compose = crate::Compose::new(
                    space,
                    record.main_thread,
                    Payload::Report(rtk_codec::to_vec(&bundle)?),
                );
                compose.retention = rtk_types::RetentionClass::new(DurationMs::ZERO, Some(keep));
                compose.audience = rtk_proto::Audience::Principals([moderator].into());
                crate::outbox::queue(ctx, compose)
            })
        })
        .await
    }
    /// Only an explicitly preserved ciphertext survives the source's burn; it is bound to
    /// the previously declared moderator and cannot become an unledgered arbitrary export.
    pub async fn preserved_report(&self, source: MessageRef) -> Result<EncryptedReport> {
        self.run(move |ctx| preserved(ctx, source)?.ok_or(SdkError::Outcome(Outcome::NotFound)))
            .await
    }
    pub async fn open_report(&self, packet: EncryptedReport) -> Result<FrankedReport> {
        self.run(move |ctx| open(ctx, &packet)).await
    }
    /// The report messages this device received as the moderator, oldest first.
    pub async fn received_reports(&self, space: SpaceId) -> Result<Vec<HistoryEntry>> {
        let mut entries = self.history(space).await?;
        entries.retain(|entry| {
            entry.kind == rtk_types::Kind::Report
                && matches!(
                    entry.status,
                    crate::HistoryStatus::Validated | crate::HistoryStatus::HistoryOnly
                )
        });
        Ok(entries)
    }
    async fn report_bundle(&self, report: MessageRef) -> Result<(HistoryEntry, ReportBundle)> {
        let entry = self
            .history_entry(report)
            .await?
            .ok_or(SdkError::Outcome(Outcome::NotFound))?;
        let Payload::Report(bytes) = self.body(report).await?.payload else {
            return Err(Outcome::TargetMismatch.into());
        };
        let bundle: ReportBundle = rtk_codec::from_slice(&bytes)?;
        if bundle.packets().count() > MAX_REPORTED {
            return Err(Outcome::Malformed.into());
        }
        Ok((entry, bundle))
    }

    /// Offline read. Until BrokerClient::read_report checks an annotation, its item remains unverified.
    pub async fn read_report(&self, report: MessageRef) -> Result<ReceivedReport> {
        let (entry, bundle) = self.report_bundle(report).await?;
        self.run_changed(move |ctx| {
            let reason = bundle.reason(ctx, entry.message.space)?;
            let mut items = Vec::new();
            for (context, packet) in bundle
                .reported
                .iter()
                .map(|packet| (false, packet))
                .chain(bundle.context.iter().map(|packet| (true, packet)))
            {
                if packet.source.space != entry.message.space {
                    return Err(Outcome::TargetMismatch.into());
                }
                let verified = crate::receive::verdict(verify(ctx, packet))?;
                if let Ok(proved) = &verified
                    && !context
                {
                    crate::reputation::report_verified(ctx, packet.source, proved.sender_device)?;
                }
                items.push(ReportedMessage {
                    message: packet.source,
                    context,
                    verified,
                });
            }
            Ok(ReceivedReport {
                reason,
                entry,
                items,
            })
        })
        .await
    }
}

impl crate::BrokerClient {
    /// Explicit moderator read (§9.4). The sequencer learns the selected delivery metadata.
    /// Its signed MAC checks also serve passive and subsequent offline views.
    pub async fn read_report(&self, report: MessageRef) -> Result<ReceivedReport> {
        use rtk_broker::report_tag::{CHECK, Check, Query};
        let (_, bundle) = self.endpoint.report_bundle(report).await?;
        let queries = self
            .endpoint
            .run(move |ctx| {
                bundle.reason(ctx, report.space)?;
                let mut queries = Vec::new();
                for packet in bundle.packets() {
                    if packet.source.space != report.space {
                        return Err(Outcome::TargetMismatch.into());
                    }
                    let Ok((opened, _, digest, maker)) =
                        crate::receive::verdict(authenticated(ctx, packet))?
                    else {
                        continue;
                    };
                    if ctx.tx.exists(TAG_CHECK, &digest)? {
                        continue;
                    }
                    if former_server(ctx, packet.source, maker)? {
                        rtk_env::log::note!(
                            Info,
                            rtk_env::log::Step::Client,
                            "reported message was stamped by an earlier server; its signature stands in for the check",
                            space = report.space
                        );
                    } else {
                        queries.push((
                            digest,
                            Query {
                                header: opened.header().clone(),
                                annotation: opened.annotation().clone(),
                            },
                        ));
                    }
                }
                Ok(queries)
            })
            .await?;
        for (digest, query) in queries {
            let answer = self
                .domain_request(
                    rtk_proto::caps::SIGNATURE_BINDING
                        .parse()
                        .map_err(|_| SdkError::Invalid("capability"))?,
                    CHECK.into(),
                    query,
                )
                .await?;
            let check: Signed<Check> = rtk_codec::from_slice(&answer.body)?;
            self.endpoint
                .run(move |ctx| {
                    if check
                        .verify(&crate::sequencer::key(ctx, report.space)?)?
                        .annotation_digest
                        != digest
                    {
                        return Err(Outcome::TargetMismatch.into());
                    }
                    ctx.tx.put(TAG_CHECK, &digest, &check)
                })
                .await?;
        }
        self.endpoint.read_report(report).await
    }
}

pub struct ReportSystem {
    endpoint: Endpoint,
    plan: ReportPlan,
    recipient: Signed<ReportRecipient>,
    target: String,
}
impl ReportSystem {
    /// Who the report is sealed to.
    pub fn recipient(&self) -> &ReportRecipient {
        &self.recipient.statement
    }
}
impl ExternalSystem for ReportSystem {
    // Posting the packet as a request result would itself deliver it to the moderator.
    fn private(&self) -> bool {
        true
    }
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
            path: if self.plan.preserve {
                DisclosurePath::ReportPreserve
            } else {
                DisclosurePath::Report
            },
            recipient_class: RecipientClass::NamedSink,
            host_operated: self.recipient.statement.host_operated,
            expiry: Some(self.recipient.statement.expires),
        })
    }
    async fn call(&self, permit: &EffectPermit, op: &str, args: &[u8]) -> CallResult {
        let plan = self.plan.clone();
        let declared = self.recipient.clone();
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
                let record = crate::space::load(ctx.tx, plan.source.space)?;
                // Another moderator, or none, may have been declared since this was planned.
                let recipient = current(ctx, plan.source.space)?;
                if recipient != declared {
                    return Err(Outcome::PolicyDenied.into());
                }
                let recipient = &recipient.statement;
                let policy = ReportPolicy {
                    enabled: true,
                    moderator: Some(if recipient.host_operated {
                        ModeratorOperator::Host
                    } else {
                        ModeratorOperator::Independent
                    }),
                    label: record.policy.label,
                };
                let mut reportability = Reportability::new(plan.source, ctx.principal()?);
                let roster = crate::dispatch::roster(ctx.tx, ctx.now, &ctx.inner.trust)?;
                let intent = crate::effect::local_disclosure(ctx, &permit)?;
                if plan.preserve {
                    // `current` found the `report` right.
                    reportability.preserve(Ok(()), &policy, Some(&intent), &roster)?;
                } else {
                    reportability.authorize(&policy, Some(&intent), &roster)?;
                }
                let packet = if !plan.preserve
                    && let Some(packet) = preserved(ctx, plan.source)?
                {
                    packet
                } else {
                    // The source was checked against the record this endpoint holds when the system
                    // was made: a record that is gone now is a fault of its storage.
                    let held = crate::receive::held(ctx.tx, plan.source)?;
                    crate::dispatch::report_gate(ctx, plan.source)?.map_err(SdkError::Outcome)?;
                    if crate::burn::redacted(ctx.tx, plan.source)? {
                        return Err(Outcome::TargetBurned.into());
                    }
                    let key = crate::store::seq_key(plan.source.space, plan.source.seq);
                    let body = if held.has_content() {
                        crate::receive::held_body(ctx.tx, &held)?
                    } else {
                        // Quarantined honesty failures retain the authenticated opening.
                        let bytes = ctx
                            .tx
                            .get_secret(EVIDENCE, &key)?
                            .ok_or(SdkError::Outcome(Outcome::NotVisible))?;
                        crate::store::stored_body(&bytes)?
                    };
                    let opening = body.encode()?;
                    crate::receive::verify_held(&held, &body, &opening)?;
                    let report = FrankedReport::from_parts(
                        opening,
                        body.franking_key,
                        held.header,
                        held.annotation,
                    )?;
                    let expires = ctx
                        .now
                        .saturating_add(recipient.retention)
                        .min(recipient.expires);
                    let aad = rtk_codec::to_vec(&(plan.source, recipient.device, expires))?;
                    EncryptedReport {
                        source: plan.source,
                        recipient: recipient.device,
                        expires,
                        envelope: rtk_crypto::hpke_seal(
                            &recipient.key,
                            b"ratatoskr.report",
                            &aad,
                            &report.encode()?,
                        )?,
                    }
                };
                if plan.preserve {
                    ctx.tx.put(
                        PRESERVED,
                        &crate::store::seq_key(plan.source.space, plan.source.seq),
                        &(recipient, &packet),
                    )?;
                } else {
                    let mut key =
                        rtk_crypto::sha256(&rtk_codec::to_vec(&(&packet, recipient))?).to_vec();
                    key.extend_from_slice(&permit.ext_key.0);
                    ctx.tx.put(READY, &key, &())?;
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
