//! Persistent self monitoring and operator change alerts (PRD §3.8, §7.6–§7.7).
use crate::partner::OrgLog;
use crate::store::{Tx, kind};
use crate::{Endpoint, Result, SdkError};
use rtk_env::log::{Step, note};
use rtk_kt::{CheckpointNote, KtEntry, MonitorAlert, SignedOperatorStatement};
use rtk_types::{OrgId, Outcome, Timestamp};
use serde::{Deserialize, Serialize};

const STATUS: &[u8] = b"transparency-status";
const EXPECTED: &[u8] = b"expected-own-kt-entry";
pub(crate) const OPERATORS: &str = "monitored-operator";

/// The entry this endpoint's owner approved, or its own enrollment, with the custodian this
/// device itself certified: §7.6 alerts on a custodian key the principal's endpoints did not add.
fn expected_entry(ctx: &crate::endpoint::Ctx<'_>) -> Result<KtEntry> {
    let mut expected = match ctx.tx.get(kind::SINGLETON, EXPECTED)? {
        Some(expected) => expected,
        None => {
            let identity = ctx.identity()?;
            KtEntry {
                principal: ctx.principal()?,
                devices: vec![identity.certificate.statement],
                custodian_keys: Vec::new(),
                credentials: vec![identity.credential.statement.clone()],
                controller_set: identity.credential.statement.controller_set,
                attributes: Vec::new(),
            }
        }
    };
    crate::identity_kt::include_enrollment(ctx, expected.principal, &mut expected.attributes)?;
    // This device knows its own certificate, whichever key rotation it is on.
    let identity = ctx.identity()?;
    expected.credential_proof(
        identity.credential.signature,
        rtk_codec::to_vec(&identity.authority)?,
    );
    let own = identity.certificate.statement;
    if !expected.devices.contains(&own) {
        expected.devices.push(own);
    }
    if let Some(own) = crate::custodian_kt::own(ctx)? {
        crate::custodian_kt::publish(&mut expected, ctx.inner.device, Some(&own));
    }
    Ok(expected)
}

/// Make `expected` the baseline this principal's entry is watched against, and clear the alerts
/// it answers.
fn expect(ctx: &crate::endpoint::Ctx<'_>, expected: &KtEntry) -> Result<()> {
    if let Some(mut status) = ctx.tx.get::<TransparencyStatus>(kind::SINGLETON, STATUS)? {
        let mut accepted = Vec::new();
        for alert in &status.alerts {
            if let MonitorAlert::UnexpectedRecoveryKey { key, .. } = alert
                && crate::first_code::is_accepted(ctx, *key)?
            {
                accepted.push(*key);
            }
        }
        status.alerts.retain(|alert| match alert {
            MonitorAlert::UnexpectedDevice(device) => !expected.devices.contains(device),
            MonitorAlert::UnexpectedCustodianKey(key) => !expected.custodian_keys.contains(key),
            MonitorAlert::UnexpectedControllerSet {
                principal,
                controller_set,
            } => *principal != expected.principal || *controller_set != expected.controller_set,
            MonitorAlert::UnexpectedAttribute(attribute) => {
                !expected.attributes.contains(attribute)
            }
            MonitorAlert::UnexpectedRecoveryKey { key, .. } => !accepted.contains(key),
        });
        if status.state == MonitorState::Alert && status.alerts.is_empty() {
            let bound = ctx.bounds()?.kt_max_staleness();
            let fresh = crate::facts::marks(ctx.tx)?
                .kt_at
                .is_some_and(|at| at.is_fresh(ctx.now, bound));
            status.state = if fresh {
                MonitorState::Fresh
            } else {
                MonitorState::Stale
            };
        }
        ctx.tx.put(kind::SINGLETON, STATUS, &status)?;
    }
    ctx.tx.put(kind::SINGLETON, EXPECTED, expected)
}

/// Take exactly `alerts`, which a ceremony on `device` approved, into the expected entry. One that is
/// no longer raised leaves nothing to approve.
pub(crate) fn accept(
    ctx: &crate::endpoint::Ctx<'_>,
    alerts: &[MonitorAlert],
    device: rtk_types::DeviceId,
) -> Result<()> {
    let raised = raised(ctx.tx)?;
    if alerts.is_empty() || alerts.iter().any(|alert| !raised.contains(alert)) {
        return Err(Outcome::NotFound.into());
    }
    let mut expected = expected_entry(ctx)?;
    for alert in alerts {
        match alert.clone() {
            MonitorAlert::UnexpectedDevice(device) => expected.devices.push(device),
            MonitorAlert::UnexpectedCustodianKey(key) => expected.custodian_keys.push(key),
            MonitorAlert::UnexpectedControllerSet { controller_set, .. } => {
                expected.controller_set = controller_set;
            }
            MonitorAlert::UnexpectedAttribute(attribute) => expected.attributes.push(attribute),
            MonitorAlert::UnexpectedRecoveryKey { key, .. } => {
                crate::first_code::accept(ctx, key, device)?;
            }
        }
    }
    expect(ctx, &expected)
}

/// A device this one admitted in its own ceremony is one its principal added (§7.6).
pub(crate) fn expect_device(
    ctx: &crate::endpoint::Ctx<'_>,
    device: &rtk_proto::DeviceCertificate,
) -> Result<()> {
    let mut expected = expected_entry(ctx)?;
    expected.devices.push(device.clone());
    expect(ctx, &expected)
}

pub(crate) fn raised(tx: &Tx<'_>) -> Result<Vec<MonitorAlert>> {
    Ok(tx
        .get::<TransparencyStatus>(kind::SINGLETON, STATUS)?
        .map(|status| status.alerts)
        .unwrap_or_default())
}

/// Preserve the first report. Only an earlier, newly read counting occurrence
/// can promote an alert that previously did not count.
pub(crate) fn raise(ctx: &crate::endpoint::Ctx<'_>, alert: MonitorAlert) -> Result<()> {
    let mut status = status(ctx)?;
    if let MonitorAlert::UnexpectedRecoveryKey { key, counts, .. } = &alert
        && let Some(previous) = status.alerts.iter_mut().find(|held| {
            matches!(held, MonitorAlert::UnexpectedRecoveryKey { key: old, .. } if old == key)
        })
    {
        if !*counts || matches!(previous, MonitorAlert::UnexpectedRecoveryKey { counts: true, .. }) {
            return Ok(());
        }
        *previous = alert;
    } else {
        status.alerts.push(alert);
    }
    if status.state != MonitorState::Contradicted {
        status.state = MonitorState::Alert;
    }
    ctx.tx.put(kind::SINGLETON, STATUS, &status)
}

/// The name an alert is approved by.
pub fn alert_id(alert: &MonitorAlert) -> Result<String> {
    let digest = rtk_proto::tagged_digest("ratatoskr.kt-alert", alert)?;
    Ok(data_encoding::HEXLOWER.encode(&digest[..16]))
}

/// What an alert found in key transparency or the identity journal under this principal's name, for
/// its owner.
pub fn describe_alert(alert: &MonitorAlert) -> String {
    match alert {
        MonitorAlert::UnexpectedDevice(device) => format!(
            "device {} with key {}, issued at {} milliseconds since the epoch and admitted by {:?}",
            device.device,
            data_encoding::HEXLOWER.encode(&device.device_key.to_bytes()),
            device.issued_at.as_millis(),
            device.admitted_by,
        ),
        MonitorAlert::UnexpectedCustodianKey(key) => format!("custodian key {key:?}"),
        MonitorAlert::UnexpectedControllerSet {
            controller_set: None,
            ..
        } => "no controller set".into(),
        MonitorAlert::UnexpectedControllerSet {
            controller_set: Some(set),
            ..
        } => format!("controller set {set:?}"),
        MonitorAlert::UnexpectedAttribute(attribute) => format!("attribute {attribute:?}"),
        MonitorAlert::UnexpectedRecoveryKey {
            key,
            counts,
            recorded_at,
        } => {
            let key = data_encoding::HEXLOWER.encode(&key.to_bytes());
            let then = if *counts {
                format!(
                    "Nobody confirmed it on a device of yours yet, and the identity journal uses it. A separate authority must also have registered the same first code. After accepting it, run `rtk up` and check the recovery note. An admitted recovery takes effect after 72 hours. Find out first whether it is yours. It is if `rtkd device check-code --key {key}`, on a computer of your own where no agent runs, says that it is the code on your paper, or if you know that your first computer was put back from a copy older than the code.\nIf it is yours: 1. Link a device that your agents cannot reach with `rtk enroll --add-device`, unless you have one. 2. Accept the code with `rtk device accept-alerts`, and confirm it on that device. If you do not have it on paper, you cannot recover with it, and there is no other: if you then lose every device, your organization has to issue you a new identity.\nIf it is not yours, somebody else has had the key of your first computer. Do not accept the code. 1. Link a device of yours with `rtk enroll --add-device`. If that is refused because there is one that you never linked, somebody else decides for this identity, and step 2 does not help: go on with step 3. 2. Give your first computer a new key with `rtk device rotate`. 3. Object to every recovery that you did not begin: `rtk` then tells you how. 4. Ask whoever runs your organization to issue this identity anew"
                )
            } else {
                "It counts for nobody, because another code or a further device stood in the journal before it. If you did not make it, somebody else has the key of this identity's first device: remove that device with `rtk device revoke` on another one of yours, and link another one first if you have none".to_owned()
            };
            format!(
                "recovery code with the key {key}, recorded in the identity journal at {}, which the device that reports this did not make. {then}",
                recorded_at.rfc3339()
            )
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum MonitorState {
    Unchecked,
    Fresh,
    Stale,
    Alert,
    Contradicted,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransparencyStatus {
    pub state: MonitorState,
    pub at: Timestamp,
    pub alerts: Vec<MonitorAlert>,
    pub operator_changes: Vec<OperatorChange>,
    /// Both log signatures remain inspectable after selecting a witnessed branch.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub forks: Vec<LogFork>,
    /// Where the broker's log grew while this device was away, and the broker did not show what it
    /// said there.
    #[serde(default)]
    pub operator_gaps: Vec<OperatorGap>,
}

/// Entries of an operator's log, `from` through `to`, that the broker shows no statement for.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperatorGap {
    pub origin: String,
    pub from: u64,
    pub to: u64,
    pub observed_at: Timestamp,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogFork {
    pub left: CheckpointNote,
    pub right: CheckpointNote,
    pub selected: Option<rtk_kt::LogHead>,
}

impl LogFork {
    pub fn id(&self) -> Result<String> {
        let digest = rtk_proto::tagged_digest("ratatoskr.log-fork", &(&self.left, &self.right))?;
        Ok(data_encoding::HEXLOWER.encode(&digest[..16]))
    }

    pub fn description(&self) -> String {
        let head = self.left.head();
        let hex = &data_encoding::HEXLOWER;
        format!(
            "Key log {} signed conflicting roots {} and {} at size {}. Admissions wait for independent witnesses.",
            head.origin,
            hex.encode(&head.root),
            hex.encode(&self.right.head().root),
            head.size
        )
    }
}

const RESOLVED: &str = "witness-resolved-fork";
type Observation = (String, CheckpointNote, Vec<u8>);

/// A direct quorum must cover the fork position. Neither an earlier prefix
/// nor a log operator acting as its own witness may resolve a conflict.
/// The ordinary monitor separately checks continuity from the accepted pin.
fn resolve(
    ctx: &crate::endpoint::Ctx<'_>,
    log: &OrgLog,
    checkpoint: &CheckpointNote,
    direct: &[Observation],
    proofs: &[Vec<u8>],
) -> Result<bool> {
    let Some((left, right)) = log.conflict(ctx.tx)? else {
        return Ok(false);
    };
    let trust = &log.kt;
    let size = left.head().size;
    if trust.witnesses.is_member_operated() || checkpoint.head().size < size {
        return Ok(false);
    }
    let covers = |note: &CheckpointNote| {
        note.head() == checkpoint.head()
            || proofs.iter().any(|proof| {
                rtk_kt::verify_consistency(note.head(), checkpoint.head(), proof).is_ok()
            })
    };
    let (winner, other) = match (covers(&left), covers(&right)) {
        (true, false) => (&left, &right),
        (false, true) => (&right, &left),
        _ => return Ok(false),
    };
    // A second quorum on the other root is not cured by its signatures aging out.
    if rtk_kt::evaluate_freshness(
        other,
        None,
        &[],
        &trust.witnesses,
        ctx.now,
        rtk_types::DurationMs::from_millis(u64::MAX),
        &trust.origin,
        &trust.log_key,
    )?
    .require_fresh(ctx.now)
    .is_ok()
    {
        return Ok(false);
    }
    let votes: Vec<_> = direct
        .iter()
        .filter(|(_, note, _)| note.head().size >= size)
        .cloned()
        .collect();
    let observed = rtk_kt::evaluate_observed_freshness(
        checkpoint,
        None,
        &[],
        &trust.witnesses,
        Some(&votes),
        ctx.now,
        ctx.bounds()?.kt_max_staleness(),
        &trust.origin,
        &trust.log_key,
    )?;
    if observed.require_fresh(ctx.now).is_err() {
        return Ok(false);
    }
    let selected = Some(winner.head().clone());
    let key = rtk_proto::tagged_digest("ratatoskr.log-fork", &(&left, &right))?;
    ctx.tx.put(
        RESOLVED,
        &key,
        &LogFork {
            left,
            right,
            selected,
        },
    )?;
    ctx.tx
        .delete(kind::SINGLETON, &log.key(crate::partner::CONFLICT))?;
    rtk_env::log::note!(
        Debug,
        rtk_env::log::Step::Control,
        "independent witnesses selected one key log history for new admissions",
        size
    );
    Ok(true)
}

fn reported(
    ctx: &crate::endpoint::Ctx<'_>,
    mut status: TransparencyStatus,
) -> Result<TransparencyStatus> {
    for (_, (left, right)) in ctx
        .tx
        .scan::<(CheckpointNote, CheckpointNote)>(kind::SINGLETON, crate::partner::CONFLICT)?
    {
        status.forks.push(LogFork {
            left,
            right,
            selected: None,
        });
    }
    status.forks.extend(
        ctx.tx
            .scan::<LogFork>(RESOLVED, &[])?
            .into_iter()
            .map(|(_, fork)| fork),
    );
    Ok(status)
}

/// One verified transition seen by this monitor (§3.8). The checkpoint dates
/// inclusion, not when the operator began applying the declared policy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperatorChange {
    pub origin: String,
    pub log_index: u64,
    pub witnessed_by: Timestamp,
    pub observed_at: Timestamp,
    pub digest: [u8; 32],
    pub statement: rtk_kt::OperatorStatement,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OperatorObservation {
    pub statement: SignedOperatorStatement,
    pub inclusion: rtk_broker::OperatorInclusion,
    pub consistency: Vec<u8>,
    /// The entries between the statement this device saw last and this one.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub earlier: Vec<rtk_broker::OperatorEntry>,
    pub trust: rtk_kt::ReleaseTrust,
    /// The public URL displayed on the label, never a code/update URL.
    pub reference: String,
}

pub(crate) fn operator_effects(
    tx: &Tx<'_>,
) -> Result<rtk_labels::labels::OperatorStatementEffects> {
    let mut effects = rtk_labels::labels::OperatorStatementEffects::default();
    // A broker cannot raise assurance by deleting a previously declared adverse fact.
    if let Some(status) = tx.get::<TransparencyStatus>(kind::SINGLETON, STATUS)? {
        for event in status.operator_changes {
            merge_roles(&mut effects, &event.statement);
        }
    }
    effects.declares_plaintext_services.sort();
    effects.declares_plaintext_services.dedup();
    Ok(effects)
}

/// Keep the full advisory terms in the JSON status. In a space show only the
/// fields that changed after the baseline, in observation order.
pub(crate) fn operator_history(ctx: &crate::endpoint::Ctx<'_>) -> Result<Vec<String>> {
    let mut lines = Vec::new();
    let mut previous = serde_json::Value::Null;
    for event in status(ctx)?.operator_changes {
        let current = serde_json::to_value(event.statement).map_err(|_| Outcome::Malformed)?;
        let mut changed = current.clone();
        if let Some(fields) = changed.as_object_mut() {
            fields.retain(|name, value| previous.get(name) != Some(value));
        }
        lines.push(format!(
            "Verified operator statement in {} at index {}, witnessed by {} ms UTC, observed at {} ms UTC. Advisory terms{} {changed}",
            event.origin, event.log_index, event.witnessed_by.as_millis(), event.observed_at.as_millis(),
            if previous.is_null() { "" } else { " changed" },
        ));
        previous = current;
    }
    for gap in status(ctx)?.operator_gaps {
        lines.push(format!(
            "Entries {} to {} of {} were added while this device was away. The server shows no statement of its own there. Noticed at {} ms UTC.",
            gap.from, gap.to, gap.origin, gap.observed_at.as_millis(),
        ));
    }
    Ok(lines)
}

fn merge_roles(
    effects: &mut rtk_labels::labels::OperatorStatementEffects,
    statement: &rtk_kt::OperatorStatement,
) {
    for role in &statement.roles {
        use rtk_kt::OperatorRole;
        match role {
            OperatorRole::ReleaseSigner => effects.declares_release_signer = true,
            OperatorRole::EnrollmentService => effects.declares_enrollment_service = true,
            OperatorRole::Proxy
            | OperatorRole::Custodian
            | OperatorRole::Gateway
            | OperatorRole::Bridge
            | OperatorRole::OpaqueServer => effects
                .declares_plaintext_services
                .push(format!("{role:?}")),
            _ => {}
        }
    }
}

/// `log` signed two heads that cannot both be: the evidence stays, and the spaces with people it
/// names stop. Those are all of them where it is the own org's log (§7.7), and its status is
/// returned.
pub(crate) fn record_conflict(
    ctx: &mut crate::endpoint::Ctx<'_>,
    log: &OrgLog,
    left: CheckpointNote,
    right: CheckpointNote,
) -> Result<TransparencyStatus> {
    let evidence = log.key(crate::partner::CONFLICT);
    if !ctx.tx.exists(kind::SINGLETON, &evidence)? {
        ctx.tx.put(kind::SINGLETON, &evidence, &(left, right))?;
    }
    halt(ctx, log.partner())?;
    reported(ctx, status(ctx)?)
}

/// The fresh head a checkpoint of `log` shows, as the log's pinned witnesses signed it: it extends
/// what this endpoint knows of the log, by `consistency`. `None` when the log contradicts itself
/// with it, which is recorded.
pub(crate) fn judge_checkpoint(
    ctx: &mut crate::endpoint::Ctx<'_>,
    log: &OrgLog,
    checkpoint: &CheckpointNote,
    consistency: &[u8],
) -> Result<Option<rtk_kt::FreshHead>> {
    let known = crate::verification::known_kt_head(ctx.tx, log)?;
    let conflict = crate::verification::kt_conflict(ctx.tx, log, checkpoint, ctx.now)?;
    let freshness = match conflict {
        Some((left, right)) => rtk_kt::KtFreshness::Contradicted { left, right },
        None => rtk_kt::evaluate_from_held(
            checkpoint,
            known.as_ref(),
            consistency,
            &log.kt.witnesses,
            None,
            ctx.now,
            ctx.bounds()?.kt_max_staleness(),
            &log.kt.origin,
            &log.kt.log_key,
        )?,
    };
    if let rtk_kt::KtFreshness::Contradicted { left, right } = freshness {
        record_conflict(ctx, log, left, right)?;
        return Ok(None);
    }
    Ok(Some(freshness.require_fresh(ctx.now)?.clone()))
}

/// The log of `org` was found to have contradicted itself, and the evidence is kept already.
pub(crate) fn conflict_found(ctx: &mut crate::endpoint::Ctx<'_>, org: OrgId) -> Result<()> {
    let own = &ctx.inner.trust.org_roots;
    let partner = (!own.iter().any(|root| root.org() == org)).then_some(org);
    halt(ctx, partner)
}

fn halt(ctx: &mut crate::endpoint::Ctx<'_>, partner: Option<OrgId>) -> Result<()> {
    for space in crate::space::all(ctx.tx)? {
        let concerned = match &partner {
            Some(org) => crate::partner::orgs_in(ctx, space.space)?.contains(org),
            None => true,
        };
        if concerned {
            crate::space::contradict_with(ctx, space.space, "authenticated-kt-conflict")?;
        }
    }
    if partner.is_some() {
        return Ok(());
    }
    let mut status = ctx
        .tx
        .get::<TransparencyStatus>(kind::SINGLETON, STATUS)?
        .unwrap_or(TransparencyStatus {
            state: MonitorState::Contradicted,
            at: ctx.now,
            alerts: Vec::new(),
            operator_changes: Vec::new(),
            forks: Vec::new(),
            operator_gaps: Vec::new(),
        });
    status.state = MonitorState::Contradicted;
    status.at = ctx.now;
    ctx.tx.put(kind::SINGLETON, STATUS, &status)
}

/// A pinned checkpoint restores KT contact without claiming a full principal audit.
pub(crate) fn checkpoint_received(ctx: &crate::endpoint::Ctx<'_>) -> Result<()> {
    let mut current = status(ctx)?;
    if current.state == MonitorState::Stale {
        current.state = MonitorState::Unchecked;
        current.at = ctx.now;
        ctx.tx.put(kind::SINGLETON, STATUS, &current)?;
    }
    Ok(())
}

/// The direct monitor may have reached the deployment quorum but not
/// the subset named by this space. A peer's copy cannot make up the difference.
pub(crate) fn isolated(
    ctx: &crate::endpoint::Ctx<'_>,
    record: &crate::space::SpaceRecord,
) -> Result<bool> {
    let state = status(ctx)?.state;
    if matches!(state, MonitorState::Stale | MonitorState::Contradicted) {
        return Ok(true);
    }
    let marks = crate::facts::stored_marks(ctx.tx)?;
    if state == MonitorState::Alert && marks.kt_at.is_none() {
        return Ok(true);
    }
    if record.group.witness_keys.is_empty()
        || (state == MonitorState::Unchecked && marks.kt_witnesses == 0)
    {
        return Ok(false);
    }
    let kt = crate::label_state::space_kt(ctx, &record.policy, &record.group, &marks)?;
    Ok(!kt.fresh(ctx.now) || kt.independent_witnesses < kt.required_witnesses)
}

/// What the watch over the own org’s log last found.
fn status(ctx: &crate::endpoint::Ctx<'_>) -> Result<TransparencyStatus> {
    Ok(ctx
        .tx
        .get(kind::SINGLETON, STATUS)?
        .unwrap_or(TransparencyStatus {
            state: MonitorState::Unchecked,
            at: ctx.now,
            alerts: Vec::new(),
            operator_changes: Vec::new(),
            forks: Vec::new(),
            operator_gaps: Vec::new(),
        }))
}

/// When the log was last asked for a principal whose lookup did not show what was needed.
const ASKED: &str = "lookup-asked";
/// How long an answer that did not help is left before the log is asked again: what waits for it is
/// tried every few seconds.
const ASK_AGAIN: rtk_types::DurationMs = rtk_types::DurationMs::from_secs(15);
const ASK_AGAIN_FOR_OWN: rtk_types::DurationMs = rtk_types::DurationMs::from_secs(1);

/// When the log was last asked for a member only because it had grown. Kept apart from [`ASKED`]: it
/// holds up no question that somebody waits for.
const ASKED_ANEW: &str = "lookup-asked-anew";
/// When the broker of a log last refused a lookup because it had answered this address too many.
const LIMITED: &[u8] = b"lookup-limited";
/// How long after that it is asked nothing that can wait, so that what cannot is answered.
const GIVE_WAY: rtk_types::DurationMs = rtk_types::DurationMs::from_mins(5);

/// Whether the broker of `org`'s log refused a lookup a short time ago because there were too many.
fn gives_way(ctx: &crate::endpoint::Ctx<'_>, org: OrgId) -> Result<bool> {
    let log = crate::partner::log_of(ctx.tx, &ctx.inner.trust, org)?;
    let limited: Option<Timestamp> = ctx.tx.get(kind::SINGLETON, &log.key(LIMITED))?;
    Ok(limited.is_some_and(|at| ctx.now.saturating_since(at) < GIVE_WAY))
}

/// Whether to ask the log for `principal` now, noting that it is.
fn ask_again(ctx: &crate::endpoint::Ctx<'_>, principal: rtk_types::PrincipalId) -> Result<bool> {
    // This principal's own entry was published a moment ago, and everybody it writes to waits for it.
    let pause = match principal == ctx.principal()? {
        true => ASK_AGAIN_FOR_OWN,
        false => ASK_AGAIN,
    };
    let asked: Option<Timestamp> = ctx.tx.get(ASKED, principal.as_bytes())?;
    if asked.is_some_and(|at| ctx.now.saturating_since(at) < pause) {
        return Ok(false);
    }
    ctx.tx.put(ASKED, principal.as_bytes(), &ctx.now)?;
    Ok(true)
}

/// Where this endpoint reads key-transparency lookups: the broker's public KT surface through
/// the monitoring network the release channel or org provisioned (§7.6), never a broker response.
#[derive(Clone)]
pub struct KtSource {
    pub network: rtk_net::Network,
    /// The broker's `https` base URL, without a trailing `/`.
    pub broker: String,
}

const JOURNALS: &str = "broker-journal-report";

/// The last verified journal report of the broker with `key`.
pub(crate) fn journal_report(
    tx: &crate::store::Tx<'_>,
    key: &rtk_crypto::VerifyingKey,
) -> Result<Option<rtk_broker::JournalReport>> {
    tx.get(JOURNALS, &key.to_bytes())
}

impl Endpoint {
    /// Read the operator statement of this endpoint's broker over its public surface and record
    /// it (§3.8): whose the host is decides which services count as host-operated. Without the
    /// release log's inclusion proof it stays marked as unlogged.
    pub async fn refresh_operator_statement(
        &self,
        network: &rtk_net::Network,
        broker: &str,
    ) -> Result<()> {
        let bytes = fetch(
            network,
            &format!("{broker}/v1/operator-statement"),
            Vec::new(),
        )
        .await?;
        self.record_broker_operator_statement(rtk_codec::from_slice(&bytes)?, None, None)
            .await?;
        self.record_broker_origin(broker).await
    }

    /// Keep what this endpoint's broker says of its own journals now (§3.9, §19).
    pub async fn refresh_journal_report(
        &self,
        network: &rtk_net::Network,
        broker: &str,
    ) -> Result<()> {
        let bytes = fetch(network, &format!("{broker}/v1/journals"), Vec::new()).await?;
        self.record_journal_report(rtk_codec::from_slice(&bytes)?)
            .await
    }

    /// Keep a journal report of this endpoint's broker, unless a newer one is held.
    pub async fn record_journal_report(
        &self,
        signed: rtk_proto::Signed<rtk_broker::JournalReport>,
    ) -> Result<()> {
        self.run(move |ctx| {
            let key = ctx.inner.trust.broker;
            signed.verify(&key)?;
            // An older answer replayed by somebody in between never replaces a newer one.
            if journal_report(ctx.tx, &key)?.is_some_and(|held| held.at >= signed.statement.at) {
                return Ok(());
            }
            ctx.tx.put(JOURNALS, &key.to_bytes(), &signed.statement)?;
            rtk_env::log::note!(
                Debug,
                rtk_env::log::Step::Control,
                "accepted the pinned server's newer signed journal report",
                retention_reported = signed.statement.dedup_retention.is_some()
            );
            Ok(())
        })
        .await
    }

    /// What this endpoint's broker last said it refuses because its journals cannot be shown
    /// complete, and when it said so (§19). The answer to one refused message cannot tell that
    /// nothing will be taken until somebody at the server acts.
    pub async fn server_restriction(&self) -> Result<Option<String>> {
        use rtk_broker::ServingMode;
        self.run(|ctx| {
            let report = journal_report(ctx.tx, &ctx.inner.trust.broker)?;
            Ok(report.and_then(|report| {
                let what = match report.mode {
                    ServingMode::Serving => return None,
                    ServingMode::EvidenceGap => "The server cannot show that its record of work with outside effects is complete. Messages still pass. It starts no work with outside effects and takes no revocation, removal or change of rights. Work that may have happened is listed by `rtk reconcile` and is not run again.",
                    ServingMode::FailClosed => "The server cannot show that its record of removals, revocations and deletions is complete. You can read what it has. It takes no message, file, decision or work with outside effects, and serves no links. What you send waits on this device.",
                };
                Some(format!(
                    "{what} Only whoever runs the server can end this. Ask them, outside this server, whether it was restored from a backup. The server said so on {}.",
                    report.at.rfc3339()
                ))
            }))
        })
        .await
    }

    /// One bounded monitoring cycle. The driver owns scheduling; every witness connection
    /// goes directly through rtk-net, independently of the authenticated broker session.
    pub async fn refresh_transparency(
        &self,
        network: &rtk_net::Network,
        broker: &str,
        release: Option<(rtk_kt::ReleaseTrust, String)>,
    ) -> Result<TransparencyStatus> {
        self.refresh_transparency_with_channel(network, broker, release, None)
            .await
    }

    /// As in [`Self::refresh_transparency`], following changes recorded by the local installer.
    pub async fn refresh_transparency_with_channel(
        &self,
        network: &rtk_net::Network,
        broker: &str,
        release: Option<(rtk_kt::ReleaseTrust, String)>,
        channel: Option<rtk_kt::channel::MonitorChannel>,
    ) -> Result<TransparencyStatus> {
        // Its own failure boundary: a server without the report leaves the answer unknown.
        if let Err(error) = self.refresh_journal_report(network, broker).await {
            rtk_env::log::note!(
                Debug,
                rtk_env::log::Step::Control,
                "the server's journal report was not read",
                outcome = rtk_types::HasOutcome::outcome(&error)
            );
        }
        let result: Result<TransparencyStatus> = async {
            let (trust, expected, old) = self.monitoring_inputs().await?;
            let mut checkpoint = fetch_checkpoint(network, broker).await?;
            let mut consistency = match &old {
                Some(old) if old.head().size < checkpoint.head().size => {
                    fetch_consistency(network, broker, old.head()).await?
                }
                _ => Vec::new(),
            };
            let lookup = fetch_lookup(network, broker, expected.principal).await?;
            // The POST can see an append after the GET. Keep that exact proof and
            // follow it once. Replays and same-size conflicts go through the
            // ordinary monitor below, including its persistent fork handling.
            if lookup.head.size > checkpoint.head().size
                && old.as_ref().is_none_or(|known| {
                    known.head() == checkpoint.head() || known.head().size < checkpoint.head().size
                })
            {
                if checkpoint.head().origin != trust.origin
                    || lookup.head.origin != trust.origin
                    || lookup.identifier != rtk_kt::LookupIdentifier::Principal(expected.principal)
                {
                    return Err(Outcome::SignatureInvalid.into());
                }
                checkpoint.verify_log_signature(&trust.log_key)?;
                rtk_kt::verify_lookup(&lookup, trust.vrf)?;
                // The first proof may already end at the lookup head. Verify the
                // checkpoint against that head here and the stored head against
                // it in monitor_transparency_with_prefixes below.
                let extension = fetch_consistency(network, broker, checkpoint.head()).await?;
                rtk_kt::verify_consistency(checkpoint.head(), &lookup.head, &extension)
                    .map_err(|_| SdkError::Outcome(Outcome::PolicyInputStale))?;
                let newer = fetch_checkpoint(network, broker).await?;
                if newer.head() != &lookup.head {
                    return Err(Outcome::PolicyInputStale.into());
                }
                consistency = match &old {
                    None => Vec::new(),
                    Some(known) if known.head() == checkpoint.head() => extension,
                    Some(known) => fetch_consistency(network, broker, known.head()).await?,
                };
                checkpoint = newer;
            }
            let direct = observations(network, broker, &trust, &checkpoint).await;
            let conflict = self
                .run(|ctx| OrgLog::own(&ctx.inner.trust).conflict(ctx.tx))
                .await?;
            let proofs = fork_proofs(network, broker, conflict, &checkpoint).await;
            let status = self
                .monitor_with_fork_proofs(checkpoint, consistency, lookup, direct, proofs)
                .await?;
            Ok(status)
        }
        .await;
        if result.is_err() {
            self.monitoring_unavailable().await?;
        }
        let status = result?;
        let source = KtSource {
            network: network.clone(),
            broker: broker.to_owned(),
        };
        self.prove_waiting_heads(None, &source).await?;
        // Operator inclusion has its own failure boundary. A release-log outage cannot
        // erase a successful direct KT quorum (PRD §3.8 and §7.6).
        if let Some((trust, release_endpoint)) = release {
            let statement = fetch(
                network,
                &format!("{broker}/v1/operator-statement"),
                Vec::new(),
            )
            .await?;
            let inclusion = fetch(
                network,
                &format!("{broker}/v1/operator-statement/inclusion"),
                Vec::new(),
            )
            .await?;
            let statement = rtk_codec::from_slice(&statement)?;
            let inclusion: rtk_broker::OperatorInclusion = rtk_codec::from_slice(&inclusion)?;
            let previous = self
                .run(move |ctx| {
                    ctx.tx
                        .get::<OperatorObservation>(OPERATORS, &ctx.inner.trust.broker.to_bytes())
                })
                .await?;
            let seen = previous
                .as_ref()
                .filter(|previous| previous.trust.origin == inclusion.checkpoint.head().origin)
                .map(|previous| previous.inclusion.log_index);
            let earlier = match seen {
                Some(seen) => earlier_statements(network, broker, seen, inclusion.log_index).await,
                None => Vec::new(),
            };
            let consistency = match previous {
                Some(previous)
                    if previous.trust.origin == inclusion.checkpoint.head().origin
                        && previous.inclusion.checkpoint.head() != inclusion.checkpoint.head() =>
                {
                    fetch(
                        network,
                        &format!(
                            "{release_endpoint}/consistency?size={}&root={}",
                            previous.inclusion.checkpoint.head().size,
                            data_encoding::HEXLOWER
                                .encode(&previous.inclusion.checkpoint.head().root)
                        ),
                        Vec::new(),
                    )
                    .await?
                }
                _ => Vec::new(),
            };
            self.monitor_operator_with_channel(
                OperatorObservation {
                    statement,
                    inclusion,
                    consistency,
                    earlier,
                    trust,
                    reference: format!("{broker}/v1/operator-statement"),
                },
                channel,
            )
            .await?;
            return self.transparency_status().await;
        }
        Ok(status)
    }
    /// Read the log of the partner `org` from `source` as far as it has grown, and judge what waited
    /// for that. Its witnesses' signatures on the checkpoint are checked against the pinned ones.
    pub(crate) async fn refresh_partner_log(
        &self,
        org: rtk_types::OrgId,
        source: &KtSource,
    ) -> Result<()> {
        let (network, broker) = (&source.network, source.broker.as_str());
        let checkpoint = CheckpointNote::from_note(
            fetch(
                network,
                &format!("{broker}{KT_CHECKPOINT_PATH}"),
                Vec::new(),
            )
            .await?,
        )?;
        let pinned = self
            .run(move |ctx| {
                Ok(crate::partner::log_of(ctx.tx, &ctx.inner.trust, org)?
                    .kt
                    .log_key)
            })
            .await?;
        if checkpoint.verify_log_signature(&pinned).is_err()
            && let Some(news) = fetch_held(
                Reader::Monitor(network),
                &format!("{broker}{}", rtk_broker::KEY_CHANGES),
                Vec::new(),
            )
            .await?
        {
            self.follow_partner_keys(org, None, news).await?;
        }
        let (known, trust, conflict) = self
            .run(move |ctx| {
                let log = crate::partner::log_of(ctx.tx, &ctx.inner.trust, org)?;
                Ok((
                    crate::verification::known_kt_head(ctx.tx, &log)?,
                    log.kt.clone(),
                    log.conflict(ctx.tx)?,
                ))
            })
            .await?;
        let consistency = match known {
            Some(known) if known.head().size < checkpoint.head().size => {
                fetch_consistency(network, broker, known.head()).await?
            }
            _ => Vec::new(),
        };
        let direct = if conflict.is_some() {
            observations(network, broker, &trust, &checkpoint).await
        } else {
            Vec::new()
        };
        let proofs = fork_proofs(network, broker, conflict, &checkpoint).await;
        self.run_changed(move |ctx| {
            let log = crate::partner::log_of(ctx.tx, &ctx.inner.trust, org)?;
            if judge_checkpoint(ctx, &log, &checkpoint, &consistency)?.is_none() {
                return Ok(Err(Outcome::PolicyDenied));
            }
            if log.conflict(ctx.tx)?.is_some()
                && !resolve(ctx, &log, &checkpoint, &direct, &proofs)?
            {
                return Ok(Err(Outcome::PolicyDenied));
            }
            crate::verification::keep_verified(ctx.tx, &log, &checkpoint)?;
            crate::verification::judge_waiting(ctx)?;
            Ok(Ok(()))
        })
        .await?
        .map_err(SdkError::Outcome)?;
        self.prove_waiting_heads(Some(org), source).await
    }

    /// A peer may have compared at a head this device never read itself. It counts once the log
    /// proves it a prefix of the head it did read (PRD §7.7); a failure leaves it waiting.
    async fn prove_waiting_heads(
        &self,
        partner: Option<rtk_types::OrgId>,
        source: &KtSource,
    ) -> Result<()> {
        for head in self.unproved_kt_heads(partner).await? {
            let proved = match fetch_consistency(&source.network, &source.broker, &head).await {
                Ok(proof) => self.prove_kt_head(partner, head, proof).await.map(drop),
                Err(error) => Err(error),
            };
            if let Err(error) = proved {
                note!(
                    Warn,
                    Step::Discovery,
                    "a head of the log that a peer compared waits for its proof",
                    org = partner,
                    outcome = rtk_types::HasOutcome::outcome(&error)
                );
            }
        }
        Ok(())
    }

    /// Fetch `principal`'s current lookup from the broker together with the checkpoint it was
    /// answered at, and record it beside the principal's facts after the pinned log-signature,
    /// VRF, principal and fork checks `facts::record` makes (§7.6). A reader that needs a fresh
    /// view of a peer's key-transparency entry, such as the email bridge's relay-sealed key
    /// (§4.11, §17.6), calls this when the lookup it holds is stale or lacks what it needs.
    /// Freshness itself is judged by the reader, on the proof it reads.
    pub async fn refresh_principal_kt(
        &self,
        source: &KtSource,
        principal: rtk_types::PrincipalId,
    ) -> Result<()> {
        self.refresh_lookup(source, principal, TRIES, None).await
    }

    /// The same with at most `tries` questions.
    async fn refresh_lookup(
        &self,
        source: &KtSource,
        principal: rtk_types::PrincipalId,
        tries: usize,
        state: Option<&std::path::Path>,
    ) -> Result<()> {
        let source = self.log_source(source, principal).await?;
        let request = kt_lookup_request(principal)?;
        let fetcher;
        let reader = if let Some(state) = state {
            fetcher = crate::public_fetch::PublicFetcher::new(
                source.network.clone(),
                state.to_owned(),
                self.inner.clock.clone(),
            )?
            .held_to(self.security_bounds().await?);
            Reader::Public(&fetcher)
        } else {
            Reader::Monitor(&source.network)
        };
        let answer = look_up_within(reader, &source.broker, request, tries).await;
        if let Err(SdkError::LookupLimited(_)) = answer {
            self.run(move |ctx| {
                let log = crate::partner::log_of_principal(ctx.tx, &ctx.inner.trust, principal)?;
                ctx.tx.put(kind::SINGLETON, &log.key(LIMITED), &ctx.now)
            })
            .await?;
        }
        let proof = answer?.ok_or(SdkError::Outcome(Outcome::PolicyInputStale))?;
        let mut facts = self
            .run(move |ctx| crate::facts::load(ctx.tx, principal))
            .await?
            .ok_or(SdkError::Outcome(Outcome::NotFound))?;
        if facts.kt.contains(&proof) {
            return Ok(());
        }
        facts.kt.push(proof);
        self.record_principal(facts).await
    }
    /// Read this principal's own lookup again when it ages or lacks a device of its own. Whoever
    /// never met this principal believes its card by that lookup, and admits it only while the
    /// lookup is fresh (§4.3).
    pub async fn refresh_own_lookup(&self, source: &KtSource) -> Result<()> {
        let principal = self.run(|ctx| ctx.principal()).await?;
        self.refresh_aged_lookup(source, principal)
            .await
            .map(|_| ())
    }

    /// Read `principal`'s lookup again when it ages or lacks a device this endpoint knows of. `false`
    /// when what is held then is no word of the log's: it was asked too short a time ago to be asked
    /// again, or whoever answers for it still shows what it said before.
    pub(crate) async fn refresh_aged_lookup(
        &self,
        source: &KtSource,
        principal: rtk_types::PrincipalId,
    ) -> Result<bool> {
        let (current, due) = self
            .run(move |ctx| {
                let current = crate::facts::load(ctx.tx, principal)?
                    .ok_or(SdkError::Outcome(Outcome::NotFound))?
                    .log_current(ctx.tx, ctx.now, &ctx.inner.trust)?;
                Ok((current, !current && ask_again(ctx, principal)?))
            })
            .await?;
        if !due {
            return Ok(current);
        }
        self.refresh_principal_kt(source, principal).await?;
        self.run(move |ctx| {
            crate::facts::load(ctx.tx, principal)?.map_or(Ok(false), |facts| {
                facts.log_recent(ctx.tx, ctx.now, &ctx.inner.trust)
            })
        })
        .await
    }

    /// Read again what the log has to show before `newcomer` is admitted to `space`: a fresh
    /// lookup of it and of this principal, and one of every member whose held lookup lacks a device,
    /// because that joined it since, or is too old for an admission to rest on. One that cannot be
    /// read now is left as it is.
    pub(crate) async fn refresh_members(
        &self,
        source: &KtSource,
        space: rtk_types::SpaceId,
        newcomer: rtk_types::PrincipalId,
    ) -> Result<()> {
        let due = self
            .run(move |ctx| {
                let parties = [newcomer, ctx.principal()?];
                // A direct space that waits for its answer has no roster yet.
                let roster = match crate::space::find(ctx.tx, space)? {
                    Some(_) => crate::space::roster(ctx, space)?,
                    None => Vec::new(),
                };
                let members: std::collections::BTreeSet<_> = roster
                    .into_iter()
                    .map(|member| member.principal)
                    .chain(parties)
                    .collect();
                let mut due = Vec::new();
                for member in members {
                    let Some(facts) = crate::facts::load(ctx.tx, member)? else {
                        continue;
                    };
                    let (now, trust) = (ctx.now, &ctx.inner.trust);
                    let shown = if parties.contains(&member) {
                        facts.log_current(ctx.tx, now, trust)?
                    } else {
                        facts.log_recent(ctx.tx, now, trust)?
                            && facts.in_log(ctx.tx, None, now, trust)?
                    };
                    if !shown && ask_again(ctx, member)? {
                        due.push(member);
                    }
                }
                Ok(due)
            })
            .await?;
        self.refresh_all(source, due, TRIES, None).await;
        Ok(())
    }

    /// Read the lookups of those `principals` again whose held one is too old for an admission to rest
    /// on (§4.3 check (b)), and say how many still are.
    pub async fn refresh_old_lookups(
        &self,
        source: &KtSource,
        principals: Vec<rtk_types::PrincipalId>,
    ) -> Result<usize> {
        let old = |ctx: &crate::endpoint::Ctx<'_>, principals: &[rtk_types::PrincipalId]| {
            let mut old = Vec::new();
            for principal in principals {
                if let Some(facts) = crate::facts::load(ctx.tx, *principal)?
                    && !facts.log_recent(ctx.tx, ctx.now, &ctx.inner.trust)?
                {
                    old.push(*principal);
                }
            }
            Ok::<_, SdkError>(old)
        };
        let asked = principals.clone();
        let due = self
            .run(move |ctx| {
                let mut due = Vec::new();
                for principal in old(ctx, &asked)? {
                    if ask_again(ctx, principal)? {
                        due.push(principal);
                    }
                }
                Ok(due)
            })
            .await?;
        self.refresh_all(source, due, TRIES, None).await;
        self.run(move |ctx| Ok(old(ctx, &principals)?.len())).await
    }

    /// Keep what the log says of the members of `spaces` fresh, for somebody who names one of them
    /// ([`members_named`](Self::members_named)). A few lookups are read again at a time, those asked
    /// longest ago first whatever their space, so whoever repeats this spreads the questions. After
    /// those that age come those made before the log grew to where this endpoint has seen it: a name
    /// may have been given or taken away since. They give way to every other question to the log.
    pub async fn keep_member_lookups(
        &self,
        source: &KtSource,
        spaces: &[rtk_types::SpaceId],
    ) -> Result<()> {
        self.keep_member_lookups_with(source, spaces, None).await
    }

    /// As above, using the installation's public fetch settings when supplied.
    pub async fn keep_member_lookups_with(
        &self,
        source: &KtSource,
        spaces: &[rtk_types::SpaceId],
        state: Option<&std::path::Path>,
    ) -> Result<()> {
        const AT_A_TIME: usize = 8;
        /// How long a member whose lookup did not become fresh is left before it is asked again.
        const PAUSE: rtk_types::DurationMs = rtk_types::DurationMs::from_mins(1);
        /// How many questions are asked within [`PAUSE`] only because the log grew: a third of what a
        /// broker answers an address, which an endpoint on the same machine may share.
        const ASKED_ANEW_IN_ALL: usize = 20;
        for grown in [false, true] {
            let spaces = spaces.to_vec();
            let due = self
                .run(move |ctx| {
                    let now = ctx.now;
                    let recent = |at: &Timestamp| now.saturating_since(*at) < PAUSE;
                    let table = if grown { ASKED_ANEW } else { ASKED };
                    let mut room = AT_A_TIME;
                    if grown {
                        let asked = ctx.tx.scan::<Timestamp>(table, &[])?;
                        let asked = asked.iter().filter(|(_, at)| recent(at)).count();
                        room = room.min(ASKED_ANEW_IN_ALL.saturating_sub(asked));
                    }
                    let me = ctx.principal()?;
                    let mut members = std::collections::BTreeSet::new();
                    for space in spaces {
                        // This endpoint may not be in one of them yet. That holds up no other.
                        match crate::receive::verdict(crate::space::roster(ctx, space))? {
                            Ok(roster) => {
                                members.extend(roster.into_iter().map(|one| one.principal));
                            }
                            Err(outcome) => {
                                note!(
                                    Debug,
                                    Step::Discovery,
                                    "members' names not read again",
                                    space,
                                    outcome
                                );
                            }
                        }
                    }
                    // A contact may share no space. Use the same rate-limited KT
                    // reader only when their credential needs renewal.
                    if !grown {
                        for (_, facts) in ctx.tx.scan::<crate::PrincipalFacts>(kind::PEER, &[])? {
                            let held = &facts.credential.statement;
                            if rtk_identity::to_renew(held.issued_at, held.expiry, now) {
                                members.insert(facts.principal());
                            }
                        }
                    }
                    members.remove(&me);
                    let mut due = Vec::new();
                    for member in members {
                        let asked: Option<Timestamp> = ctx.tx.get(table, member.as_bytes())?;
                        if asked.as_ref().is_some_and(recent) {
                            continue;
                        }
                        let Some(facts) = crate::facts::load(ctx.tx, member)? else {
                            continue;
                        };
                        let trust = &ctx.inner.trust;
                        let judge = || {
                            let current = facts.log_current(ctx.tx, now, trust)?;
                            if !grown || !current {
                                return Ok(!grown && !current);
                            }
                            let org = facts.credential.statement.org;
                            Ok(!facts.log_seen(ctx.tx, trust)? && !gives_way(ctx, org)?)
                        };
                        // One that cannot be checked any more holds up no other.
                        let is_due = crate::receive::verdict(judge())?.unwrap_or_else(|outcome| {
                            note!(
                                Debug,
                                Step::Discovery,
                                "a member's lookup is not read again",
                                member,
                                outcome
                            );
                            false
                        });
                        if is_due {
                            due.push((asked, member));
                        }
                    }
                    due.sort_unstable();
                    due.truncate(room);
                    for (_, member) in &due {
                        ctx.tx.put(table, member.as_bytes(), &now)?;
                    }
                    Ok(due.into_iter().map(|(_, member)| member).collect())
                })
                .await?;
            // One that the log grew under is due again anyway.
            let tries = if grown { 1 } else { TRIES };
            self.refresh_all(source, due, tries, state).await;
        }
        Ok(())
    }

    /// Ask the log for each of `principals`. It answers for one at a time, so several are asked at
    /// once.
    async fn refresh_all(
        &self,
        source: &KtSource,
        principals: Vec<rtk_types::PrincipalId>,
        tries: usize,
        state: Option<&std::path::Path>,
    ) {
        use futures::{StreamExt, stream};
        stream::iter(principals)
            .for_each_concurrent(8, |principal| async move {
                if let Err(error) = self.refresh_lookup(source, principal, tries, state).await {
                    note!(
                        Debug,
                        Step::Discovery,
                        "lookup not refreshed",
                        principal,
                        outcome = rtk_types::HasOutcome::outcome(&error)
                    );
                }
            })
            .await;
    }

    /// The owner explicitly approves an expected self entry; remote observations never replace
    /// this baseline. A newly observed device or controller therefore remains an alert.
    pub async fn expect_kt_entry(&self, expected: KtEntry) -> Result<()> {
        self.run_changed(move |ctx| {
            if expected.principal != ctx.principal()? {
                return Err(Outcome::PolicyDenied.into());
            }
            expect(ctx, &expected)
        })
        .await
    }

    pub async fn monitoring_inputs(
        &self,
    ) -> Result<(crate::KtTrust, KtEntry, Option<CheckpointNote>)> {
        self.run(move |ctx| {
            let expected = expected_entry(ctx)?;
            Ok((
                ctx.inner.trust.kt.clone(),
                expected,
                crate::verification::known_kt_head(ctx.tx, &OrgLog::own(&ctx.inner.trust))?,
            ))
        })
        .await
    }

    /// An inaccessible witness path clears KT freshness immediately. Existing members retain
    /// messaging; admission and host-confidential decisions read these same stored marks.
    pub async fn monitoring_unavailable(&self) -> Result<()> {
        self.run_changed(move |ctx| {
            let mut marks = crate::facts::stored_marks(ctx.tx)?;
            marks.kt_at = None;
            marks.kt_witnesses = 0;
            marks.observed.clear();
            crate::facts::put_marks(ctx.tx, &marks)?;
            let mut status = status(ctx)?;
            if !matches!(
                status.state,
                MonitorState::Contradicted | MonitorState::Alert
            ) {
                status.state = MonitorState::Stale;
            }
            status.at = ctx.now;
            ctx.tx.put(kind::SINGLETON, STATUS, &status)
        })
        .await
    }

    pub async fn transparency_status(&self) -> Result<TransparencyStatus> {
        self.run(|ctx| reported(ctx, status(ctx)?)).await
    }

    /// Every direct observation must have an actual timely signature from its pinned witness.
    /// Same-size log-signed conflicts are preserved even before a quorum is reachable.
    pub async fn monitor_transparency(
        &self,
        checkpoint: CheckpointNote,
        consistency: Vec<u8>,
        lookup: rtk_kt::LookupResponse,
        direct: Vec<(String, CheckpointNote)>,
    ) -> Result<TransparencyStatus> {
        self.monitor_transparency_with_prefixes(
            checkpoint,
            consistency,
            lookup,
            direct
                .into_iter()
                .map(|(name, note)| (name, note, Vec::new()))
                .collect(),
        )
        .await
    }

    /// Prefix observations include the consistency proof from that witness's head to the
    /// broker's lookup head; the owning rtk-kt verifier checks every proof and signature.
    pub async fn monitor_transparency_with_prefixes(
        &self,
        checkpoint: CheckpointNote,
        consistency: Vec<u8>,
        lookup: rtk_kt::LookupResponse,
        direct: Vec<(String, CheckpointNote, Vec<u8>)>,
    ) -> Result<TransparencyStatus> {
        self.monitor_with_fork_proofs(checkpoint, consistency, lookup, direct, Vec::new())
            .await
    }

    async fn monitor_with_fork_proofs(
        &self,
        checkpoint: CheckpointNote,
        consistency: Vec<u8>,
        lookup: rtk_kt::LookupResponse,
        direct: Vec<Observation>,
        mut proofs: Vec<Vec<u8>>,
    ) -> Result<TransparencyStatus> {
        self.run_changed(move |ctx| {
            let log = OrgLog::own(&ctx.inner.trust);
            let trust = &log.kt;
            if checkpoint.head().origin != trust.origin {
                return Err(Outcome::SignatureInvalid.into());
            }
            checkpoint.verify_log_signature(&trust.log_key)?;
            let old = crate::verification::known_kt_head(ctx.tx, &log)?;
            if let Some((left, right)) =
                crate::verification::kt_conflict(ctx.tx, &log, &checkpoint, ctx.now)?
            {
                return Ok(Ok(record_conflict(ctx, &log, left, right)?));
            }
            let freshness = rtk_kt::evaluate_from_held(
                &checkpoint,
                old.as_ref(),
                &consistency,
                &trust.witnesses,
                Some(&direct),
                ctx.now,
                ctx.bounds()?.kt_max_staleness(),
                &trust.origin,
                &trust.log_key,
            )?;
            if let rtk_kt::KtFreshness::Contradicted { left, right } = &freshness {
                return Ok(Ok(record_conflict(ctx, &log, left.clone(), right.clone())?));
            }
            let fresh = match freshness.require_fresh(ctx.now) {
                Ok(fresh) => fresh,
                Err(_) => return Ok(Err(Outcome::PolicyInputStale)),
            };
            let expected = expected_entry(ctx)?;
            let alerts =
                rtk_kt::monitor_principal(&expected, &lookup, trust.vrf, &freshness, ctx.now)?;
            let mut status: TransparencyStatus =
                ctx.tx
                    .get(kind::SINGLETON, STATUS)?
                    .unwrap_or(TransparencyStatus {
                        state: MonitorState::Fresh,
                        at: ctx.now,
                        alerts: Vec::new(),
                        operator_changes: Vec::new(),
                        forks: Vec::new(),
                        operator_gaps: Vec::new(),
                    });
            for alert in alerts {
                if !status.alerts.contains(&alert) {
                    status.alerts.push(alert);
                }
            }
            proofs.push(consistency);
            let resumed = resolve(ctx, &log, &checkpoint, &direct, &proofs)?;
            if resumed || status.state != MonitorState::Contradicted {
                status.state = if status.alerts.is_empty() {
                    MonitorState::Fresh
                } else {
                    MonitorState::Alert
                };
            }
            status.at = ctx.now;
            let mut marks = crate::facts::stored_marks(ctx.tx)?;
            let anchor = fresh.cosigned_checkpoint().filter(|note| {
                old.as_ref()
                    .is_none_or(|old| note.head().size >= old.head().size)
            });
            if let Some(anchor) = anchor {
                marks.kt = Some(rtk_proto::KtTreeHead {
                    tree_size: anchor.head().size,
                    root_hash: anchor.head().root,
                });
                crate::verification::keep_verified(ctx.tx, &log, anchor)?;
            }
            marks.kt_at = Some(Timestamp::from_millis(
                fresh
                    .expires_at()
                    .as_millis()
                    .saturating_sub(ctx.bounds()?.kt_max_staleness().as_millis()),
            ));
            marks.kt_witnesses = fresh.counted() as u64;
            marks.observed = fresh.observations().to_vec();
            crate::facts::put_marks(ctx.tx, &marks)?;
            ctx.tx.put(kind::SINGLETON, STATUS, &status)?;
            crate::verification::witnessed(ctx.tx, marks.kt_witnesses)?;
            crate::verification::judge_waiting(ctx)?;
            crate::bundle::release_synchronized(ctx)?;
            Ok(Ok(reported(ctx, status)?))
        })
        .await?
        .map_err(SdkError::Outcome)
    }

    pub async fn monitor_operator(&self, observation: OperatorObservation) -> Result<()> {
        self.monitor_operator_with_channel(observation, None).await
    }

    /// The observation supplies the provisioned trust. Only the installation's own channel
    /// may move it, never a broker response or a replacement configuration by itself.
    pub async fn monitor_operator_with_channel(
        &self,
        mut observation: OperatorObservation,
        channel: Option<rtk_kt::channel::MonitorChannel>,
    ) -> Result<()> {
        self.run_changed(move |ctx| {
            let key = ctx.inner.trust.broker;
            let id = key.to_bytes();
            let old: Option<OperatorObservation> = ctx.tx.get(OPERATORS, &id)?;
            if let Some(channel) = channel {
                observation.trust =
                    channel.resolve(&observation.trust, old.as_ref().map(|o| &o.trust))?;
            } else if old.as_ref().is_some_and(|o| o.trust != observation.trust) {
                return Err(Outcome::PolicyDenied.into());
            }
            if observation.inclusion.origin != observation.trust.origin
                || old
                    .as_ref()
                    .is_some_and(|o| o.reference != observation.reference)
            {
                return Err(Outcome::PolicyDenied.into());
            }
            let trust = &observation.trust;
            trust.witnesses.validate()?;
            let freshness = rtk_kt::evaluate_freshness(
                &observation.inclusion.checkpoint,
                old.as_ref()
                    .filter(|o| o.trust.origin == trust.origin)
                    .map(|o| &o.inclusion.checkpoint),
                &observation.consistency,
                &trust.witnesses,
                ctx.now,
                trust.max_staleness,
                &trust.origin,
                &trust.log_key,
            )?;
            rtk_kt::verify_operator_statement(
                &observation.statement,
                &key,
                &freshness,
                observation.inclusion.log_index,
                &observation.inclusion.inclusion_proof,
                &trust.origin,
                ctx.now,
            )?;
            let inclusion = &observation.inclusion;
            // A newer head can still prove an obsolete leaf. A return to old
            // terms requires a new entry, not another proof of the original.
            if old.as_ref().is_some_and(|old| {
                old.trust.origin == trust.origin && inclusion.log_index < old.inclusion.log_index
            }) {
                return Err(Outcome::PolicyInputStale.into());
            }
            let missed = missed(&observation, old.as_ref(), &key)?;
            let statement = &observation.statement.statement;
            let mut last = old.as_ref().map(|old| &old.statement.statement);
            let mut said = Vec::new();
            for (index, next) in missed
                .statements
                .iter()
                .map(|(index, next)| (*index, *next))
                .chain([(inclusion.log_index, statement)])
            {
                if last != Some(next) {
                    said.push((index, next));
                }
                last = Some(next);
            }
            if !said.is_empty() || !missed.gaps.is_empty() {
                let mut status = status(ctx)?;
                // A conservative upper bound from the actual timely signatures on
                // this checkpoint. Never use the time of the last KT poll.
                let witnessed_by = trust
                    .witnesses
                    .witnesses
                    .iter()
                    .filter_map(|w| {
                        w.timely_signature(&inclusion.checkpoint, ctx.now, trust.max_staleness)
                    })
                    .filter_map(|line| rtk_kt::Cosignature::from_note_signature(line).ok())
                    .map(|sig| Timestamp::from_millis(sig.timestamp.saturating_mul(1000)))
                    .max()
                    .ok_or(Outcome::PolicyInputStale)?;
                for (log_index, statement) in said {
                    status.operator_changes.push(OperatorChange {
                        origin: trust.origin.clone(),
                        log_index,
                        witnessed_by,
                        observed_at: ctx.now,
                        digest: statement.digest()?,
                        statement: statement.clone(),
                    });
                }
                for (from, to) in missed.gaps {
                    status.operator_gaps.push(OperatorGap {
                        origin: trust.origin.clone(),
                        from,
                        to,
                        observed_at: ctx.now,
                    });
                }
                ctx.tx.put(kind::SINGLETON, STATUS, &status)?;
            }
            crate::operator_labels::remember_storage(ctx, &observation.statement.statement)?;
            // What was in between is in the status now.
            observation.earlier.clear();
            ctx.tx.put(OPERATORS, &id, &observation)
        })
        .await
    }
}

/// What the operator's log gained between two observations of it.
struct Missed<'a> {
    statements: Vec<(u64, &'a rtk_kt::OperatorStatement)>,
    /// Entries nobody explained, first and last.
    gaps: Vec<(u64, u64)>,
}

/// Go through the entries between `old` and `observation`, whose head was verified. An entry counts
/// only with its proof under that head and, as a statement, with the broker's signature.
fn missed<'a>(
    observation: &'a OperatorObservation,
    old: Option<&OperatorObservation>,
    key: &rtk_crypto::VerifyingKey,
) -> Result<Missed<'a>> {
    let mut found = Missed {
        statements: Vec::new(),
        gaps: Vec::new(),
    };
    let Some(old) = old.filter(|old| old.trust.origin == observation.trust.origin) else {
        return Ok(found);
    };
    let head = observation.inclusion.checkpoint.head();
    let mut next = old.inclusion.log_index + 1;
    for entry in &observation.earlier {
        let Some(signed) = &entry.statement else {
            continue;
        };
        if entry.log_index < next || entry.log_index >= observation.inclusion.log_index {
            continue;
        }
        signed.verify(key)?;
        if signed.statement.digest()?.as_slice() != entry.leaf {
            return Err(Outcome::SignatureInvalid.into());
        }
        rtk_kt::verify_inclusion(head, entry.log_index, &entry.leaf, &entry.inclusion_proof)?;
        if entry.log_index > next {
            found.gaps.push((next, entry.log_index - 1));
        }
        found.statements.push((entry.log_index, &signed.statement));
        next = entry.log_index + 1;
    }
    if next < observation.inclusion.log_index {
        found.gaps.push((next, observation.inclusion.log_index - 1));
    }
    Ok(found)
}

/// Read what the broker says of the entries after `seen` and before `now`. What it does not answer
/// is a gap, which is shown, and holds up nothing else.
async fn earlier_statements(
    network: &rtk_net::Network,
    broker: &str,
    seen: u64,
    now: u64,
) -> Vec<rtk_broker::OperatorEntry> {
    let mut entries: Vec<rtk_broker::OperatorEntry> = Vec::new();
    let mut after = seen;
    while after + 1 < now && entries.len() < rtk_broker::OperatorRelease::EARLIER {
        let url = format!("{broker}/v1/operator-statement/earlier?after={after}");
        let page = match fetch(network, &url, Vec::new()).await {
            Ok(bytes) => {
                rtk_codec::from_slice::<Vec<rtk_broker::OperatorEntry>>(&bytes).unwrap_or_default()
            }
            Err(error) => {
                note!(
                    Warn,
                    Step::Discovery,
                    "the operator's earlier statements are not served",
                    after,
                    outcome = rtk_types::HasOutcome::outcome(&error)
                );
                Vec::new()
            }
        };
        match page.last() {
            Some(last) if last.log_index > after => after = last.log_index,
            _ => break,
        }
        entries.extend(page);
    }
    entries
}

/// `principal`'s current lookup with the checkpoint it was answered at, neither verified yet.
pub(crate) async fn fetch_proof(
    network: &rtk_net::Network,
    broker: &str,
    principal: rtk_types::PrincipalId,
) -> Result<crate::KtProof> {
    fetch_proof_of(network, broker, kt_lookup_request(principal)?).await
}

/// The answer to the lookup `request` with the checkpoint it was answered at, neither verified yet.
pub(crate) async fn fetch_proof_of(
    network: &rtk_net::Network,
    broker: &str,
    request: Vec<u8>,
) -> Result<crate::KtProof> {
    look_up(network, broker, request)
        .await?
        .ok_or(SdkError::Outcome(Outcome::PolicyInputStale))
}

/// The same, or `None` where the log says that it holds nothing under what was asked for.
pub(crate) async fn look_up(
    network: &rtk_net::Network,
    broker: &str,
    request: Vec<u8>,
) -> Result<Option<crate::KtProof>> {
    look_up_within(Reader::Monitor(network), broker, request, TRIES).await
}

/// How often the log is asked at most for one lookup: it can grow between the two reads, and the pair
/// is retried once before giving up.
const TRIES: usize = 2;

#[derive(Clone, Copy)]
enum Reader<'a> {
    Monitor(&'a rtk_net::Network),
    Public(&'a crate::public_fetch::PublicFetcher),
}

pub(crate) async fn public_lookup(
    fetcher: &crate::public_fetch::PublicFetcher,
    broker: &str,
    request: Vec<u8>,
) -> Result<Option<crate::KtProof>> {
    look_up_within(Reader::Public(fetcher), broker, request, TRIES).await
}

async fn look_up_within(
    network: Reader<'_>,
    broker: &str,
    request: Vec<u8>,
    tries: usize,
) -> Result<Option<crate::KtProof>> {
    for _ in 0..tries {
        let url = format!("{broker}{KT_LOOKUP_PATH}");
        let Some(lookup) = fetch_held(network, &url, request.clone()).await? else {
            return Ok(None);
        };
        let checkpoint = fetch_held(
            network,
            &format!("{broker}{KT_CHECKPOINT_PATH}"),
            Vec::new(),
        )
        .await?
        .ok_or(SdkError::Outcome(Outcome::PolicyInputStale))?;
        if let Some(proof) = kt_lookup_proof(&lookup, checkpoint)? {
            return Ok(Some(proof));
        }
    }
    Err(Outcome::PolicyInputStale.into())
}

/// Where a broker answers a KT lookup, a `POST` of [`kt_lookup_request`], and where its log's
/// checkpoint is. Both are public reads, so they can go through an oblivious relay (§5).
pub const KT_LOOKUP_PATH: &str = "/v1/kt/lookup";
pub const KT_CHECKPOINT_PATH: &str = "/v1/kt/checkpoint";

/// The body that asks for exactly `principal`'s entry.
pub fn kt_lookup_request(principal: rtk_types::PrincipalId) -> Result<Vec<u8>> {
    Ok(rtk_codec::to_vec(&rtk_kt::LookupIdentifier::Principal(
        principal,
    ))?)
}

/// A lookup with the checkpoint it was answered at, neither verified yet; `None` when the log
/// grew between the two reads.
pub fn kt_lookup_proof(lookup: &[u8], checkpoint: Vec<u8>) -> Result<Option<crate::KtProof>> {
    let lookup: rtk_kt::LookupResponse = decode_lookup(lookup)?;
    let checkpoint = CheckpointNote::from_note(checkpoint)?;
    Ok((checkpoint.head() == &lookup.head).then_some(crate::KtProof { checkpoint, lookup }))
}

fn decode_lookup(bytes: &[u8]) -> Result<rtk_kt::LookupResponse> {
    Ok(rtk_codec::from_slice_with_limits(
        bytes,
        rtk_codec::Limits {
            max_size: rtk_proto::MAX_FRAME_LEN,
            max_depth: 32,
            max_seq_len: 65536,
        },
    )?)
}

/// The proof that the log's present head extends `from`.
async fn observations(
    network: &rtk_net::Network,
    broker: &str,
    trust: &crate::KtTrust,
    checkpoint: &CheckpointNote,
) -> Vec<Observation> {
    let hash = data_encoding::HEXLOWER.encode(&rtk_crypto::sha256(trust.origin.as_bytes()));
    use futures::{StreamExt, stream};
    // A member-operated log has no witness to reach: its broker dated the checkpoint.
    let witnesses = match trust.witnesses.is_member_operated() {
        true => &[],
        false => trust.witnesses.witnesses.as_slice(),
    };
    let mut direct: Vec<_> = stream::iter(witnesses.iter().cloned())
        .map(|witness| {
            let network = network.clone();
            let hash = hash.clone();

            async move {
                let bytes = fetch(
                    &network,
                    &format!(
                        "{}/{hash}/checkpoint",
                        witness.cosigning_endpoint.trim_end_matches('/')
                    ),
                    Vec::new(),
                )
                .await
                .ok()?;
                let observed = CheckpointNote::from_note(bytes).ok()?;
                let proof = if observed.head() == checkpoint.head() {
                    Vec::new()
                } else {
                    fetch_consistency(&network, broker, observed.head())
                        .await
                        .ok()?
                };
                Some((witness.name, observed, proof))
            }
        })
        .buffer_unordered(8)
        .filter_map(std::future::ready)
        .collect()
        .await;
    if trust.witnesses.is_member_operated() {
        direct.extend(
            trust
                .witnesses
                .witnesses
                .iter()
                .map(|host| (host.name.clone(), checkpoint.clone(), Vec::new())),
        );
    }

    direct
}

async fn fork_proofs(
    network: &rtk_net::Network,
    broker: &str,
    conflict: Option<(CheckpointNote, CheckpointNote)>,
    checkpoint: &CheckpointNote,
) -> Vec<Vec<u8>> {
    let mut proofs = Vec::new();
    if let Some((left, right)) = conflict {
        for note in [left, right] {
            if note.head().size < checkpoint.head().size
                && let Ok(proof) = fetch_consistency(network, broker, note.head()).await
            {
                proofs.push(proof);
            }
        }
    }
    proofs
}

async fn fetch_consistency(
    network: &rtk_net::Network,
    broker: &str,
    from: &rtk_kt::LogHead,
) -> Result<Vec<u8>> {
    let root = data_encoding::HEXLOWER.encode(&from.root);
    let url = format!("{broker}/v1/kt/consistency?size={}&root={root}", from.size);
    fetch(network, &url, Vec::new()).await
}

async fn fetch_checkpoint(network: &rtk_net::Network, broker: &str) -> Result<CheckpointNote> {
    let bytes = fetch(
        network,
        &format!("{broker}{KT_CHECKPOINT_PATH}"),
        Vec::new(),
    )
    .await?;
    Ok(CheckpointNote::from_note(bytes)?)
}

async fn fetch_lookup(
    network: &rtk_net::Network,
    broker: &str,
    principal: rtk_types::PrincipalId,
) -> Result<rtk_kt::LookupResponse> {
    let url = format!("{broker}{KT_LOOKUP_PATH}");
    decode_lookup(&fetch(network, &url, kt_lookup_request(principal)?).await?)
}

pub(crate) fn check_lookup_limit(response: &rtk_net::HttpResponse) -> Result<()> {
    if response.status == http::StatusCode::TOO_MANY_REQUESTS {
        let reason = match response.body.as_slice() {
            rtk_net::fetch::KT_RELAY_LIMIT => {
                "The declared relay has reached its shared KT lookup limit."
            }
            rtk_net::fetch::KT_ADDRESS_LIMIT => {
                "The source address has reached its KT lookup limit."
            }
            _ => "The KT lookup rate limit was reached.",
        };
        return Err(SdkError::LookupLimited(reason));
    }
    Ok(())
}

async fn fetch(network: &rtk_net::Network, url: &str, body: Vec<u8>) -> Result<Vec<u8>> {
    fetch_held(Reader::Monitor(network), url, body)
        .await?
        .ok_or(SdkError::Outcome(Outcome::PolicyInputStale))
}

/// What `url` answers, or `None` where it has nothing.
async fn fetch_held(network: Reader<'_>, url: &str, body: Vec<u8>) -> Result<Option<Vec<u8>>> {
    let destination = rtk_net::Destination::parse(url)?;
    if destination.protocol() != rtk_net::Protocol::Https {
        return Err(Outcome::PolicyDenied.into());
    }
    let request = rtk_net::HttpRequest::new(
        if body.is_empty() {
            http::Method::GET
        } else {
            http::Method::POST
        },
        destination,
        zeroize::Zeroizing::new(body),
    );
    let limits = rtk_net::Limits {
        response_bytes: rtk_proto::MAX_FRAME_LEN,
        ..Default::default()
    };
    let response = match network {
        Reader::Monitor(network) => {
            let response = network
                .send(request, limits, rtk_net::SendProgress::default())
                .await?;
            if url.ends_with(KT_LOOKUP_PATH) {
                check_lookup_limit(&response)?;
            }
            response
        }
        Reader::Public(fetcher) => {
            fetcher
                .send(request, limits, |notice| {
                    use std::io::Write;
                    writeln!(std::io::stderr(), "{}", notice.text()).map_err(|_| {
                        rtk_net::Error::new(rtk_net::ErrorKind::DirectFetchDisclosureRequired)
                    })?;
                    Ok(notice.displayed())
                })
                .await?
                .response
        }
    };
    match response.status {
        http::StatusCode::OK => Ok(Some(response.body.to_vec())),
        http::StatusCode::NOT_FOUND => Ok(None),
        _ => Err(Outcome::PolicyInputStale.into()),
    }
}
