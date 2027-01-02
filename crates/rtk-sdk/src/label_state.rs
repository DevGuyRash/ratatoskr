//! Persisted inputs, immutable history, and two inventories for PRD §3.4–3.5 and §7.5.
//! Admission facts are captured when an authenticated MLS Add commits; policy changes and
//! declaration refreshes never reconstruct or clear them. All writes share the MLS transaction.
use crate::{
    Endpoint, Result, SdkError,
    endpoint::{Ctx, with_mls_read},
    space::{self, SpacePolicy, SpaceRecord},
    store::Tx,
};
use rtk_labels::{
    LabelHistory,
    inventory::{
        AdmissionProvenance, CryptographicMembershipInventory, Member, PlaintextInventory,
    },
    labels::{AdmissionPolicy, LabelInputs, Position},
};
use rtk_proto::{DeviceCertificate, EvidenceEvent, Signed};
use rtk_types::{CustodianClass, DeviceId, HasOutcome, Outcome, Seq, SpaceId};
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub(crate) const MISSING_ADMISSION: &str = "admission provenance unavailable";
const ADMISSION: &str = "label-admission";
pub(crate) const MEMBER_HOST_PARTIES: &str = "label-member-host-parties";
/// Prior label ranges and admission facts authenticated by an inviting device's signature.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LabelStateSnapshot {
    pub history: LabelHistory,
    pub admissions: BTreeMap<DeviceId, AdmissionProvenance>,
    /// Inviter-declared observations by member; only fresh sequenced declarations replace them.
    pub host_parties: BTreeMap<DeviceId, BTreeSet<rtk_types::OperatingParty>>,
    pub declarations: Vec<(Seq, Signed<rtk_labels::inventory::EgressDeclaration>)>,
    pub paths: Vec<crate::StandingPath>,
    pub registrations: Vec<crate::ExportRegistration>,
    /// Independently authenticated broker statements, separate from member assertions.
    pub operator_statements: Vec<rtk_kt::SignedOperatorStatement>,
}
#[derive(Clone, Debug, Serialize)]
pub struct SpaceInventories {
    /// Public origins receiving click metadata through declared short links.
    pub shorteners: BTreeMap<rtk_types::LinkId, String>,
    pub current: rtk_labels::LabelDecision,
    pub operator_statements: Vec<String>,
    pub declarations: Vec<(Seq, Signed<rtk_labels::inventory::EgressDeclaration>)>,
    pub egress_changes: Vec<crate::EgressGrowth>,
    pub roster: CryptographicMembershipInventory,
    pub plaintext: PlaintextInventory,
    pub history: LabelHistory,
    pub exported: rtk_labels::ledger::ExportedObjects,
    pub ping_responses: Vec<(rtk_types::RegistrationId, rtk_types::Timestamp)>,
    pub combinations: rtk_labels::CombinationReport,
}

/// Disposable PRD §3.5 evaluation inputs. Evidence writes invalidate this transactionally;
/// the time interval ends at the next freshness, posture or standing-path transition.
#[derive(Serialize, Deserialize)]
struct CachedInputs {
    generation: rtk_types::Generation,
    epoch: u64,
    from: rtk_types::Timestamp,
    until: Option<rtk_types::Timestamp>,
    input: LabelInputs,
    facts: rtk_labels::ConfigFacts,
}

fn cached_inputs(
    ctx: &Ctx<'_>,
    record: &SpaceRecord,
    members: &[DeviceCertificate],
    epoch: u64,
) -> Result<CachedInputs> {
    if let Some(mut cached) = ctx
        .tx
        .get::<CachedInputs>(crate::store::LABEL_INPUT_CACHE, record.space.as_bytes())?
        && cached.generation == record.policy.generation
        && cached.epoch == epoch
        && cached.from <= ctx.now
        && cached.until.is_none_or(|until| ctx.now < until)
    {
        crate::runtime_facts::refresh(ctx, record.space, &mut cached.facts)?;
        return Ok(cached);
    }
    crate::store::worked(crate::store::Work::Assessed);
    let Assessment {
        declarations,
        input,
        facts,
        ..
    } = assess(
        ctx,
        record.space,
        &record.policy,
        &record.group,
        members,
        epoch,
    )?;
    let mut from = rtk_types::Timestamp::UNIX_EPOCH;
    let mut until = None;
    let mut boundary = |at: rtk_types::Timestamp| {
        if at <= ctx.now {
            from = from.max(at);
        } else {
            until = Some(until.map_or(at, |old: rtk_types::Timestamp| old.min(at)));
        }
    };
    // Inclusive age bounds become stale one millisecond after their deadlines. Include
    // lower boundaries too: a clock correction must not reuse evidence from the future.
    let tick = rtk_types::DurationMs::from_millis(1);
    if let Some(at) = input.kt.head_at {
        boundary(at);
        boundary(
            at.saturating_add(input.kt.max_staleness)
                .saturating_add(tick),
        );
    }
    for declaration in &declarations {
        let d = declaration.declaration();
        boundary(d.issued_at);
        boundary(
            d.issued_at
                .saturating_add(d.refresh_interval)
                .saturating_add(tick),
        );
    }
    for member in members {
        if let Some(posture) = crate::posture::held(ctx.tx, (member.principal, member.device))? {
            boundary(posture.statement.at);
            boundary(posture.statement.expires);
        }
    }
    for (_, path) in ctx
        .tx
        .scan::<crate::StandingPath>("standing-plaintext-path", record.space.as_bytes())?
    {
        boundary(path.expires);
    }
    for link in record.policy.live_join_links(ctx.now) {
        boundary(link.expiry);
    }
    let cached = CachedInputs {
        generation: record.policy.generation,
        epoch,
        from,
        until,
        input,
        facts,
    };
    ctx.tx.put(
        crate::store::LABEL_INPUT_CACHE,
        record.space.as_bytes(),
        &cached,
    )?;
    Ok(cached)
}
// §20 is local to this endpoint. Remember conditions we actually had under
// this policy, even if no new content arrived while the label was displayed.
// A sealed, unwitnessed installation can operate without ever earning them.
#[derive(Default, Serialize, Deserialize, PartialEq)]
struct Protection {
    witnessed: bool,
    confidential: bool,
}
fn observe(
    ctx: &Ctx<'_>,
    space: SpaceId,
    generation: rtk_types::Generation,
    input: &LabelInputs,
    decision: &rtk_labels::LabelDecision,
) -> Result<bool> {
    const KEY: &str = "label-protection";
    let previous = ctx
        .tx
        .get::<(rtk_types::Generation, Protection)>(KEY, space.as_bytes())?
        .filter(|(held, _)| *held == generation)
        .map(|(_, p)| p)
        .unwrap_or_default();
    let witnessed = input.kt.independent_witnesses >= input.kt.required_witnesses;
    let confidential =
        decision.presentable_label() == Some(rtk_types::ConfidentialityLabel::HostConfidential);
    let best = Protection {
        witnessed: previous.witnessed || witnessed,
        confidential: previous.confidential || confidential,
    };
    if ctx.preview.is_none() && best != previous {
        ctx.tx.put(KEY, space.as_bytes(), &(generation, &best))?;
    }
    Ok(!input.kt.fresh(ctx.now)
        || (!input.broker_readable
            && ((previous.witnessed && !witnessed)
                || (previous.confidential && !confidential)
                || input.operator.declares_enrollment_service
                || input.operator.declares_release_signer
                || !input.operator.declares_plaintext_services.is_empty())))
}

pub(crate) fn lost_protection(ctx: &mut Ctx<'_>, record: &SpaceRecord) -> Result<bool> {
    Ok(live(ctx, record)?.1)
}

pub(crate) fn live_label(
    ctx: &mut Ctx<'_>,
    record: &SpaceRecord,
) -> Result<rtk_types::ConfidentialityLabel> {
    Ok(live(ctx, record)?.0)
}

fn live(
    ctx: &mut Ctx<'_>,
    record: &SpaceRecord,
) -> Result<(rtk_types::ConfidentialityLabel, bool)> {
    let snapshot = with_mls_read(ctx, |p, v| {
        Ok(rtk_mls::Group::from_space(record.space).info(p, v)?)
    })?;
    let cached = cached_inputs(ctx, record, &snapshot.members, snapshot.epoch)?;
    let mut decision = current_decision(
        ctx,
        &cached.input,
        &cached.facts,
        &history(ctx.tx, record.space)?,
        snapshot.epoch,
    );
    if let Some((best, _)) = space::bridged_label(&record.group.membership) {
        decision.label = decision.label.max(best);
    }
    let lost = observe(
        ctx,
        record.space,
        record.policy.generation,
        &cached.input,
        &decision,
    )?;
    Ok((decision.label, lost))
}

/// What the label of a space is computed from (§3.5), read once for the label and for every answer
/// that rests on it.
pub(crate) struct Assessment {
    pub declarations: Vec<rtk_labels::inventory::SequencedDeclaration>,
    pub input: LabelInputs,
    pub inventory: rtk_labels::PlaintextInventory,
    pub facts: rtk_labels::ConfigFacts,
}

pub(crate) fn assess(
    ctx: &Ctx<'_>,
    space: SpaceId,
    policy: &SpacePolicy,
    group: &rtk_mls::GroupPolicy,
    members: &[DeviceCertificate],
    epoch: u64,
) -> Result<Assessment> {
    let declarations = crate::egress::declarations(ctx, space)?;
    let input = inputs(ctx, space, policy, group, members, epoch, &declarations)?;
    let generations = input
        .roster
        .iter()
        .map(|m| {
            (
                (m.certificate.principal, m.certificate.device),
                policy.generation,
            )
        })
        .collect();
    let inventory = rtk_labels::inventory::plaintext_inventory(
        space,
        &input.roster,
        &declarations,
        &generations,
        ctx.now,
    );
    let facts = crate::runtime_facts::facts(
        ctx,
        space,
        &declarations,
        policy,
        &group.history,
        &input,
        &inventory,
    )?;
    Ok(Assessment {
        declarations,
        input,
        inventory,
        facts,
    })
}

pub(crate) fn current_decision(
    ctx: &Ctx<'_>,
    input: &LabelInputs,
    facts: &rtk_labels::ConfigFacts,
    history: &LabelHistory,
    epoch: u64,
) -> rtk_labels::LabelDecision {
    let mut decision = rtk_labels::labels::evaluate(input, ctx.now);
    rtk_labels::combinations::apply_reductions(&mut decision, facts);
    history.qualify_current(input, rtk_labels::Epoch(epoch), &mut decision);
    decision
}

fn refused(error: rtk_labels::Error) -> SdkError {
    error.outcome().into()
}
fn admission_key(space: SpaceId, device: DeviceId) -> Vec<u8> {
    [space.as_bytes().as_slice(), device.as_bytes()].concat()
}
pub(crate) fn record_admission(
    ctx: &Ctx<'_>,
    record: &SpaceRecord,
    certificate: &DeviceCertificate,
    epoch: u64,
    path: &str,
) -> Result<()> {
    let value = provenance(ctx, record.space, &record.policy, certificate, epoch, path)?;
    // A re-admission after removal starts a new provenance at the new epoch. Existing leaves
    // keep their original provenance even if policy or a join link has since changed.
    ctx.tx.put(
        ADMISSION,
        &crate::chain::member_key(
            ctx.tx,
            record.space,
            certificate.principal,
            certificate.device,
        )?,
        &value,
    )
}
/// How a device came in (§3.5, input 2). `policy` is the one its Add left, which names the join
/// link a guest came by. A link that admitted it without comparing codes marks it. One that was
/// merely live meanwhile does not: it was not this device's way in.
pub(crate) fn provenance(
    ctx: &Ctx<'_>,
    space: SpaceId,
    policy: &SpacePolicy,
    certificate: &DeviceCertificate,
    epoch: u64,
    path: &str,
) -> Result<AdmissionProvenance> {
    // An org ID authenticates who enrolled this device. It does not identify
    // that service's operator. Keep the signed operator statement separate.
    let guest = policy.guest(certificate.principal);
    let independent = crate::auto_admit::admission(policy, &host_parties(ctx, space, policy)?)
        == AdmissionPolicy::HostIndependent;
    Ok(AdmissionProvenance::new(
        rtk_labels::Epoch(epoch),
        guest.map_or_else(|| path.into(), |guest| format!("join link {}", guest.link)),
        independent && guest.is_none_or(|guest| guest.approved),
        false,
    ))
}
pub(crate) fn record_creator(
    ctx: &Ctx<'_>,
    record: &SpaceRecord,
    certificate: &DeviceCertificate,
) -> Result<()> {
    record_admission(ctx, record, certificate, 0, "creator")
}
// PRD §3.5/§7.5: per-member current assertions are replaced by authenticated
// sequenced publications. A rejoin snapshot can add observations, never retract local ones.
fn member_host_parties(
    ctx: &Ctx<'_>,
    space: SpaceId,
) -> Result<BTreeMap<DeviceId, BTreeSet<rtk_types::OperatingParty>>> {
    let present: Option<BTreeSet<DeviceId>> =
        ctx.tx.get("label-current-devices", space.as_bytes())?;
    let mut parties: BTreeMap<_, _> = crate::gateway_inventory::records(ctx, space)?
        .into_iter()
        .map(|inventory| {
            let of = &inventory.statement.declaration.statement;
            let slot = crate::chain::slot(ctx.tx, space, of.member, of.device)?;
            Ok((slot, inventory.statement.host_parties))
        })
        .collect::<Result<_>>()?;
    for (key, value) in ctx
        .tx
        .scan::<BTreeSet<rtk_types::OperatingParty>>(MEMBER_HOST_PARTIES, space.as_bytes())?
    {
        let device: [u8; 16] = key
            .get(16..)
            .ok_or_else(|| crate::store::corrupt("label record key"))?
            .try_into()
            .map_err(|_| crate::store::corrupt("label record key"))?;
        parties.insert(DeviceId::from_bytes(device), value);
    }
    parties.retain(|device, _| {
        present
            .as_ref()
            .is_none_or(|devices| devices.contains(device))
    });
    Ok(parties)
}
pub(crate) fn host_parties(
    ctx: &Ctx<'_>,
    space: SpaceId,
    policy: &SpacePolicy,
) -> Result<BTreeSet<rtk_types::OperatingParty>> {
    let route = crate::operator_labels::Route::current(ctx, space, None)?;
    let (_, parties) = route.effects(ctx, space)?;
    with_members(ctx, space, policy, parties)
}

fn with_members(
    ctx: &Ctx<'_>,
    space: SpaceId,
    policy: &SpacePolicy,
    mut parties: BTreeSet<rtk_types::OperatingParty>,
) -> Result<BTreeSet<rtk_types::OperatingParty>> {
    add_host(ctx, policy, &mut parties)?;
    for observed in member_host_parties(ctx, space)?.into_values() {
        parties.extend(observed);
    }
    Ok(parties)
}

/// Who the host is by policy and authenticated statements alone.
pub(crate) fn stated_host_parties(
    ctx: &Ctx<'_>,
    space: SpaceId,
    policy: &SpacePolicy,
) -> Result<BTreeSet<rtk_types::OperatingParty>> {
    let route = crate::operator_labels::Route::current(ctx, space, None)?;
    let (_, mut parties) = route.effects(ctx, space)?;
    add_host(ctx, policy, &mut parties)?;
    Ok(parties)
}

fn add_host(
    ctx: &Ctx<'_>,
    policy: &SpacePolicy,
    parties: &mut BTreeSet<rtk_types::OperatingParty>,
) -> Result<()> {
    parties.extend(policy.labels.host_parties.iter().cloned());
    parties.extend(
        ctx.tx
            .get::<BTreeSet<rtk_types::OperatingParty>>("label-operator-parties", b"broker")?
            .unwrap_or_default(),
    );
    Ok(())
}
/// The services that read what the devices in `members` receive, as they declared them (§7.5). A
/// device whose key somebody else holds is itself such a service. If it declares nothing, its
/// operator counts as unknown (§3.4 path 4).
fn services(
    members: &[DeviceCertificate],
    declarations: &[rtk_labels::inventory::SequencedDeclaration],
) -> Result<Vec<rtk_labels::inventory::Destination>> {
    use rtk_labels::inventory::{Destination, DestinationId, DestinationKind, Placement};
    let mut services: Vec<Destination> = Vec::new();
    for member in members {
        let before = services.len();
        services.extend(
            declarations
                .iter()
                .filter(|held| {
                    let held = held.declaration();
                    (held.member, held.device) == (member.principal, member.device)
                })
                .flat_map(|held| held.declaration().destinations.iter().cloned()),
        );
        if services.len() == before
            && matches!(member.key_custody, rtk_types::KeyCustody::OperatedBy(_))
        {
            let mut service = Destination {
                id: DestinationId([0; 16]),
                name: format!("service on device {}", member.device),
                kind: DestinationKind::PlaintextExtension,
                placement: Placement::Service {
                    operator: None,
                    infrastructure: None,
                },
            };
            service.id = service.expected_id().map_err(refused)?;
            services.push(service);
        }
    }
    Ok(services)
}

/// Whether the host of `space`, or a party in `also`, reads what is sent there: the space is
/// transparent, or the host reads through a member (§3.4, §3.5). A copy into the space asks this,
/// and the label of the space rests on the same services and devices.
pub(crate) fn host_reads(
    ctx: &Ctx<'_>,
    space: &SpaceRecord,
    members: &[DeviceCertificate],
    also: BTreeSet<rtk_types::OperatingParty>,
) -> Result<bool> {
    if space.group.is_transparent() {
        return Ok(true);
    }
    let mut host = host_parties(ctx, space.space, &space.policy)?;
    host.extend(also);
    let declared = crate::egress::declarations(ctx, space.space)?;
    Ok(rtk_labels::labels::host_reads_through_members(
        members,
        &services(members, &declared)?,
        &host,
    ))
}

/// Count only direct, timely observations under this space's authenticated pins.
/// A partner's pins select witnesses for its own log, never for ours.
pub(crate) fn space_kt(
    ctx: &Ctx<'_>,
    policy: &SpacePolicy,
    group: &rtk_mls::GroupPolicy,
    marks: &crate::facts::Marks,
) -> Result<rtk_labels::labels::KtStatus> {
    let bounds = ctx.bounds()?;
    let max_staleness = bounds.kt_staleness_in(policy.kt_max_staleness);
    let required_witnesses = bounds.kt_witnesses_in(policy.witness_k);
    let mut status = rtk_labels::labels::KtStatus {
        head_at: marks.kt_at,
        max_staleness,
        required_witnesses,
        independent_witnesses: 0,
    };
    if marks.kt_witnesses == 0 || group.witness_keys.is_empty() {
        return Ok(status);
    }
    let mut pins = ctx.inner.trust.kt.witnesses.clone();
    if crate::partner::log_of_principal(ctx.tx, &ctx.inner.trust, policy.creator)?
        .partner()
        .is_none()
    {
        crate::partner::select_pins(&mut pins, group);
    }
    let mut times = marks
        .observed
        .iter()
        .map(|(_, at)| *at)
        .filter(|at| at.is_fresh(ctx.now, max_staleness))
        .collect::<Vec<_>>();
    times.sort_unstable();
    times.dedup();
    let count = |since| {
        let keys = marks
            .observed
            .iter()
            .filter(|(_, at)| *at >= since && *at <= ctx.now)
            .map(|(key, _)| *key)
            .collect();
        pins.count_observed_keys(&keys) as u64
    };
    if let Some(first) = times.first() {
        status.independent_witnesses = count(*first);
        // The latest time at which a whole independent quorum still signed.
        if status.independent_witnesses >= required_witnesses {
            for at in times.into_iter().rev() {
                if count(at) >= required_witnesses {
                    status.head_at = status.head_at.min(Some(at));
                    break;
                }
            }
        }
    }
    Ok(status)
}

pub(crate) fn inputs(
    ctx: &Ctx<'_>,
    space: SpaceId,
    policy: &SpacePolicy,
    group: &rtk_mls::GroupPolicy,
    certificates: &[DeviceCertificate],
    epoch: u64,
    declarations: &[rtk_labels::inventory::SequencedDeclaration],
) -> Result<LabelInputs> {
    let marks = crate::facts::marks_in(ctx, space)?;
    let mut roster = Vec::new();
    let planned = !ctx.tx.exists(crate::store::kind::SPACE, space.as_bytes())?;
    for certificate in certificates {
        let class = crate::posture::current(
            ctx.tx,
            &ctx.inner.trust,
            (certificate.principal, certificate.device),
            ctx.now,
        )?
        .map(|p| p.declaration.custodian);
        let admission = match ctx.tx.get(
            ADMISSION,
            &crate::chain::member_key(ctx.tx, space, certificate.principal, certificate.device)?,
        )? {
            Some(admission) => admission,
            None if planned
                && epoch == 0
                && certificate.device == ctx.inner.device
                && certificate.principal == policy.creator =>
            {
                // A creation preview uses the exact rule materialization will record, without
                // inventing historical facts for an already existing space or a remote member.
                provenance(ctx, space, policy, certificate, 0, "creator")?
            }
            None => AdmissionProvenance::new(
                rtk_labels::Epoch(epoch),
                MISSING_ADMISSION.into(),
                false,
                false,
            ),
        };
        roster.push(Member {
            certificate: certificate.clone(),
            custodian_class: class.unwrap_or(CustodianClass::Sc3),
            admission,
        });
    }
    let plaintext_services = services(certificates, declarations)?;
    let route = crate::operator_labels::Route::current(ctx, space, Some(certificates))?;
    let (mut operator, parties) = route.effects(ctx, space)?;
    let host_parties = with_members(ctx, space, policy, parties)?;
    for mut observed in [
        ctx.tx
            .get::<rtk_labels::labels::OperatorStatementEffects>(
                "label-operator-effects",
                b"broker",
            )?
            .unwrap_or_default(),
        crate::transparency::operator_effects(ctx.tx)?,
    ] {
        operator.statements.append(&mut observed.statements);
        crate::operator_labels::merge(&mut operator, observed);
    }
    operator.statements.extend(route.disclosure());
    operator.held = crate::operator_labels::sequencer_stated(ctx, space)?;
    if !operator.held {
        operator.statements.push(
            "No signed statement of what this space's server runs is held here, so nothing is known of the services its operator runs.".into(),
        );
    }
    let (join_links, standing_host_readable_paths) =
        crate::egress::standing(ctx, space, &host_parties)?;
    Ok(LabelInputs {
        broker_readable: policy.policy.confidentiality == rtk_types::Confidentiality::Transparent,
        admission: crate::auto_admit::admission(policy, &host_parties),
        join_links,
        roster,
        plaintext_services,
        host_parties,
        standing_host_readable_paths,
        host_readable_exports_enabled: policy
            .authority
            .keys()
            .filter_map(|principal| policy.rules(*principal))
            .any(|rules| rules.host_exports && !rules.revoked),
        kt: space_kt(ctx, policy, group, &marks)?,
        release_trust_independent: crate::conformance::release_verified(ctx.tx)?,
        member_embedded_sequencer: crate::sequencer::partner(ctx.tx, space)?.is_none()
            && crate::succession::current(ctx.tx, space)?.is_none()
            && crate::operator_labels::embedded(ctx.tx)?,
        operator,
        violated_bounds: BTreeSet::new(),
        profile: group.profile,
    })
}
/// Append through the store's existing immutable tables, in the caller's transaction.
fn append<T: Serialize>(
    tx: &Tx<'_>,
    table: &str,
    space: SpaceId,
    key: &[u8],
    value: &T,
) -> Result<()> {
    let bytes = rtk_codec::to_vec(value)?;
    let old: Option<Vec<u8>> = tx
        .raw()
        .query_row(
            &format!("SELECT value FROM {table} WHERE space_id=?1 AND key=?2"),
            params![space.as_bytes(), key],
            |r| r.get(0),
        )
        .optional()?;
    if let Some(old) = old {
        return if old == bytes {
            Ok(())
        } else {
            Err(Outcome::Fenced.into())
        };
    }
    tx.raw().execute(&format!("INSERT INTO {table}(space_id,key,value,position) SELECT ?1,?2,?3,COALESCE(MAX(position),0)+1 FROM {table} WHERE space_id=?1"), params![space.as_bytes(), key, bytes])?;
    Ok(())
}
pub(crate) fn history(tx: &Tx<'_>, space: SpaceId) -> Result<LabelHistory> {
    if let Some(current) = tx.get("label-current-history", space.as_bytes())? {
        return Ok(current);
    }
    let bytes: Option<Vec<u8>> = tx
        .raw()
        .query_row(
            "SELECT value FROM label_history WHERE space_id=?1 ORDER BY position DESC LIMIT 1",
            params![space.as_bytes()],
            |r| r.get(0),
        )
        .optional()?;
    bytes
        .map(|b| crate::store::stored("label history", &b))
        .transpose()
        .map(|h| h.unwrap_or_default())
}
pub(crate) fn snapshot(
    ctx: &Ctx<'_>,
    space: SpaceId,
    roster: &[DeviceCertificate],
) -> Result<LabelStateSnapshot> {
    space::load(ctx.tx, space)?;
    let devices: BTreeSet<_> = roster.iter().map(|m| (m.principal, m.device)).collect();
    let admissions = ctx
        .tx
        .scan::<AdmissionProvenance>(ADMISSION, space.as_bytes())?
        .into_iter()
        .map(|(key, value)| {
            let id: [u8; 16] = key
                .get(16..)
                .ok_or_else(|| crate::store::corrupt("label record key"))?
                .try_into()
                .map_err(|_| crate::store::corrupt("label record key"))?;
            Ok((DeviceId::from_bytes(id), value))
        })
        .collect::<Result<_>>()?;
    Ok(LabelStateSnapshot {
        history: ledger(ctx.tx, space)?.1,
        registrations: crate::registrations::rows(ctx, space)?,
        admissions,
        host_parties: member_host_parties(ctx, space)?,
        operator_statements: crate::operator_labels::observations(ctx, space)?,
        paths: ctx
            .tx
            .scan::<crate::StandingPath>("standing-plaintext-path", space.as_bytes())?
            .into_iter()
            .map(|(_, path)| path)
            // Gateways and shorteners feed the label. Thousands of inert
            // link placeholders must not crowd the actual label inputs out of a Welcome.
            .filter(|path| {
                path.destination.is_some()
                    || ((path.shortened || path.shortener.is_some())
                        && !path.revoked
                        && path.expires > ctx.now)
            })
            .collect(),
        declarations: ctx
            .tx
            .scan::<(Seq, Signed<rtk_labels::inventory::EgressDeclaration>)>(
                "egress-sequenced",
                space.as_bytes(),
            )?
            .into_iter()
            .map(|(_, v)| v)
            .filter(|(_, d)| devices.contains(&(d.statement.member, d.statement.device)))
            .collect(),
    })
}
pub(crate) fn check_snapshot(
    ctx: &Ctx<'_>,
    space: SpaceId,
    snapshot: &LabelStateSnapshot,
    at: rtk_types::Timestamp,
) -> Result<()> {
    if snapshot.admissions.len() > 4096
        || snapshot.host_parties.len() > 4096
        || snapshot.history.ranges().len() > 100_000
        || snapshot.declarations.len() > 4096
        || snapshot.registrations.len() > 4096
        || snapshot.paths.len() > 4096
        || snapshot.operator_statements.len() > 4096
        || snapshot
            .host_parties
            .values()
            .any(|parties| parties.len() > 4096)
        || snapshot
            .host_parties
            .values()
            .map(BTreeSet::len)
            .sum::<usize>()
            > 4096
        || snapshot.history.exposures().len() > 100_000
    {
        return Err(Outcome::Overloaded.into());
    }
    let record = space::load(ctx.tx, space)?;
    if snapshot
        .history
        .current_position()
        .is_some_and(|position| position.seq > record.cursor)
    {
        return Err(Outcome::Fenced.into());
    }
    for (seq, d) in &snapshot.declarations {
        let facts = crate::facts::load(ctx.tx, d.statement.member)?
            .ok_or(SdkError::Outcome(Outcome::PolicyDenied))?;
        if facts
            .entry(d.statement.device)
            .map(|entry| entry.certificate.statement.principal)
            != Some(d.statement.member)
        {
            return Err(Outcome::PolicyDenied.into());
        }
        let key = crate::evidence::historical_signer_in(&facts, d.statement.device, d)?;
        d.verify(&key)?;
        if d.statement.space != space
            || *seq > record.cursor
            || d.statement.issued_at > at.saturating_add(crate::governance::CLOCK_SKEW)
        {
            return Err(Outcome::PolicyDenied.into());
        }
    }
    Ok(())
}

/// Take over the label state a newcomer is handed. `at` is when the broker sequenced the commit that
/// added it: every declaration in the state was sequenced by then, so what the members let through
/// is let through here, whatever this device's own clock says.
pub(crate) fn accept_snapshot(
    ctx: &Ctx<'_>,
    space: SpaceId,
    snapshot: &LabelStateSnapshot,
    at: rtk_types::Timestamp,
    members: &[DeviceCertificate],
) -> Result<()> {
    check_snapshot(ctx, space, snapshot, at)?;
    let record = space::load(ctx.tx, space)?;
    let old = history(ctx.tx, space)?;
    let imported = old
        .merge_declared_snapshot(&snapshot.history)
        .map_err(refused)?;
    if imported.current().is_some() {
        let key = rtk_crypto::sha256(&rtk_codec::to_vec(snapshot)?);
        append(ctx.tx, "label_history", space, &key, &imported)?;
        ctx.tx
            .put("label-current-history", space.as_bytes(), &imported)?;
    }
    for (seq, d) in &snapshot.declarations {
        ctx.tx.put(
            "egress-sequenced",
            &crate::chain::member_key(ctx.tx, space, d.statement.member, d.statement.device)?,
            &(*seq, d),
        )?;
    }
    crate::operator_labels::import(ctx, space, members, &snapshot.operator_statements)?;
    let mut known_parties = member_host_parties(ctx, space)?;
    for (device, observed) in &snapshot.host_parties {
        if !record.acknowledged_devices.contains(device) {
            continue;
        }
        let known = known_parties.entry(*device).or_default();
        known.extend(observed.iter().cloned());
        if known.len() > 4096 {
            return Err(Outcome::Overloaded.into());
        }
        ctx.tx
            .put(MEMBER_HOST_PARTIES, &admission_key(space, *device), known)?;
    }
    for row in &snapshot.registrations {
        row.save(ctx, space)?;
    }
    for path in &snapshot.paths {
        let object = rtk_codec::to_vec(&path.id)?;
        let storage = [space.as_bytes().as_slice(), object.as_slice()].concat();
        if let Some(old) = ctx
            .tx
            .get::<crate::StandingPath>("standing-plaintext-path", &storage)?
        {
            if old != *path {
                return Err(Outcome::Fenced.into());
            }
        } else {
            ctx.tx.put("standing-plaintext-path", &storage, path)?;
        }
    }
    for (device, provenance) in &snapshot.admissions {
        for signed in provenance.reattestations() {
            let attestation = &signed.statement;
            signed.verify(&crate::evidence::historical_signer(
                ctx,
                attestation.inviter,
                signed,
            )?)?;
            if attestation.space != space
                || attestation.device != *device
                || !attestation.out_of_band_verified
                || attestation.epoch < provenance.admitted_at
            {
                return Err(Outcome::NotAdmitted.into());
            }
        }
        if let Some(old) = ctx
            .tx
            .get::<AdmissionProvenance>(ADMISSION, &admission_key(space, *device))?
            && (provenance.admitted_at < old.admitted_at
                || (provenance.admitted_at == old.admitted_at
                    && (provenance.path != old.path
                        || provenance.enrollment_host_operated != old.enrollment_host_operated
                        || !provenance
                            .reattestations()
                            .starts_with(old.reattestations())
                        || (old.host_satisfiable()
                            && !provenance.host_satisfiable()
                            && provenance.reattestations().is_empty()))))
        {
            return Err(Outcome::Fenced.into());
        }

        ctx.tx
            .put(ADMISSION, &admission_key(space, *device), provenance)?;
    }
    Ok(())
}
pub(crate) fn advance(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<()> {
    let record = space::load(ctx.tx, space)?;
    if matches!(
        record.state,
        crate::SpaceState::Removed | crate::SpaceState::Rejoining
    ) {
        return Ok(());
    }
    // Idempotent application of the same sequence must not fabricate a second transition.
    let previous_seq: Option<Seq> = ctx.tx.get("label-last-sequence", space.as_bytes())?;
    if previous_seq.is_some_and(|seq| seq >= record.cursor) {
        return Ok(());
    }
    let snapshot = with_mls_read(
        ctx,
        |p, v| Ok(rtk_mls::Group::from_space(space).info(p, v)?),
    )?;
    let present: BTreeSet<_> = snapshot
        .members
        .iter()
        .map(|member| crate::chain::slot(ctx.tx, space, member.principal, member.device))
        .collect::<Result<_>>()?;
    if ctx
        .tx
        .get::<BTreeSet<DeviceId>>("label-current-devices", space.as_bytes())?
        .as_ref()
        != Some(&present)
    {
        ctx.tx
            .put("label-current-devices", space.as_bytes(), &present)?;
    }
    let cached = cached_inputs(ctx, &record, &snapshot.members, snapshot.epoch)?;
    let input = &cached.input;
    let mut history = history(ctx.tx, space)?;
    let previous = history.clone();
    history
        .advance_with_combinations(
            Position {
                epoch: rtk_labels::Epoch(snapshot.epoch),
                seq: record.cursor,
            },
            record.policy.generation,
            input,
            Some(&cached.facts),
            ctx.now,
        )
        .map_err(refused)?;
    if let Some(current) = history.current() {
        observe(
            ctx,
            space,
            record.policy.generation,
            input,
            &current.decision,
        )?;
    }
    if previous.ranges() != history.ranges()
        || previous.awaiting_epoch(rtk_labels::Epoch(snapshot.epoch))
            != history.awaiting_epoch(rtk_labels::Epoch(snapshot.epoch))
    {
        append(
            ctx.tx,
            "label_history",
            space,
            &record.cursor.0.to_be_bytes(),
            &history,
        )?;
    }
    if let Err(outcome) =
        crate::receive::verdict(crate::gateway_inventory::follow_moderator(ctx, &record))?
    {
        rtk_env::log::note!(
            Warn,
            rtk_env::log::Step::Disclosure,
            "the gateway does not follow the moderator of a space now",
            space,
            outcome
        );
    }
    // The per-item cursor is mutable; immutable storage grows only with actual transitions.
    ctx.tx
        .put("label-current-history", space.as_bytes(), &history)?;
    if history.awaiting_epoch(rtk_labels::Epoch(snapshot.epoch))
        && rtk_labels::labels::evaluate(input, ctx.now).label
            == rtk_types::ConfidentialityLabel::HostConfidential
    {
        // The existing MLS maintenance driver advances the epoch before preparing new content.
        let mut record = space::load(ctx.tx, space)?;
        record.erasure_pending = true;
        space::store(ctx.tx, &record)?;
    }
    ctx.tx
        .put("label-last-sequence", space.as_bytes(), &record.cursor)
}
fn events(tx: &Tx<'_>, space: SpaceId) -> Result<Vec<EvidenceEvent>> {
    let mut statement = tx
        .raw()
        .prepare("SELECT value FROM exposure_marks WHERE space_id=?1 ORDER BY position")?;
    let values = statement
        .query_map(params![space.as_bytes()], |r| r.get::<_, Vec<u8>>(0))?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    values
        .iter()
        .map(|b| crate::store::stored("exposure event", b))
        .collect()
}
pub(crate) fn ledger(
    tx: &Tx<'_>,
    space: SpaceId,
) -> Result<(rtk_labels::DisclosureLedger, LabelHistory)> {
    let mut history = history(tx, space)?;
    let mut ledger = rtk_labels::DisclosureLedger::new(space);
    let events = events(tx, space)?;
    // The links this endpoint made name the ledger entry of their disclosure and the time their
    // serving ended; only a space with a link disclosure pays for reading them.
    let linked = events.iter().any(|event| {
        matches!(event, EvidenceEvent::Attempt(attempt)
        if attempt.disclosure().is_some_and(|intent| {
            matches!(intent.statement.path, rtk_proto::DisclosurePath::Link(_))
        }))
    });
    let links = if linked {
        crate::links::ledger_links(tx, space)?
    } else {
        Default::default()
    };
    for (index, event) in events.into_iter().enumerate() {
        let position = Seq(index as u64 + 1);
        use rtk_labels::ledger::ExportedObjectId;
        let object = match &event {
            EvidenceEvent::Attempt(attempt) => match attempt.disclosure().map(|d| &d.statement) {
                Some(d) if matches!(d.path, rtk_proto::DisclosurePath::Link(_)) => links
                    .bindings
                    .get(&d.ledger_id)
                    .copied()
                    .map(ExportedObjectId::Link),
                Some(d) => crate::effect::source::binding(tx, d)?,
                None => None,
            },
            _ => None,
        };
        match (event, object) {
            (EvidenceEvent::Attempt(attempt), Some(object)) => {
                ledger.replay_for_exported_object(*attempt, object, position, &mut history)
            }
            (event, _) => ledger.replay(event, position, &mut history),
        }
        .map_err(refused)?;
    }
    for (link, at) in links.ended {
        // A link whose disclosure this endpoint's ledger does not hold has nothing to revoke.
        if let Err(error) =
            ledger.revoke_exported_object(rtk_labels::ledger::ExportedObjectId::Link(link), at)
        {
            rtk_env::log::note!(
                Debug,
                rtk_env::log::Step::Disclosure,
                "link revocation not applied to the ledger",
                space,
                outcome = error.outcome()
            );
        }
    }
    Ok((ledger, history))
}
pub(crate) fn record_event(ctx: &Ctx<'_>, space: SpaceId, event: &EvidenceEvent) -> Result<()> {
    let (book, _) = ledger(ctx.tx, space)?;
    match event {
        EvidenceEvent::Attempt(a)
            if a.disclosure()
                .is_some_and(|d| book.entry(d.statement.ledger_id).is_some()) =>
        {
            let intent = a
                .disclosure()
                .ok_or_else(|| crate::store::corrupt("label record key"))?;
            let old = book
                .entry(intent.statement.ledger_id)
                .ok_or_else(|| crate::store::corrupt("label record key"))?;
            return if old.intent() == &intent.statement && old.attempt() == &a.record().statement {
                Ok(())
            } else {
                Err(Outcome::Fenced.into())
            };
        }
        EvidenceEvent::Attempt(a) if a.disclosure().is_none() => return Ok(()),
        EvidenceEvent::Outcome(o)
            if !book
                .entries()
                .any(|e| e.attempt().attempt_id == o.statement.attempt_id) =>
        {
            return Ok(());
        }
        EvidenceEvent::Reconciliation(r) => {
            let decision = &r.statement;
            let Some(entry) = book
                .entries()
                .find(|e| e.attempt().attempt_id == decision.attempt_id)
            else {
                return Ok(());
            };
            // A person's decision can settle the effect without changing
            // what the sink reported about this particular attempt.
            if decision.ceremony.is_some()
                && decision.effect_id == entry.attempt().effect_id
                && decision.request_id == entry.attempt().request_id
            {
                use rtk_proto::DisclosureState;
                match entry.state() {
                    // A confirmation after restore preserves the acknowledgment.
                    DisclosureState::Acknowledged | DisclosureState::EndpointClaimed
                        if decision.resolution == rtk_proto::Resolution::ConfirmedDone =>
                    {
                        return Ok(());
                    }
                    // A refused repeat stays rejected. The decision names the
                    // latest attempt, so it cannot identify which earlier post arrived.
                    DisclosureState::Rejected
                        if book.entries().any(|other| {
                            other.attempt().effect_id == decision.effect_id
                                && other.attempt().request_id == decision.request_id
                                && other.state() == DisclosureState::Possible
                        }) =>
                    {
                        return Ok(());
                    }
                    _ => {}
                }
            }
        }
        EvidenceEvent::ApprovalConsumption(_) => return Ok(()),
        _ => {}
    }
    let key = rtk_crypto::sha256(&rtk_codec::to_vec(event)?);
    let existing: bool = ctx.tx.raw().query_row(
        "SELECT EXISTS(SELECT 1 FROM exposure_marks WHERE space_id=?1 AND key=?2)",
        params![space.as_bytes(), key.as_slice()],
        |r| r.get(0),
    )?;
    if existing {
        return Ok(());
    }
    let (mut replay, mut history) = ledger(ctx.tx, space)?;
    replay
        .replay(
            event.clone(),
            Seq(events(ctx.tx, space)?.len() as u64 + 1),
            &mut history,
        )
        .map_err(refused)?;
    append(ctx.tx, "exposure_marks", space, &key, event)
}
pub(crate) fn inventories(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<SpaceInventories> {
    let record = space::load(ctx.tx, space)?;
    let snapshot = with_mls_read(ctx, |p, v| {
        match rtk_mls::Group::from_space(space).info(p, v) {
            Ok(snapshot) => Ok(Some(snapshot)),
            Err(rtk_mls::Error::GroupNotFound)
                if matches!(
                    record.state,
                    crate::SpaceState::Removed | crate::SpaceState::Rejoining
                ) =>
            {
                Ok(None)
            }
            Err(error) => Err(error.into()),
        }
    })?;
    // Safe rejoin deliberately erases the old MLS group. Keep its immutable history readable
    // without presenting the erased roster as current membership or swallowing storage faults.
    let (epoch, members) = snapshot
        .map(|snapshot| (snapshot.epoch, snapshot.members))
        .unwrap_or_else(|| (0, Vec::new()));
    let Assessment {
        declarations,
        input,
        inventory: plaintext,
        facts,
    } = assess(ctx, space, &record.policy, &record.group, &members, epoch)?;
    let mut combinations = rtk_labels::combinations::validate(&facts);
    crate::runtime_facts::scope_to_space(&mut combinations);
    let (ledger, history) = ledger(ctx.tx, space)?;
    let mut current = current_decision(ctx, &input, &facts, &history, epoch);
    if let Some((best, description)) = space::bridged_label(&record.group.membership) {
        current.label = current.label.max(best);
        current.open_paths.push(rtk_labels::labels::OpenPath {
            path: None,
            description,
        });
    }
    if !members.is_empty() {
        observe(ctx, space, record.policy.generation, &input, &current)?;
    }
    let present: BTreeSet<_> = input
        .roster
        .iter()
        .map(|m| (m.certificate.principal, m.certificate.device))
        .collect();
    let signed_declarations: Vec<_> = declarations
        .iter()
        .filter(|d| present.contains(&(d.declaration().member, d.declaration().device)))
        .map(|d| (d.sequence(), d.signed_declaration().clone()))
        .collect();
    let egress_changes = ctx
        .tx
        .scan("egress-growth-notification", space.as_bytes())?
        .into_iter()
        .map(|(_, event)| event)
        .collect();
    let mut operator_statements = input.operator.statements.clone();
    operator_statements.extend(crate::operator_labels::storage_facts(ctx, space)?);
    operator_statements.extend(crate::space_archive::notices(
        &record.group.history,
        input.roster.iter().map(|member| &member.certificate),
    ));
    operator_statements.extend(crate::transparency::operator_history(ctx)?);
    let mut exported = ledger.exports_without_registrations(ctx.now);
    crate::registrations::count(ctx, space, &signed_declarations, &mut exported)?;
    let mut shorteners = BTreeMap::new();
    for (_, path) in ctx
        .tx
        .scan::<crate::StandingPath>("standing-plaintext-path", space.as_bytes())?
    {
        if !path.revoked
            && path.expires > ctx.now
            && let Some(name) = path.shortener
            && let rtk_labels::ledger::ExportedObjectId::Link(id) = path.id
            && let Ok(origin) = rtk_net::Origin::parse(&name)
            && origin.as_str() == name
            && name.starts_with("https://")
        {
            shorteners.insert(id, name);
        }
    }
    Ok(SpaceInventories {
        shorteners,
        current,
        operator_statements,
        declarations: signed_declarations,
        egress_changes,
        roster: CryptographicMembershipInventory::new(rtk_labels::Epoch(epoch), input.roster),
        plaintext,
        history,
        exported,
        ping_responses: ctx
            .tx
            .scan(crate::evidence::PING, space.as_bytes())?
            .into_iter()
            .map(|(_, response)| response)
            .collect(),
        combinations,
    })
}
impl Endpoint {
    pub async fn space_inventories(&self, space: SpaceId) -> Result<SpaceInventories> {
        self.run(move |ctx| inventories(ctx, space)).await
    }
}
