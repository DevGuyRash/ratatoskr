//! The endpoint's own facts behind the security answers of PRD §20: how a device came to be,
//! what grew before the next send, who reads a space, what a burn or a lost recovery code
//! destroys. Each is read from the records execution uses, and none of them changes state
//! except to keep the ceremony proposal an answer names.
use crate::endpoint::Ctx;
use crate::space::{self, SpaceKind, SpaceState};
use crate::store::kind;
use crate::{Endpoint, Result, SdkError};
use rtk_labels::ux::*;
use rtk_proto::Admitter;
use rtk_types::{
    DeviceId, Discoverability, HasOutcome, MessageRef, Outcome, PrincipalId, Seq, SpaceId,
    Timestamp,
};

/// A space's visibility as this endpoint holds it. The live L0 handles of an Unlisted space are
/// the broker's to list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HeldVisibility {
    Private,
    Unlisted,
    Listed(Box<rtk_proto::Card>),
    /// Listed by the space's policy, with no card published yet that carries its current key.
    ListingPending,
}

pub use rtk_labels::guarantees::Observations as CheckedConditions;

// Keep only this principal's devices, never the group keys or the other
// members. A Welcome after an absence supplies no evidence for the gap.
const READABLE: &str = "readable-epoch";

pub(crate) fn note_readers(
    ctx: &Ctx<'_>,
    space: SpaceId,
    epoch: u64,
    members: &[rtk_proto::DeviceCertificate],
) -> Result<()> {
    let me = ctx.principal()?;
    let devices: Vec<_> = members
        .iter()
        .filter(|m| m.principal == me)
        .map(|m| m.device)
        .collect();
    ctx.tx.put(
        READABLE,
        &crate::store::seq_key(space, Seq(epoch)),
        &(epoch, devices),
    )
}

/// How `device` came to act for `principal`, and when its certificate was signed. `None` where the
/// principal's device history doesn't name it here.
pub(crate) fn origin(
    ctx: &Ctx<'_>,
    principal: PrincipalId,
    device: DeviceId,
) -> Result<Option<(MembershipEvent, Timestamp)>> {
    let Some(facts) = crate::facts::load(ctx.tx, principal)? else {
        return Ok(None);
    };
    let Some(entry) = facts.entry(device) else {
        return Ok(None);
    };
    let certificate = &entry.certificate.statement;
    let first = facts
        .chain
        .first()
        .is_some_and(|first| first.certificate.statement.device == device);
    let reissued =
        crate::identity_journal::held_recoveries(ctx.tx, &ctx.inner.trust, ctx.now, principal)?
            .iter()
            .any(|record| {
                let announced = &record.announcement.statement;
                announced.kind == rtk_identity::RecoveryEventKind::IdentityReissued
                    && announced.device == Some(device)
            });
    let event = match certificate.admitted_by {
        _ if reissued || (first && facts.credential.statement.reissued) => {
            MembershipEvent::IdentityReissued {
                org: facts.credential.statement.org,
            }
        }
        Admitter::RecoverySigner(_) => MembershipEvent::RecoveredWithRecoveryKey,
        Admitter::Device(approver) if !first => MembershipEvent::NewDevice {
            approved_by: approver,
        },
        Admitter::Device(_) | Admitter::OrgEnrollment(_) => MembershipEvent::NewPrincipal,
    };
    Ok(Some((event, certificate.issued_at)))
}

impl Endpoint {
    /// MLS epochs this endpoint saw a device of its principal hold (§4.7).
    /// With no device selected, include every device, including those since removed.
    pub async fn readable_epochs(
        &self,
        space: SpaceId,
        device: Option<DeviceId>,
    ) -> Result<Vec<u64>> {
        self.run(move |ctx| {
            space::load(ctx.tx, space)?;
            let held = ctx
                .tx
                .scan::<(u64, Vec<DeviceId>)>(READABLE, space.as_bytes())?;
            Ok(held
                .into_iter()
                .filter_map(|(_, (epoch, devices))| {
                    devices
                        .iter()
                        .any(|d| device.is_none_or(|id| id == *d))
                        .then_some(epoch)
                })
                .collect())
        })
        .await
    }

    /// How `device` came to act for its principal, from the principal's authenticated device-set
    /// chain and the recovery events of its journal (§4.6). Visible to its own principal and to
    /// members of a space with it.
    pub async fn device_origin(&self, device: DeviceId) -> Result<MembershipAnswer> {
        self.run(move |ctx| {
            let principal = crate::diagnostics::visible_device(ctx, device)?;
            let (event, at) =
                origin(ctx, principal, device)?.ok_or(SdkError::Outcome(Outcome::NotFound))?;
            Ok(MembershipAnswer {
                principal,
                device,
                event,
                at,
            })
        })
        .await
    }

    /// What grew in `space` since this endpoint last acknowledged it or sent there (§4.3, §7.5),
    /// without acknowledging anything.
    pub async fn growth_since_last_send(&self, space: SpaceId) -> Result<PreSendAnswer> {
        self.run(move |ctx| {
            let record = space::load(ctx.tx, space)?;
            let mut answer = PreSendAnswer {
                space,
                changes: Vec::new(),
                paused: false,
                proposals: Vec::new(),
                bridges: Vec::new(),
            };
            let membership = space::changes(ctx, &record)?;
            if !membership.added.is_empty() || !membership.removed.is_empty() {
                answer.changes.push(membership.rendered);
            }
            let human =
                ctx.identity()?.credential.statement.kind == rtk_proto::PrincipalKind::Human;
            if human && let Some(proposal) = membership.proposal {
                crate::ceremony::keep(ctx.tx, &proposal)?;
                answer.proposals.push(proposal.id);
            }
            answer.paused |= !crate::egress::posture_allows(ctx, &record, None)?;
            for growth in unseen_growth(ctx, space)? {
                for path in &growth.paths {
                    answer.changes.push(format!(
                        "Member {} on device {} added {path}.",
                        growth.member, growth.device
                    ));
                }
                for destination in growth.added.values() {
                    let name = destination.display_name();
                    answer.changes.push(format!(
                        "Member {} on device {} now sends content of this space to {name}.",
                        growth.member, growth.device
                    ));
                    if matches!(
                        destination.kind,
                        rtk_labels::inventory::DestinationKind::Bridge { .. }
                    ) {
                        answer.bridges.push(name);
                    }
                }
            }
            if let Some(proposal) = crate::egress::hold(ctx, space)? {
                answer.proposals.push(proposal);
            }
            answer.paused |= !answer.proposals.is_empty();
            Ok(answer)
        })
        .await
    }

    /// Whether `space` is locked to two people, from its authenticated membership lock (§6.11).
    pub async fn conversation(&self, space: SpaceId) -> Result<ConversationAnswer> {
        self.run(move |ctx| {
            let record = space::load(ctx.tx, space)?;
            let me = ctx.principal()?;
            Ok(match &record.policy.kind {
                SpaceKind::Direct { .. } => ConversationAnswer::Direct {
                    peer: space::direct_peer(&record, me)
                        .ok_or_else(|| crate::store::corrupt("direct space lock"))?,
                },
                SpaceKind::Solo => ConversationAnswer::NoteToSelf,
                SpaceKind::BridgedPair {
                    bridge,
                    platform,
                    platform_user,
                    ..
                } => ConversationAnswer::BridgedPair {
                    user: platform_user.clone(),
                    bridge: *bridge,
                    platform: platform.clone(),
                },
                SpaceKind::Group => ConversationAnswer::Group {
                    members: space::info(ctx, space)?.members.len(),
                },
            })
        })
        .await
    }

    /// Where `space` can be found, with its card exactly as the broker publishes it (§13.9).
    pub async fn space_visibility(&self, space: SpaceId) -> Result<HeldVisibility> {
        self.run(move |ctx| {
            let record = space::load(ctx.tx, space)?;
            let published: Option<rtk_broker::SpacePolicy> =
                ctx.tx.get(crate::join::BROKER_POLICY, space.as_bytes())?;
            Ok(match record.policy.policy.discoverability {
                Discoverability::Private => HeldVisibility::Private,
                Discoverability::Unlisted => HeldVisibility::Unlisted,
                Discoverability::Listed => published
                    .filter(|policy| policy.visibility == Discoverability::Listed)
                    .and_then(|policy| policy.card)
                    .map_or(HeldVisibility::ListingPending, |card| {
                        HeldVisibility::Listed(Box::new(card.statement))
                    }),
            })
        })
        .await
    }

    /// Whether the policy the broker was last given shows `space` otherwise than its sealed
    /// policy does now.
    pub async fn published_visibility_differs(&self, space: SpaceId) -> Result<bool> {
        self.run(move |ctx| {
            let record = space::load(ctx.tx, space)?;
            let published: Option<rtk_broker::SpacePolicy> =
                ctx.tx.get(crate::join::BROKER_POLICY, space.as_bytes())?;
            Ok(published.is_some_and(|published| {
                published.visibility != record.policy.policy.discoverability
            }))
        })
        .await
    }

    /// Every readable ledger entry that took the message out of the group: the
    /// message itself, a range of its thread that includes it, or the whole space (§7.10).
    pub async fn message_disclosures(&self, message: MessageRef) -> Result<DisclosureAnswer> {
        use crate::receive::Erasure;
        self.run(move |ctx| {
            let mut answer = Self::message_disclosures_in(ctx, message)?;
            let held = crate::receive::held(ctx.tx, message)?;
            let erased = match crate::receive::erasure_of(ctx, &held)? {
                Erasure::Held => None,
                Erasure::Burned => Some(rtk_retention::limits::EPOCH_CURRENT),
                Erasure::Erased => Some(rtk_retention::limits::EPOCH_OVER),
            };
            let provisions = rtk_retention::limits::BurnProvision::ALL;
            answer
                .limits
                .extend(provisions.map(|provision| provision.line()));
            answer.limits.extend(erased.map(str::to_owned));
            Ok(answer)
        })
        .await
    }

    pub(crate) fn message_disclosures_in(
        ctx: &crate::endpoint::Ctx<'_>,
        message: MessageRef,
    ) -> Result<DisclosureAnswer> {
        let held = crate::diagnostics::readable_message(ctx, message)?;
        disclosures(ctx, &held)
    }

    /// Where this principal's controller keys are held, as its org attested; `None` for a key
    /// nobody attested, which a report must not present as separated (§12.9). Empty for a principal
    /// without a controller set.
    pub async fn controller_separation(
        &self,
    ) -> Result<
        Vec<(
            rtk_proto::KeyMaterial,
            Option<rtk_types::ControllerSeparation>,
        )>,
    > {
        self.run(|ctx| {
            let set = crate::identity_journal::settle(ctx)?.controller_set;
            let posture =
                crate::posture::current(ctx.tx, &ctx.inner.trust, ctx.inner.device, ctx.now)?;
            Ok(set
                .iter()
                .flat_map(|set| set.keys())
                .map(|key| {
                    let location = posture.as_ref().and_then(|posture| {
                        posture
                            .controllers
                            .iter()
                            .find(|location| location.key == *key)
                    });
                    (key.clone(), location.map(|location| location.separation))
                })
                .collect())
        })
        .await
    }

    /// Whether verification of `space` is missing, stale or contradicted, and what that stops
    /// here (§7.7, §20).
    pub async fn verification_answer(&self, space: SpaceId) -> Result<VerificationAnswer> {
        self.run(move |ctx| {
            let record = space::load(ctx.tx, space)?;
            let contradicted = record.state == SpaceState::Contradicted;
            let (state, last_verified) = match crate::verification::state(ctx, space) {
                _ if contradicted => (VerificationState::Contradicted, None),
                Ok(rtk_kt::VerificationState::Verified { at }) => {
                    (VerificationState::Verified, Some(at))
                }
                Ok(rtk_kt::VerificationState::Stale { last_verified }) => {
                    (VerificationState::Stale, last_verified)
                }
                Ok(rtk_kt::VerificationState::Contradicted { .. }) => {
                    (VerificationState::Contradicted, None)
                }
                Ok(rtk_kt::VerificationState::Unchecked) => (VerificationState::Missing, None),
                Err(error) => return Err(error),
            };
            Ok(VerificationAnswer {
                state,
                last_verified,
                sending_stopped: record.state != SpaceState::Active,
                automation_paused: crate::dispatch::automation_paused(ctx, &record)?,
            })
        })
        .await
    }

    /// What burning `message` now would do, and which requests it is evidence for (§8.3, §8.4).
    pub async fn burn_consequences(&self, message: MessageRef) -> Result<BurnAnswer> {
        let disclosures = self.message_disclosures(message).await?;
        self.run(move |ctx| {
            let outcome = crate::receive::verdict(crate::ops::check_burn(ctx, message))?.err();
            Ok(BurnAnswer {
                disclosures: Some(disclosures),
                permitted: outcome.is_none(),
                outcome,
                evidence_lost: crate::acceptance::evidence_in(ctx, message)?,
            })
        })
        .await
    }

    /// The bounds and conditions of the assurance catalog this endpoint can check in `space`
    /// (§3.9, §7.6, §8.5). A condition not named in the result is not checked.
    pub async fn checked_conditions(&self, space: SpaceId) -> Result<CheckedConditions> {
        self.inspect(move |ctx| checked_conditions(ctx, space))
            .await
    }

    /// What losing every device and the recovery code destroys for this principal (§4.6), as
    /// far as this endpoint holds it.
    pub async fn recovery_loss(&self) -> Result<LossAnswer> {
        self.run(|ctx| {
            let principal = ctx.principal()?;
            let facts = crate::facts::load(ctx.tx, principal)?
                .ok_or(SdkError::Outcome(Outcome::NotAdmitted))?;
            let set = facts.device_set_with_trust(ctx.tx, ctx.now, &ctx.inner.trust)?;
            let live_devices = facts
                .chain
                .iter()
                .map(|entry| entry.certificate.statement.device)
                .filter(|device| set.device(*device).is_some_and(|device| device.is_active()))
                .collect();
            let (mut solo, mut direct, mut other) = (0_usize, 0_usize, 0_usize);
            for (_, record) in ctx.tx.scan::<space::SpaceRecord>(kind::SPACE, &[])? {
                if record.state == SpaceState::Removed {
                    continue;
                }
                match record.policy.kind {
                    SpaceKind::Solo => solo += 1,
                    SpaceKind::Direct { .. } => direct += 1,
                    _ => other += 1,
                }
            }
            let mut lost = vec![format!(
                "The identity {principal}: only {} can issue a new one, marked \"reissued — no continuity\", which every space treats as a new principal.",
                facts.credential.statement.org
            )];
            let count = |n: usize, noun: &str| format!("{n} {noun}{}", if n == 1 { "" } else { "s" });
            if solo > 0 {
                lost.push(format!(
                    "{} with everything in them: nobody else can readmit you.",
                    count(solo, "note-to-self space")
                ));
            }
            if direct > 0 {
                lost.push(format!(
                    "{}: they are not reopened, a new one is created instead.",
                    count(direct, "direct conversation")
                ));
            }
            if other > 0 {
                lost.push(format!(
                    "Membership of {}: a member holding invite must readmit you, and only what members re-share comes back.",
                    count(other, "other space")
                ));
            }
            Ok(LossAnswer {
                recovery_signer: set
                    .recovery_key()
                    .map(|key| data_encoding::HEXLOWER.encode(&key.to_bytes())),
                code_unreleased: crate::recovery_handoff::unreleased(ctx, principal)?,
                live_devices,
                lost,
            })
        })
        .await
    }
}

/// The declared destinations added since this endpoint last sent content into `space`.
fn unseen_growth(ctx: &Ctx<'_>, space: SpaceId) -> Result<Vec<crate::EgressGrowth>> {
    let mut growth: Vec<crate::EgressGrowth> = ctx
        .tx
        .scan("egress-growth-notification", space.as_bytes())?
        .into_iter()
        .map(|(_, event)| event)
        .collect();
    let Some(first) = growth.iter().map(|event| event.sequence).min() else {
        return Ok(growth);
    };
    // Newest first, and no further back than the oldest growth: a send hides all before it.
    let mut seq = space::load(ctx.tx, space)?.cursor;
    while seq > first {
        if let Some(message) = crate::receive::message(ctx.tx, space, seq)?
            && message.header.statement.sender_device == ctx.inner.device
            && message.header.statement.kind != rtk_types::Kind::Control
        {
            growth.retain(|event| event.sequence > seq);
            break;
        }
        seq = Seq(seq.0 - 1);
    }
    Ok(growth)
}

pub(crate) fn checked_conditions(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<CheckedConditions> {
    let record = space::load(ctx.tx, space)?;
    let (epoch, roster) = space::shown_membership(ctx, space)?;
    let (labels, _) = space::label_inputs(ctx, space, &record.policy, &roster, epoch)?;
    observe(ctx, &record, &labels)
}

pub(crate) fn observe(
    ctx: &mut Ctx<'_>,
    record: &space::SpaceRecord,
    labels: &rtk_labels::LabelInputs,
) -> Result<CheckedConditions> {
    use rtk_labels::basis::{self, Basis};
    use rtk_labels::labels::DisclosurePath::*;
    use rtk_types::Param;
    let marks = crate::facts::marks_in(ctx, record.space)?;
    let mut facts = CheckedConditions::default();
    crate::conditions::add(ctx, record, labels, &marks, &mut facts)?;
    let decision = rtk_labels::labels::evaluate(labels, ctx.now);
    let bounds = ctx.bounds()?;
    if let Some(at) = labels.kt.head_at {
        let fresh = labels.kt.fresh(ctx.now)
            && !decision.unavailable_bounds.contains(&Param::KtMaxStaleness);
        let seen = Basis::since("the key log head held here", at, ctx.now)
            .within(bounds.kt_max_staleness());
        facts.observe(basis::KT_FRESH, fresh, seen.clone());
        facts.observe_bound(Param::KtMaxStaleness, fresh, seen);
        let (seen, needed) = (
            labels.kt.independent_witnesses,
            labels.kt.required_witnesses,
        );
        let enough = seen >= needed && !decision.unavailable_bounds.contains(&Param::KtWitnessK);
        let seen = Basis::since(
            format!("{seen} independent witnesses signed that head and {needed} are required"),
            at,
            ctx.now,
        );
        facts.observe(basis::KT_WITNESSED, enough, seen.clone());
        facts.observe_bound(Param::KtWitnessK, enough, seen);
    } else {
        let seen = Basis::now("no witnessed head of the key log is held here");
        for name in [basis::KT_FRESH, basis::KT_WITNESSED] {
            facts.unknown(name, seen.clone());
        }
        for parameter in [Param::KtMaxStaleness, Param::KtWitnessK] {
            facts.unknown_bound(parameter, seen.clone());
        }
    }
    for &parameter in &decision.unavailable_bounds {
        if facts.parameters.get(&parameter) != Some(&false) {
            let seen = Basis::now("this space's settings or evidence break the bound");
            facts.observe_bound(parameter, false, seen.clone());
            for (bound, name) in [
                (Param::KtMaxStaleness, basis::KT_FRESH),
                (Param::KtWitnessK, basis::KT_WITNESSED),
            ] {
                if bound == parameter {
                    facts.observe(name, false, seen.clone());
                }
            }
        }
    }
    if let Some((_, at)) = marks.burn {
        let limit = bounds.burn_sync_max_staleness();
        let fresh = at.is_fresh(ctx.now, limit);
        let seen = Basis::since("the burns this endpoint read", at, ctx.now).within(limit);
        facts.observe_bound(Param::BurnSyncMaxStaleness, fresh, seen.clone());
        if fresh {
            // This endpoint is current. What the others read is theirs to know.
            let mut seen = seen;
            seen.seen = "this endpoint is current; no endpoint reports when another one last read the burns".into();
            facts.unknown(basis::BURN_SYNCED, seen);
        } else {
            facts.observe(basis::BURN_SYNCED, false, seen);
        }
    } else {
        let seen = Basis::now("no burns were read from the server yet");
        facts.unknown(basis::BURN_SYNCED, seen.clone());
        facts.unknown_bound(Param::BurnSyncMaxStaleness, seen);
    }
    // A custodian reads the revocations of its own secrets, and says so itself.
    if !facts
        .parameters
        .contains_key(&Param::RevocationFeedFreshness)
    {
        if let Some((_, at)) = marks.revocation {
            let limit = bounds.revocation_feed_freshness();
            facts.observe_bound(
                Param::RevocationFeedFreshness,
                at.is_fresh(ctx.now, limit),
                Basis::since("the revocations this endpoint read", at, ctx.now).within(limit),
            );
        } else {
            facts.unknown_bound(
                Param::RevocationFeedFreshness,
                Basis::now("no revocations were read from the server yet"),
            );
        }
    }
    crate::conditions::direct(&mut facts, record);
    let open = |path| decision.open_paths.iter().any(|p| p.path == Some(path));
    // An incomplete roster or a missing declaration cannot certify a closed path.
    let admission_known = !labels.roster.is_empty()
        && labels
            .roster
            .iter()
            .all(|m| m.admission.path != crate::label_state::MISSING_ADMISSION);
    let sequencer = crate::sequencer::key(ctx, record.space)?;
    let declared = crate::operator_labels::observations(ctx, record.space)?
        .iter()
        .any(|statement| statement.verify(&sequencer).is_ok());
    let host_admits = open(HostSatisfiableAdmission) || open(FraudulentDevice);
    if open(FraudulentDevice) || admission_known && (host_admits || declared) {
        facts.observe(
            basis::HOST_INDEPENDENT,
            !host_admits,
            Basis::now(if host_admits {
                "the host alone could have admitted a device of this space"
            } else {
                "every admission held here needed somebody beside the host, by its own signed statement of what it runs"
            }),
        );
    } else {
        facts.unknown(
            basis::HOST_INDEPENDENT,
            Basis::now(if admission_known {
                "the server's signed statement of what it runs is not held here"
            } else {
                "how some device was admitted is not held here"
            }),
        );
    }
    if labels.broker_readable || open(HostOperatedPlaintextService) {
        facts.observe(
            basis::NO_HOST_PATH,
            false,
            Basis::now("the host runs the space's server in clear or a service that reads it"),
        );
    } else if declared {
        facts.unknown(
            basis::NO_HOST_PATH,
            Basis::now("no such path is declared; an undeclared one cannot be seen from here"),
        );
    } else {
        facts.unknown(
            basis::NO_HOST_PATH,
            Basis::now("the server's signed statement of what it runs is not held here"),
        );
    }
    if labels.operator.declares_release_signer || labels.release_trust_independent {
        facts.observe(
            basis::RELEASE_INDEPENDENT,
            !open(HostServedClient),
            Basis::now(if labels.operator.declares_release_signer {
                "the host's signed statement names it as a signer of releases"
            } else {
                "the release signers trusted here are none of the host's"
            }),
        );
    } else {
        facts.unknown(
            basis::RELEASE_INDEPENDENT,
            Basis::now("who signs this program's releases was not checked here"),
        );
    }
    Ok(facts)
}

pub(crate) fn disclosures(
    ctx: &Ctx<'_>,
    held: &crate::receive::MessageRecord,
) -> Result<DisclosureAnswer> {
    let message = held.reference();
    let thread = held.header.statement.thread;
    // The effect and the exposed object can live in different spaces.
    // Never apply a private carrier's thread or whole-space entries to the source.
    let me = ctx.principal()?;
    let mut carriers = std::collections::BTreeSet::from([message.space]);
    let mut declared = Vec::new();
    for (_, intent) in ctx
        .tx
        .scan::<rtk_proto::Signed<rtk_proto::DisclosureIntent>>("disclosure-intent", &[])?
    {
        if intent.statement.object == rtk_proto::DisclosedObject::Message(message) {
            carriers.insert(intent.statement.space);
            if intent.statement.space == message.space
                && intent.statement.path == rtk_proto::DisclosurePath::Webhook
            {
                declared.push(intent);
            }
        }
    }
    let mut observations = Vec::new();
    let mut sinks = Vec::new();
    let period = ctx.operational()?.ledger_detail_retention;
    let mut paths = Vec::new();
    let mut entries = Vec::new();
    let mut unknown_link_scope = false;
    for space in carriers {
        let Some(record) = space::find(ctx.tx, space)? else {
            continue;
        };
        let member = record.policy.holds_at(me, "read", ctx.now);
        let inspect_disclosure = record.policy.holds_at(me, "inspect:disclosure", ctx.now);
        if !inspect_disclosure
            && (!member || matches!(held.status, crate::receive::MessageStatus::NotAddressed))
        {
            continue;
        }
        let (mut ledger, _) = crate::label_state::ledger(ctx.tx, space)?;
        crate::links::observe(ctx, space, &mut ledger)?;
        observations.extend(ledger.broker_observation_views());
        for entry in ledger.entries() {
            let intent = entry.intent();
            if space != message.space
                && intent.object != rtk_proto::DisclosedObject::Message(message)
            {
                continue;
            }
            let applies = match &intent.object {
                rtk_proto::DisclosedObject::Message(target) => *target == message,
                rtk_proto::DisclosedObject::ThreadRange {
                    thread: range,
                    from,
                    to,
                } => *range == thread && (*from..=*to).contains(&message.seq),
                rtk_proto::DisclosedObject::Space => match &intent.path {
                    rtk_proto::DisclosurePath::HostEnlistment(_)
                    | rtk_proto::DisclosurePath::HostIngest => false,
                    rtk_proto::DisclosurePath::Link(level) => {
                        let included = crate::links::includes_message(
                            ctx.tx,
                            intent,
                            *level,
                            entry.exported_object(),
                            message,
                        )?;
                        unknown_link_scope |= included.is_none() && entry.counts_as_exposure();
                        included == Some(true)
                    }
                    _ => true,
                },
            };
            if !applies {
                continue;
            }
            let access = crate::ledger_retention::access(ctx, intent)?;
            if !access.permits() {
                continue;
            }
            let mut view = ledger
                .visible_entry(intent.ledger_id, access)
                .map_err(|error| SdkError::Outcome(error.outcome()))?;
            // Narrow the display copy only. The signed intent stays unchanged.
            if matches!(intent.path, rtk_proto::DisclosurePath::Link(_)) {
                view.intent.object = rtk_proto::DisclosedObject::Message(message);
            }
            let retention = entry.retention(ctx.now, None);
            let expired = retention
                .final_at
                .zip(retention.exposure_end)
                .is_some_and(|(a, b)| a.max(b).saturating_add(period) <= ctx.now);
            if !expired && let Some(object) = view.exported_object {
                use rtk_labels::ledger::ExportedObjectId;
                let name = match object {
                    ExportedObjectId::Link(link) => {
                        let count = crate::links::redemption_count(ctx, space, link)?;
                        format!("holders of link {link} ({count} recorded redemption requests)")
                    }
                    ExportedObjectId::Registration(id) => {
                        crate::registrations::recipient(ctx, space, id)?
                    }
                };
                sinks.push((entries.len(), name));
            } else if matches!(intent.recipient_class, rtk_proto::RecipientClass::NamedSink)
                && let Ok(rtk_labels::DetailView::Full(sink)) =
                    crate::ledger_retention::detail(ctx, space, intent.ledger_id)
            {
                let name = sink
                    .url
                    .split(['?', '#'])
                    .next()
                    .filter(|s| !s.is_empty())
                    .unwrap_or(&sink.identity);
                sinks.push((entries.len(), format!("named sink {name}")));
            }
            entries.push(view);
            if entry.counts_as_exposure() {
                paths.push(intent.path.clone());
            }
        }
    }
    // A member may have only the executor's sealed declaration.
    // A matching attempt in a readable carrier supersedes that copy.
    for signed in declared {
        let intent = &signed.statement;
        if entries
            .iter()
            .any(|e| e.intent.ledger_id == intent.ledger_id && e.intent.actor == intent.actor)
            || matches!(held.status, crate::receive::MessageStatus::NotAddressed)
        {
            continue;
        }
        signed.verify(&crate::evidence::historical_signer(
            ctx,
            intent.actor,
            &signed,
        )?)?;
        paths.push(intent.path.clone());
        entries.push(rtk_labels::ledger::DisclosureEntryView {
            intent: signed.statement,
            exported_object: None,
            state: rtk_proto::DisclosureState::Possible,
            revoked_at: None,
            resolution: None,
        });
    }
    let mut answer = DisclosureAnswer::new(&entries, observations);
    for (index, name) in sinks {
        if let Some(line) = answer.declared.get_mut(index) {
            line.recipient_class = name;
        }
    }
    if crate::derivation::pending_deletion(ctx, message)? {
        answer.limits.push("Projection deletion is pending. No destination burn has been verified here. After a change of source sequencer the projector can confirm the burn using its checked source history.".into());
    } else if crate::derivation::check_failed(ctx, message)? {
        answer.limits.push("The projection source could not be checked. The last verified answer expires on its original schedule.".into());
    }
    if unknown_link_scope {
        answer.limits.push("It is unknown whether this message was included in a link whose source selection is unavailable here.".into());
    }
    answer
        .limits
        .extend(crate::operator_labels::storage_facts(ctx, message.space)?);
    answer
        .limits
        .push("A burn cannot recall these copies if made. Other exposures may be unknown.".into());
    if held.header.statement.file_commitment.is_some() {
        answer
            .limits
            .push(rtk_retention::limits::FILES_REMAIN.into());
    }
    let limits = rtk_retention::limits::applicable(
        &held.header.statement.kind,
        crate::burn::quoted(ctx.tx, message)?,
        &paths,
    );
    answer.limits.extend(limits.into_iter().map(str::to_owned));
    answer
        .limits
        .push(rtk_retention::limits::CHAIN_LIMIT.into());
    answer
        .limits
        .push(rtk_retention::limits::WITHHOLDING_LIMIT.into());
    Ok(answer)
}
