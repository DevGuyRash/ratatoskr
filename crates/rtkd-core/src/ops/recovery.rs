//! What stops work in a space and how its members go on (PRD §4.6, §7.7, §19, §20.1).
use super::*;
use rtk_api::dto::{
    BrokerRegressionView, ContradictionView, EvidenceGapView, ForkFault, RecoveredFromView,
    RecoveryHandover, RegressionScope, SpaceRecoverRequest, SpaceRecoverResult, SpaceRecoveryView,
};
use rtk_sdk::{Acknowledge, RecoveryAnswer, RecoveryInvitation, Welcome};
use serde::{Serialize, de::DeserializeOwned};

/// What a person does about a loss in the broker's record of this device, which holds everything.
pub(crate) const DEVICE_LOSS: &str = "PRD §4.6, §19: the server's record of this device is older than the device itself, as after a restore from a backup. Nothing is sent in any space, and what you write waits here. If whoever runs the server says that it was restored, take the loss with `rtk space recover --args '{\"step\":\"acknowledge-regression\"}'`: it shows what was lost, and `rtk confirm` goes on.";

/// What is left to do in a space that the server knows nothing of any more.
const SPACE_LOST: &str = "If whoever runs the server says that it was restored from a backup and that this space is lost for good, take the loss with `rtk space recover --args '{\"step\":\"acknowledge-regression\",\"space\":\"SPACE\"}'` and go on with the members in a new space. What this device holds of this one stays readable here.";

/// The longest text one member hands another. An invitation carries the new space's policy and
/// who goes on; a welcome carries the group's whole roster.
const MAX_TEXT: usize = 768 * 1024;

pub(super) fn text<T: Serialize>(value: &T) -> Result<String> {
    let text = data_encoding::BASE64.encode(&rtk_codec::to_vec(value).map_err(domain)?);
    if text.len() > MAX_TEXT {
        return Err(Error::refused(
            Outcome::Overloaded,
            "This recovery handover exceeds 768 KiB. Keep the complete records. Do not truncate a signed report or omit a voter.",
        ));
    }
    Ok(text)
}
pub(super) fn parse<T: DeserializeOwned + Serialize>(text: &str, what: &'static str) -> Result<T> {
    if text.len() > MAX_TEXT * 2 {
        return Err(Error::malformed(what));
    }
    // A person may have wrapped or indented it.
    let text: String = text.split_whitespace().collect();
    let bytes = data_encoding::BASE64
        .decode(text.as_bytes())
        .map_err(|_| Error::malformed(what))?;
    rtk_codec::from_slice(&bytes).map_err(|_| Error::malformed(what))
}

pub(super) async fn dispatch(
    operation: OperationId,
    request: Request,
    context: Arc<DispatchContext>,
) -> Result<Value> {
    let endpoint = context.endpoint()?;
    match (operation, request) {
        (OperationId::SpaceSuccession, Request::SpaceSuccession(input)) => {
            let result = succession(operation, &context, &endpoint, input).await;
            context
                .changes
                .send_modify(|value| *value = value.wrapping_add(1));
            result
        }
        (OperationId::SpaceRecovery, Request::SpaceRecovery(input)) => {
            crate::api::completed(operation, status(endpoint.endpoint(), input.space).await?)
        }
        (OperationId::SpaceRecover, Request::SpaceRecover(input)) => {
            let answer = recover(operation, &context, &endpoint, input).await;
            context
                .changes
                .send_modify(|value| *value = value.wrapping_add(1));
            answer
        }
        _ => Err(Error::malformed("recovery operation mismatch")),
    }
}

async fn status(
    endpoint: &rtk_sdk::Endpoint,
    space: rtk_types::SpaceId,
) -> Result<SpaceRecoveryView> {
    let archive = endpoint.fresh_archive(space).await.map_err(fresh_error)?;
    let original = archive.as_ref().map_or(space, |a| a.plan.statement.space);
    let inspected = if archive.as_ref().is_some_and(|a| !a.active) {
        original
    } else {
        space
    };
    let trouble = endpoint.trouble(inspected).await.map_err(domain)?;
    let pending = match &trouble.contradiction {
        Some((fork, _)) => endpoint
            .pending_reinitialization(inspected, fork.evidence)
            .await
            .map_err(domain)?,
        None => None,
    };
    let only_inviter = endpoint
        .space_info(inspected)
        .await
        .map_err(domain)?
        .only_inviter;
    let prepared = archive.as_ref().filter(|a|!a.active).map(|a|rtk_api::dto::PreparedRecovery {
        name: a.name.clone(),
        members: a.plan.members.iter().copied().collect(),
        roles: a.roles.clone(),
        role_holders:a.role_holders.clone(),
        creator:a.creator,
        invitation_only:true,
        approval_threshold:a.approval_threshold as u64,
        guidance: "The members agreed. The new group is not serving yet. Read each message with its original space ID. Old links and drop boxes do not move. Ask their creators to review them. Keep unfinished actions and withdrawals with the old space.".into(),
    });
    let recovered_from = if let Some(a) = archive {
        Some(RecoveredFromView {
            lost: a.lost,
            voters: voters(&a.plan.statement),
            source: original,
            excluded: Vec::new(),
            agreed: a.plan.statement.anchor.seq,
            carried: a.carried,
        })
    } else {
        match endpoint
            .managed_policy(space)
            .await
            .map_err(domain)?
            .recovery
        {
            Some(recovery) => Some(RecoveredFromView {
                lost: None,
                voters: vec![],
                source: recovery.source,
                excluded: recovery.excluded.into_iter().collect(),
                agreed: recovery.checkpoint,
                carried: endpoint
                    .recovered_history(space)
                    .await
                    .map_err(domain)?
                    .into_iter()
                    .map(|(message, _)| message)
                    .collect(),
            }),
            None => None,
        }
    };
    let lost_files = endpoint
        .lost_files(original)
        .await
        .map_err(domain)?
        .map(|lost| rtk_api::dto::LostFilesView {
            withheld: lost.withheld,
            missing: lost.missing,
            guidance: "Some files of earlier messages were lost when the server changed or since then. The messages and all other files stay readable. The server cannot tell which files these are. Where a file does not open, ask whoever shared it to share it again. A copy already saved on a device stays there.".into(),
        });
    let server_records = trouble
        .broker_records
        .iter()
        .flat_map(|(first, second)| [first, second])
        .map(rtk_api::dto::Rce::new)
        .collect::<std::result::Result<_, _>>()
        .map_err(|_| Error::malformed("the server's records"))?;
    let nothing_known = format!("{} {SPACE_LOST}", super::ONLY_THE_SERVER_SAYS);
    Ok(SpaceRecoveryView {
        space,
        prepared,
        lost_files,
        later_changes: waiting_changes(endpoint, space).await?,
        contradiction: trouble.contradiction.map(|(fork, acknowledged_at)| {
            let behind = fork.kind == "missing-control";
            let details = match &fork.response {
                Some(rtk_sdk::ForkResponse::CustodianRevoked { custodian, .. }) => format!(
                    " The key: {}.",
                    data_encoding::HEXLOWER.encode(&custodian.to_bytes())
                ),
                Some(rtk_sdk::ForkResponse::ConflictingReservations { creator, handle }) => {
                    format!(" The secret: {handle}, of {creator}.")
                }
                _ => String::new(),
            };
            let (fault, mut guidance) = respond(fork.response);
            if behind && matches!(fault, ForkFault::Unattributed) {
                guidance = if only_inviter { BEHIND_ALONE } else { BEHIND }.into();
            }
            if fork.kind == rtk_sdk::EVIDENCE_CONFLICT {
                guidance = OTHER_EVIDENCE.into();
            }
            ContradictionView {
                evidence: fork.kind,
                evidence_digest: data_encoding::HEXLOWER.encode(&fork.evidence),
                fault,
                server_records,
                disputed_with: trouble.disputed_with.iter().copied().collect(),
                guidance: match pending {
                    Some(id) => format!("{guidance}{details} Pending proposal {id}. Use the propose step without members or carry to retrieve its invitations. Nobody has agreed yet by acknowledging the conflict."),
                    None => format!("{guidance}{details}"),
                },
                acknowledged_at,
            }
        }),
        broker_regressions: trouble
            .regressions
            .into_iter()
            .map(|(of, acknowledged_at)| BrokerRegressionView {
                guidance: match (of.space, acknowledged_at) {
                    (Some(_), None) if of.only_told() => "PRD §19: the server says that it was restored from a backup and lost messages of this space. This device has nothing the server lacks, but another member may. Nobody can write there, and what the server still has can be read. Other spaces go on, but no work with outside effects starts. Ask whoever runs the server whether there is a newer backup. If the record is lost for good, take the loss with `rtk space recover --args '{\"step\":\"acknowledge-regression\",\"space\":\"SPACE\"}'` and go on with the members in a new space. What this device holds of this one stays readable here.",
                    // The server showed nothing of the space at all.
                    (Some(_), None) if of.broker == 0 => &nothing_known,
                    (Some(_), None) => "PRD §4.6, §19: the server reported a shorter record of this space than this device had seen, as after a restore from a backup. Nothing is sent in this space, and new messages of others are not shown there. Other spaces go on, but no work with outside effects starts. Ask whoever runs the server whether the record comes back. This space resumes automatically only if this device can verify the missing entries. If the record is lost for good or this device saw only its signed length, take the loss with `rtk space recover --args '{\"step\":\"acknowledge-regression\",\"space\":\"SPACE\"}'` and go on with the members in a new space. What this device holds of this one stays readable here.",
                    (None, None) => DEVICE_LOSS,
                    (Some(_), Some(_)) if of.only_told() => "You accepted the loss the server reported. Unread messages the server still has can still arrive. What you write waits on this device while the space is closed. Other spaces go on. To continue the conversation now, start a new space with its members.",
                    (Some(_), Some(_)) => "PRD §19: this space can't go on here. Until this device can verify that the original record is back, what you write there waits on it, and new messages of others are not shown there. Other spaces go on. To go on without it, start a new space with its members: `rtk dm PRINCIPAL` for a conversation of two, `rtk space create` for a group. Then say again what the others may have missed.",
                    (None, Some(_)) => "PRD §4.6: the broker is told of this device's present state when it is attached again.",
                }
                .into(),
                scope: match of.space {
                    Some(_) => RegressionScope::Space,
                    None => RegressionScope::Device,
                },
                held: of.held,
                broker: of.broker,
                acknowledged_at,
            })
            .collect(),
        evidence_gaps: trouble
            .evidence_gaps
            .into_iter()
            .map(|(request, acknowledged_at)| EvidenceGapView {
                request,
                acknowledged_at,
            })
            .collect(),
        recovered_from,
    })
}

/// What a person reads where this device stopped because it is behind the members, or cannot tell.
const BEHIND: &str = "PRD §4.6, §7.7: this device never read something that was sent in this space, for example a changed role or an emergency stop, or was told a state of the space that another member contradicts. It stopped here so that it does not act on rights that may be gone. No other space is touched, and everything it holds stays readable. By itself it asks a member who may invite to let it in again, but none that `disputed_with` names. That takes one of them online; if it takes long, ask over another channel whether you are still a member. What waited to be sent here is not sent then, and what others write between the stop and the return stays unreadable on this device. To give the space up instead, run `rtk space leave`; you can be invited again like anybody else. If nobody can let you in, agree over another channel who goes on, and one of you runs `rtk space recover` with the step `propose` and names them in `members`.";

/// The same where only this person may invite, on this device alone (§4.6 step 4).
const BEHIND_ALONE: &str = "PRD §4.6, §7.7: this device never read something that was sent in this space, for example a changed role or an emergency stop, or was told a state of the space that another member contradicts. It stopped here so that it does not act on rights that may be gone. No other space is touched, and everything it holds stays readable. Only you may invite here, so nobody can let this device in again. What waited to be sent here is not sent. To go on, agree over another channel who goes on, and one of you runs `rtk space recover` with the step `propose` and names them in `members`: that starts a new space. If you give a second member `invite` there beforehand, this can't happen to you again. To give the space up instead, run `rtk space leave`.";

/// Nothing else stopped the space than another record of its work (§4.6, §7.7).
const OTHER_EVIDENCE: &str = "PRD §4.6, §7.7: the server's record of the work with outside effects in this space is not the one this device read before. After a restore from a backup that is honest: ask whoever runs the server, over another channel. Then run `rtk space recover` with the step `acknowledge-contradiction`. That takes the server's present record and the space goes on. Work that only the former record showed becomes `outcome-unknown: evidence-gap` and is not run again. Without a restore the server replaced the record, and the space needs a new one (§18.4). Until you decide, nothing is sent here, and what others write can be read.";

/// Absence of attribution is distinct from failure to read the proof.
async fn response(
    endpoint: &rtk_sdk::Endpoint,
    space: rtk_types::SpaceId,
) -> Result<(ForkFault, String)> {
    let trouble = endpoint.trouble(space).await.map_err(domain)?;
    let (fork, _) = trouble.contradiction.ok_or_else(|| {
        Error::refused(
            Outcome::PolicyInputStale,
            "The space changed. Check rtk space recovery again.",
        )
    })?;
    Ok(respond(fork.response))
}

fn respond(response: Option<rtk_sdk::ForkResponse>) -> (ForkFault, String) {
    match response {
        Some(rtk_sdk::ForkResponse::MemberReinitialize { member, checkpoint }) => (
            ForkFault::Member {
                principal: member,
                last_before: checkpoint,
            },
            "PRD §7.7: this member's own signature shows the conflict. The other members can go on in a new space without it: one of them runs `rtk space recover` with the step `propose`. Nothing after the last position before the fork carries over.".into(),
        ),
        Some(rtk_sdk::ForkResponse::BrokerSuccession {
            generation,
            checkpoint,
            broker,
        }) => (
            ForkFault::Broker {
                broker: data_encoding::HEXLOWER.encode(rtk_proto::BrokerId::from_key(&broker).as_bytes()),
                generation,
                last_before: checkpoint,
            },
            rtk_broker::succession::HistoryGap::Conflict { last_before: checkpoint.0 }.to_string(),
        ),
        Some(rtk_sdk::ForkResponse::CustodianRevoked {
            creator, handle, ..
        }) => (
            ForkFault::Custodian { creator, handle },
            "PRD §7.7: one custodian signed two uses of the same place in this secret's budget, so its state was rolled back or runs twice, and nobody can say how often the secret was used. Its key does not count any more on this device. Whoever created the secret has to rotate the credential at its source, that is at the service that issued it, before sharing it again. Whoever runs that custodian has to set up a new one with `rtkd recovery new-custodian`. Then agree over another channel who goes on: one of you runs `rtk space recover` with the step `propose` and names them in `members`.".into(),
        ),
        Some(rtk_sdk::ForkResponse::ConflictingReservations { .. }) => (
            ForkFault::Unattributed,
            "PRD §7.7: two custodians each say that they won the same use of this secret. That does not show who is wrong: the server may have shown them different histories. Whoever created the secret should rotate the credential at its source, that is at the service that issued it, because it was used more often than allowed. Compare over another channel what the other members see. Then one of you runs `rtk space recover` with the step `propose` and names in `members` everybody who goes on.".into(),
        ),
        None => (
            ForkFault::Unattributed,
            "PRD §7.7: the evidence does not show who conflicted, so who goes on is your decision. `disputed_with` lists whose statement or change this device disagreed with; that proves nothing against them. Compare over another channel what the other members see. Then one of you runs `rtk space recover` with the step `propose` and names in `members` everybody who goes on.".into(),
        ),
    }
}

async fn recover(
    operation: OperationId,
    context: &DispatchContext,
    runtime: &EndpointRuntime,
    step: SpaceRecoverRequest,
) -> Result<Value> {
    let endpoint = runtime.endpoint();
    let acknowledge = async |what| {
        let proposal = endpoint
            .propose_acknowledgment(what)
            .await
            .map_err(domain)?;
        crate::api::reported(
            operation,
            Outcome::CeremonyRequired,
            Some(proposal),
            Some("PRD §20.1: a human acknowledges this on a separate device"),
        )
    };
    match step {
        SpaceRecoverRequest::Decision { space, proof } => {
            let local = if let Some(text) = proof {
                let other: rtk_proto::Signed<rtk_broker::succession::Installed> =
                    parse(&text, "Give the signed decision from the other device.")?;
                if other.statement.0.space != space {
                    return Err(Error::refused(
                        Outcome::Fenced,
                        "Compare decisions for the same original space.",
                    ));
                }
                endpoint
                    .compare_installation(other)
                    .await
                    .map_err(fresh_error)?
            } else {
                endpoint.installation(space).await.map_err(fresh_error)?
            };
            crate::api::completed(
                operation,
                SpaceRecoverResult {
                    changes: Vec::new(),
                    voters: vec![],
                    space,
                    proposal: None,
                    handovers: handovers(vec![(runtime.principal(), local)])?,
                },
            )
        }
        SpaceRecoverRequest::RetireVote { space } => {
            let request = endpoint.retire_vote(space).await.map_err(fresh_error)?;
            crate::api::completed(
                operation,
                SpaceRecoverResult {
                    changes: Vec::new(),
                    voters: vec![],
                    space,
                    proposal: None,
                    handovers: handovers(vec![(runtime.principal(), request)])?,
                },
            )
        }
        SpaceRecoverRequest::RecordRetirement { receipt } => {
            let receipt = parse(
                &receipt,
                "Give the retirement from the server named by your vote.",
            )?;
            let space = endpoint
                .record_retirement(receipt)
                .await
                .map_err(fresh_error)?;
            crate::api::completed(
                operation,
                SpaceRecoverResult {
                    changes: Vec::new(),
                    voters: vec![],
                    space,
                    proposal: None,
                    handovers: vec![],
                },
            )
        }
        SpaceRecoverRequest::Rebuild {
            space,
            server,
            through,
        } => {
            runtime.require_succession_route()?;
            let server = data_encoding::HEXLOWER
                .decode(server.as_bytes())
                .ok()
                .and_then(|bytes| bytes.try_into().ok())
                .and_then(|bytes| rtk_crypto::VerifyingKey::from_bytes(&bytes).ok())
                .ok_or_else(|| {
                    Error::malformed(
                        "Ask the operator for the `key` that rtk operator succession prints without --space.",
                    )
                })?;
            let report = endpoint
                .rebuild_lost(space, server, through)
                .await
                .map_err(fresh_error)?;
            crate::api::completed(
                operation,
                SpaceRecoverResult {
                    changes: Vec::new(),
                    voters: report
                        .statement
                        .proposal
                        .selection
                        .voters
                        .iter()
                        .copied()
                        .collect(),
                    space,
                    proposal: None,
                    handovers: handovers(vec![(runtime.principal(), report)])?,
                },
            )
        }
        SpaceRecoverRequest::Missed { offer } => {
            let offer: rtk_proto::Signed<rtk_broker::succession::Offer> = parse(
                &offer,
                "Give the signed offer that the others went on with.",
            )?;
            let space = offer.statement.proposal.space;
            let account = endpoint
                .missed_changes(offer)
                .await
                .map_err(fresh_error)?
                .ok_or_else(|| {
                    Error::refused(
                        Outcome::CapabilityAbsent,
                        "This offer comes from a server that had the old stores, so no change is missing there.",
                    )
                })?;
            crate::api::completed(
                operation,
                SpaceRecoverResult {
                    changes: Vec::new(),
                    voters: vec![],
                    space,
                    proposal: None,
                    handovers: handovers(vec![(runtime.principal(), account)])?,
                },
            )
        }
        SpaceRecoverRequest::TakeMissed {
            space,
            changes,
            position,
            accept,
        } => {
            let list = match (changes, position) {
                (Some(text), None) => {
                    Missed::Brought(parse(&text, "Give the text from the missed step.")?)
                }
                (None, Some(position)) => Missed::Waiting(position),
                _ => {
                    return Err(Error::malformed(
                        "Give either the text from the missed step or the position of a list that waits.",
                    ));
                }
            };
            let changes = take_missed(runtime, space, list, accept).await?;
            crate::api::completed(
                operation,
                SpaceRecoverResult {
                    changes,
                    voters: vec![],
                    space,
                    proposal: None,
                    handovers: Vec::new(),
                },
            )
        }
        SpaceRecoverRequest::History { offer } => {
            runtime.require_succession_route()?;
            let offer: rtk_proto::Signed<rtk_broker::succession::Offer> =
                parse(&offer, "Give the replacement operator's signed offer.")?;
            let space = offer.statement.proposal.space;
            let later = endpoint
                .later_changes(offer.clone())
                .await
                .map_err(fresh_error)?;
            let history = match endpoint.succession_history(offer).await {
                Ok(history) => Some(history),
                // After a loss a member without a vote says which changes it knows of as well.
                Err(e) if later.is_some() && e.outcome() == Outcome::PolicyDenied => None,
                Err(e) => return Err(fresh_error(e)),
            };
            let person = runtime.principal();
            let text = match (history, later) {
                (Some(history), None) => handovers(vec![(person, history)])?,
                (history, later) => handovers(vec![(person, Known { history, later })])?,
            };
            crate::api::completed(
                operation,
                SpaceRecoverResult {
                    changes: Vec::new(),
                    voters: vec![],
                    space,
                    proposal: None,
                    handovers: text,
                },
            )
        }
        SpaceRecoverRequest::Appoint {
            offer,
            reports,
            members,
            agreements,
        } => {
            let members = members
                .map(|names| {
                    let count = names.len();
                    let chosen: std::collections::BTreeSet<_> = names.into_iter().collect();
                    if chosen.len() != count {
                        return Err(Error::malformed("Name each continuing member once."));
                    }
                    Ok(chosen)
                })
                .transpose()?;
            runtime.require_succession_route()?;
            let offer = parse(&offer, "Give the replacement operator's signed offer.")?;
            let known = reports
                .iter()
                .map(|s| {
                    let what = "Give each voter's history text once.";
                    parse(s, what).or_else(|_| {
                        let history = Some(parse(s, what)?);
                        Ok(Known {
                            history,
                            later: None,
                        })
                    })
                })
                .collect::<Result<Vec<_>>>()?;
            let (mut reports, mut later) = (Vec::new(), Vec::new());
            for known in known {
                reports.extend(known.history);
                later.extend(known.later);
            }
            let draft = rtk_sdk::FreshDraft {
                offer,
                reports,
                later,
                members,
            };
            let Some(agreements) = agreements else {
                let plan = endpoint
                    .draft_fresh(draft.clone())
                    .await
                    .map_err(fresh_error)?;
                return crate::api::completed(
                    operation,
                    SpaceRecoverResult {
                        changes: Vec::new(),
                        voters: vec![],
                        space: plan.destination,
                        proposal: None,
                        handovers: handovers(vec![(runtime.principal(), draft)])?,
                    },
                );
            };
            let agreements = agreements
                .iter()
                .map(|s| parse(s, "Give each member's agreement to the draft once."))
                .collect::<Result<_>>()?;
            let (plan, vote) = endpoint
                .appoint_fresh(draft, agreements)
                .await
                .map_err(fresh_error)?;
            let (proposal, handovers) = match vote {
                Ok(ballot) => (None, handovers(vec![(runtime.principal(), ballot)])?),
                Err(proposal) => (Some(proposal), Vec::new()),
            };
            crate::api::completed(
                operation,
                SpaceRecoverResult {
                    changes: Vec::new(),
                    voters: vec![],
                    space: plan.destination,
                    proposal,
                    handovers,
                },
            )
        }
        SpaceRecoverRequest::Certify { offer, ballots } => {
            runtime.require_succession_route()?;
            let offer = parse(&offer, "Give the replacement operator's signed offer.")?;
            let ballots = ballots
                .iter()
                .map(|s| parse(s, "Give each voter's confirmed ballot once."))
                .collect::<Result<_>>()?;
            let (plan, certificate) = endpoint
                .certify_fresh(rtk_broker::succession::fresh::Certificate { offer, ballots })
                .await
                .map_err(fresh_error)?;
            crate::api::completed(
                operation,
                SpaceRecoverResult {
                    changes: Vec::new(),
                    voters: vec![],
                    space: plan.destination,
                    proposal: None,
                    handovers: handovers(vec![(runtime.principal(), certificate)])?,
                },
            )
        }
        SpaceRecoverRequest::Appointed { space } => {
            let (plan, certificate) = endpoint.appointed_space(space).await.map_err(fresh_error)?;
            crate::api::completed(
                operation,
                SpaceRecoverResult {
                    changes: Vec::new(),
                    voters: vec![],
                    space: plan.destination,
                    proposal: None,
                    handovers: handovers(vec![(runtime.principal(), certificate)])?,
                },
            )
        }
        SpaceRecoverRequest::Agree { certificate } => {
            let what = "Give the draft from appoint, the certificate from certify or the receipt from --open to renew your approval after retirement.";
            let (plan, decision) = match parse(&certificate, what) {
                Ok(draft) => endpoint.agree_draft(draft).await,
                Err(_) => match parse(&certificate, what) {
                    Ok(vote) => endpoint.agree_fresh(vote).await,
                    Err(_) => endpoint.renew_fresh(parse(&certificate, what)?).await,
                },
            }
            .map_err(fresh_error)?;
            let (proposal, handovers) = match decision {
                Ok(agreement) => (None, handovers(vec![(runtime.principal(), agreement)])?),
                Err(id) => (Some(id), vec![]),
            };
            crate::api::completed(
                operation,
                SpaceRecoverResult {
                    changes: Vec::new(),
                    voters: vec![],
                    space: plan.destination,
                    proposal,
                    handovers,
                },
            )
        }
        SpaceRecoverRequest::RecoverSpend { space, handle } => {
            use rtk_custodian::protocol::{GateAnswer, GateCall, SpendCut};
            let peer = context.custodian.as_ref().ok_or_else(|| {
                Error::refused(
                    Outcome::TargetUnavailable,
                    "recipient custodian unavailable",
                )
            })?;
            let (plan, _) = endpoint.appointed_space(space).await.map_err(fresh_error)?;
            if endpoint.retired_destination(space).await.map_err(domain)? != Some(plan.destination)
            {
                return Err(Error::refused(
                    Outcome::Fenced,
                    "Activate the agreed destination first.",
                ));
            }
            let cut = SpendCut {
                principal: runtime.principal(),
                handle,
                source: space,
                destination: plan.destination,
                anchor: plan.statement.anchor.seq,
                commitment: plan.statement.anchor.hash,
            };
            let mut items = Vec::new();
            let mut prior = None;
            let review = loop {
                let answer = peer
                    .gate(GateCall::RecoverSpend {
                        cut: cut.clone(),
                        items,
                    })
                    .await?;
                let review = match answer {
                    GateAnswer::SpendReview(review) => review,
                    GateAnswer::Refused(outcome) => {
                        return Err(Error::refused(
                            outcome,
                            "The custodian could not verify the original spend register.",
                        ));
                    }
                    _ => return Err(Error::malformed("spend register recovery reply")),
                };
                if review.through == cut.anchor && review.remaining.is_some() {
                    break review;
                }
                if prior.is_some_and(|seq| seq >= review.through) || review.through >= cut.anchor {
                    return Err(Error::refused(
                        Outcome::SecretBudgetUnreachable,
                        "Incomplete spend history.",
                    ));
                }
                prior = Some(review.through);
                items = crate::secret_register::page(endpoint, space, review.through, cut.anchor)
                    .await?;
            };
            let text = serde_json::json!({"source":space, "destination":plan.destination, "through":review.through,
                "remaining_at_anchor":review.remaining, "outcome_unknown":review.unknown,
                "reservation_attempts":review.attempts,
                "guidance":"The balance belongs to the retired space and cannot be spent here. No use was refunded. Match each listed position and attempt to the signed work report. Reconcile it as an unknown outside call. A position without a local attempt stays unknown. Do not repeat it."}).to_string();
            crate::api::completed(
                operation,
                SpaceRecoverResult {
                    changes: Vec::new(),
                    voters: vec![],
                    space,
                    proposal: None,
                    handovers: vec![RecoveryHandover {
                        to: runtime.principal(),
                        text,
                    }],
                },
            )
        }
        SpaceRecoverRequest::ResolveAttempt {
            space,
            request,
            attempt,
            resolution,
            work,
        } => {
            runtime.require_succession_route()?;
            let report = parse(&work, "Give the original operator’s signed work report.")?;
            let runner = rtk_sdk::EffectRunner::new(endpoint.clone());
            let settled = |error: rtk_sdk::SdkError| match error.outcome() {
                Outcome::CasConflict => Error::refused(
                    Outcome::CasConflict,
                    "This attempt is already settled another way, and that decision stands. Do not repeat the action.",
                ),
                _ => fresh_error(error),
            };
            if runner
                .decided_original(space, attempt)
                .await
                .map_err(domain)?
                && let Some(destination) =
                    endpoint.archive_holder(space).await.map_err(fresh_error)?
            {
                let client = runtime.sequencer_for(destination).await?;
                let receipt = runner
                    .resend_original(&client, space, request, attempt, resolution)
                    .await
                    .map_err(settled)?;
                return crate::api::completed(
                    operation,
                    SpaceRecoverResult {
                        changes: Vec::new(),
                        voters: vec![],
                        space,
                        proposal: None,
                        handovers: handovers(vec![(runtime.principal(), receipt)])?,
                    },
                );
            }
            let proposal = runner
                .review_original(space, request, attempt, resolution, report)
                .await
                .map_err(|error| match error.outcome() {
                    Outcome::NotFound => Error::refused(
                        Outcome::NotFound,
                        "This page of the work report does not list the attempt. Give the page that the operator's list names beside it.",
                    ),
                    Outcome::PolicyDenied => Error::refused(
                        Outcome::PolicyDenied,
                        "You need permission to reconcile in both conversations, and only an action that cannot be looked up is decided by a person. Use the reconcile step for the others.",
                    ),
                    _ => settled(error),
                })?;
            crate::api::reported(
                operation,
                Outcome::CeremonyRequired,
                Some(proposal),
                Some(
                    "Check the original evidence for this attempt. Confirm the decision separately. No call will be repeated.",
                ),
            )
        }
        SpaceRecoverRequest::Reconcile {
            space,
            request,
            work,
        } => {
            runtime.require_succession_route()?;
            let work = parse(
                &work,
                "Ask the new operator for the signed work report for this appointment.",
            )?;
            let runner = rtk_sdk::EffectRunner::new(endpoint.clone());
            let name = runner
                .original_operation(space, request)
                .await
                .map_err(domain)?;
            let extensions = runtime.extensions().ok();
            let entry = extensions.and_then(|e| e.e2_operation(&name));
            let contract = entry.and_then(|op| {
                Some((
                    name.as_str(),
                    op.outcome_lookup.as_deref()?,
                    op.external_retention?,
                ))
            });
            runner
                .check_original(space, request, work, contract, async |permit| {
                    extensions?.original_receipt(entry?, permit).await
                })
                .await
                .map_err(fresh_error)?;
            let handovers = if let Some(destination) =
                endpoint.archive_holder(space).await.map_err(fresh_error)?
            {
                let client = runtime.sequencer_for(destination).await?;
                let receipt = runner
                    .settle_original(&client, space, request)
                    .await
                    .map_err(|e|match e.outcome(){
                        Outcome::Fenced | Outcome::JournalUnavailable | Outcome::HeaderMismatch=> Error::refused(e.outcome(),"Keep the original attempt. Ask the replacement operator to restore the original evidence journal and check its appointment, then repeat reconcile."),
                        Outcome::NotAdmitted | Outcome::PolicyDenied=>Error::refused(e.outcome(),"The original executor must still be a member with permission to reconcile in both spaces. Keep this request open and ask its administrator to check those rights."),
                        _=>domain(e)
                    })?;
                handovers(vec![(runtime.principal(), receipt)])?
            } else {
                vec![]
            };
            crate::api::completed(
                operation,
                SpaceRecoverResult {
                    changes: Vec::new(),
                    voters: vec![],
                    space,
                    proposal: None,
                    handovers,
                },
            )
        }
        SpaceRecoverRequest::Assemble {
            certificate,
            agreements,
        } => {
            let certificate = parse(
                &certificate,
                "Give the quorum's certificate from the certify step.",
            )?;
            let agreements = agreements
                .iter()
                .map(|a| parse(a, "Give each member's own confirmed agreement."))
                .collect::<Result<_>>()?;
            let mut assembly = rtk_broker::succession::fresh::Assembly {
                certificate,
                agreements,
            };
            assembly.agreements.sort_by_key(|a| a.statement.principal);
            // This text is for the operator, who learns nothing of the members' sealed rules.
            let mut shown = assembly.clone();
            for ballot in &mut shown.certificate.ballots {
                ballot.later.clear();
            }
            let output = handovers(vec![(runtime.principal(), &shown)])?;
            let plan = endpoint.assemble_fresh(assembly.certificate,assembly.agreements).await.map_err(|e| {
                if e.outcome() == Outcome::PolicyDenied {
                    Error::refused(Outcome::PolicyDenied,"Ask each named member, including yourself, for one current agreement with this certificate. A vote cannot enrol another person.")
                } else { fresh_error(e) }
            })?;
            crate::api::completed(
                operation,
                SpaceRecoverResult {
                    changes: Vec::new(),
                    voters: vec![],
                    space: plan.destination,
                    proposal: None,
                    handovers: output,
                },
            )
        }
        SpaceRecoverRequest::Invitations { space } => {
            runtime.require_succession_route()?;
            let invitations=endpoint.fresh_invitations(space).await.map_err(|e|match e.outcome() {
                Outcome::PolicyDenied|Outcome::NotAdmitted=>Error::refused(e.outcome(),"Ask the organizer named in the appointment. Only that member’s agreeing device can issue these invitations."),
                Outcome::NotFound=>Error::refused(e.outcome(),"Collect every named person's agreement and run assemble on the organizer's device first."),
                _=>fresh_error(e),
            })?;
            crate::api::completed(
                operation,
                SpaceRecoverResult {
                    changes: Vec::new(),
                    voters: vec![],
                    space,
                    proposal: None,
                    handovers: handovers(invitations)?,
                },
            )
        }
        SpaceRecoverRequest::Admit { offer, work } => {
            runtime.require_succession_route()?;
            let offer: rtk_sdk::JoinOffer =
                parse(&offer, "Give the member's answer from consent.")?;
            let space = offer.invitation.statement.space;
            let person = offer.certificate.statement.principal;
            if let Some(work) = &work {
                take_lost_home(endpoint, space, work).await?;
            }
            let client = runtime.sequencer_for(space).await?;
            let mut admission = endpoint.admit_fresh(&client, offer.clone()).await;
            if matches!(&admission, Err(e) if e.outcome() == Outcome::PolicyInputStale)
                && endpoint
                    .opening_home_due(space, person)
                    .await
                    .map_err(fresh_error)?
            {
                runtime.refresh_opening_home(space, Some(person)).await?;
                admission = endpoint.admit_fresh(&client, offer).await;
            }
            let welcome=admission.map_err(|e| match e.outcome(){
                _ if e.explanation().is_some() => fresh_error(e),
                Outcome::PolicyInputStale => Error::refused(e.outcome(),"Ask the operator for current authority feeds and verified member records. Wait for the replacement to connect, then repeat admit."),
                Outcome::NotAdmitted|Outcome::PolicyDenied=>Error::refused(e.outcome(),"Use a current consent from the exact device on the agreed list. A removed person cannot reuse this appointment."),
                _=>domain(e)
            })?;
            crate::api::completed(
                operation,
                SpaceRecoverResult {
                    changes: Vec::new(),
                    voters: vec![],
                    space,
                    proposal: None,
                    handovers: handovers(vec![(person, welcome)])?,
                },
            )
        }
        SpaceRecoverRequest::Enter { receipt, welcome } => {
            runtime.require_succession_route()?;
            let receipt: rtk_proto::Signed<rtk_broker::succession::fresh::Receipt> =
                parse(&receipt, "Give the appointed server's receipt from --open.")?;
            let welcome = parse(
                &welcome,
                "Give the Welcome for your device returned by admit.",
            )?;
            let voters = voters(&receipt.statement.installed.statement.0);
            let space = endpoint
                .enter_fresh(receipt, welcome)
                .await
                .map_err(fresh_error)?;
            crate::api::completed(
                operation,
                SpaceRecoverResult {
                    changes: Vec::new(),
                    voters,
                    space,
                    proposal: None,
                    handovers: Vec::new(),
                },
            )
        }
        SpaceRecoverRequest::Activate { receipt } => {
            runtime.require_succession_route()?;
            let receipt: rtk_proto::Signed<rtk_broker::succession::fresh::Receipt> = parse(
                &receipt,
                "Give the receipt returned by the appointed server's --open step.",
            )?;
            let voters = voters(&receipt.statement.installed.statement.0);
            let space = endpoint
                .activate_fresh(receipt)
                .await
                .map_err(fresh_error)?;
            crate::api::completed(
                operation,
                SpaceRecoverResult {
                    changes: Vec::new(),
                    voters,
                    space,
                    proposal: None,
                    handovers: vec![],
                },
            )
        }
        SpaceRecoverRequest::Opening { space, work } => {
            runtime.require_succession_route()?;
            if let Some(work) = &work {
                take_lost_home(endpoint, space, work).await?;
            }
            let mut result = endpoint.fresh_opening(space).await;
            if matches!(&result, Err(e) if e.outcome() == Outcome::PolicyInputStale) {
                runtime.refresh_opening_home(space, None).await?;
                result = endpoint.fresh_opening(space).await;
            }
            let opening = result.map_err(|e| match e.outcome() {
                Outcome::NotFound => Error::refused(e.outcome(), "Run invitations on the organizer's device before requesting the opening."),
                Outcome::PolicyDenied | Outcome::NotAdmitted => Error::refused(e.outcome(), "Ask the organizer named in the confirmation to run opening on the device that agreed to this membership."),
                _=>fresh_error(e),
            })?;
            crate::api::completed(
                operation,
                SpaceRecoverResult {
                    changes: Vec::new(),
                    voters: vec![],
                    space,
                    proposal: None,
                    handovers: handovers(vec![(runtime.principal(), opening)])?,
                },
            )
        }
        SpaceRecoverRequest::Consent { invitation } => {
            runtime.require_succession_route()?;
            let letter: rtk_proto::Signed<rtk_sdk::Invitation> = parse(
                &invitation,
                "Give this device's own invitation from the invitations step.",
            )?;
            let space = letter.statement.space;
            let who = letter.statement.inviter;
            let offer=endpoint.consent_fresh(letter).await.map_err(|e|match e.outcome(){
                Outcome::NotAdmitted=>Error::refused(e.outcome(),"Assemble this appointment on the device that agreed. Ask the organizer for a current invitation addressed to you."),
                Outcome::DeclinedByRecipientPolicy=>Error::refused(e.outcome(),"Your current consent rules decline this invitation. No join consent was issued."),
                Outcome::CeremonyRequired=>Error::refused(e.outcome(),"Your approval has expired. Repeat agree on this device and confirm separately. Use a renewed certificate before retirement or the receipt from --open afterwards. Then repeat consent. The other members need not agree again."),
                _=>fresh_error(e)
            })?;
            crate::api::completed(
                operation,
                SpaceRecoverResult {
                    changes: Vec::new(),
                    voters: vec![],
                    space,
                    proposal: None,
                    handovers: handovers(vec![(who, offer)])?,
                },
            )
        }
        SpaceRecoverRequest::AcknowledgeContradiction { space } => {
            acknowledge(Acknowledge::Contradiction(space)).await
        }
        SpaceRecoverRequest::AcknowledgeEvidenceGap { space, request } => {
            acknowledge(Acknowledge::EvidenceGap(space, request)).await
        }
        SpaceRecoverRequest::AcknowledgeRegression { space } => {
            acknowledge(Acknowledge::Regression(space)).await
        }
        SpaceRecoverRequest::Propose {
            space,
            members,
            carry,
        } => {
            let me = runtime.principal();
            let source = endpoint.space_info(space).await.map_err(domain)?;
            if source.state != rtk_sdk::SpaceState::Contradicted {
                return crate::api::reported(
                    operation,
                    Outcome::PolicyDenied,
                    None,
                    Some(
                        "PRD §7.7: this space is not stopped here; `rtk space create` starts another one",
                    ),
                );
            }
            let (fault, reason) = response(endpoint, space).await?;
            match fault {
                ForkFault::Broker { .. } => {
                    return crate::api::reported(operation, Outcome::Fenced, None, Some(&reason));
                }
                ForkFault::Unattributed | ForkFault::Custodian { .. } if members.is_none() => {
                    return crate::api::reported(
                        operation,
                        Outcome::PolicyDenied,
                        None,
                        Some(&reason),
                    );
                }
                _ => {}
            }
            let members: Option<std::collections::BTreeSet<_>> =
                members.map(|members| members.into_iter().chain([me]).collect());
            // Whoever is left alone goes on alone: no other template describes that.
            let alone = match &members {
                Some(members) => members.len() == 1,
                None => source.members.len() <= 2,
            };
            let template = rtk_policy::TemplateDocument::builtin(if alone {
                rtk_policy::SpaceTemplate::Solo
            } else {
                source.template
            });
            let proposed = endpoint
                .propose_reinitialization(space, members, carry, template)
                .await
                .map_err(domain)?;
            crate::api::completed(
                operation,
                SpaceRecoverResult {
                    changes: Vec::new(),
                    voters: vec![],
                    space: proposed.plan.destination,
                    proposal: Some(proposed.proposal),
                    handovers: handovers(proposed.invitations)?,
                },
            )
        }
        SpaceRecoverRequest::Answer { invitation } => {
            let invited: RecoveryInvitation = parse(&invitation, "recovery invitation")?;
            let (space, to) = (
                invited.plan.destination,
                invited.invitation.statement.inviter,
            );
            let answer = endpoint
                .answer_reinitialization(invited)
                .await
                .map_err(domain)?;
            crate::api::completed(
                operation,
                SpaceRecoverResult {
                    changes: Vec::new(),
                    voters: vec![],
                    space,
                    proposal: None,
                    handovers: handovers(vec![(to, answer)])?,
                },
            )
        }
        SpaceRecoverRequest::Complete { space, answers } => {
            let answers = answers
                .iter()
                .map(|answer| parse::<RecoveryAnswer>(answer, "recovery answer"))
                .collect::<Result<Vec<_>>>()?;
            let client = runtime.sequencer().await?;
            let welcomes = endpoint
                .complete_reinitialization(&client, space, answers)
                .await
                .map_err(domain)?;
            crate::api::completed(
                operation,
                SpaceRecoverResult {
                    changes: Vec::new(),
                    voters: vec![],
                    space,
                    proposal: None,
                    handovers: handovers(welcomes)?,
                },
            )
        }
        SpaceRecoverRequest::Join { welcome } => {
            let welcome: Welcome = parse(&welcome, "recovery welcome")?;
            let space = endpoint.join_reinitialized(welcome).await.map_err(domain)?;
            if let Ok(client) = runtime.sequencer().await {
                client.flush();
            }
            crate::api::completed(
                operation,
                SpaceRecoverResult {
                    changes: Vec::new(),
                    voters: vec![],
                    space,
                    proposal: None,
                    handovers: Vec::new(),
                },
            )
        }
    }
}

/// Keep the check of this device by the operator who took over from the organizer's lost home.
async fn take_lost_home(
    endpoint: &rtk_sdk::Endpoint,
    space: rtk_types::SpaceId,
    work: &str,
) -> Result<()> {
    let work = parse(work, "Give the operator's result of --agreements.")?;
    endpoint.take_lost_home(space, work).await.map_err(|e| {
        Error::refused(
            e.outcome(),
            "The operator's check of this device is missing, too old, or not the one that counts. Have the operator repeat --agreements and use that result within a few minutes. If your organization's home server still answers, leave it out.",
        )
    })
}

fn handovers<T: Serialize>(
    items: Vec<(rtk_types::PrincipalId, T)>,
) -> Result<Vec<RecoveryHandover>> {
    items
        .iter()
        .map(|(to, item)| {
            Ok(RecoveryHandover {
                to: *to,
                text: text(item)?,
            })
        })
        .collect()
}

/// Complete a ceremony about recovering a space; nothing when the proposal is about another
/// matter.
pub(super) async fn confirm(
    operation: OperationId,
    runtime: &EndpointRuntime,
    proposal: &rtk_proto::Proposal,
    confirmation: &rtk_proto::Signed<rtk_proto::CeremonyConfirmation>,
    config: &ConfigStore,
) -> Result<Option<Value>> {
    use rtk_sdk::TypedDecision;
    let endpoint = runtime.endpoint();
    let decision = rtk_sdk::proposal_decision(proposal).map_err(domain)?;
    let prepare = matches!(decision, TypedDecision::AcknowledgeContradiction(_))
        && config.active()?.propose_after_contradiction();
    let space = match &decision {
        TypedDecision::AcknowledgeContradiction(decision) => Some(decision.space),
        TypedDecision::AcknowledgeEvidenceGap(decision) => Some(decision.space),
        TypedDecision::AcknowledgeRegression(decision) => decision.space,
        TypedDecision::Reinitialize(decision) => Some(decision.plan.source),
        TypedDecision::FreshAppointment(plan, _) | TypedDecision::FreshMembership(plan, _) => {
            if matches!(&decision, TypedDecision::FreshMembership(..)) {
                endpoint
                    .confirm_membership(proposal.id, confirmation.clone())
                    .await
                    .map_err(fresh_error)?;
            } else {
                endpoint
                    .confirm_fresh(proposal.id, confirmation.clone())
                    .await
                    .map_err(fresh_error)?;
            }
            let info = endpoint
                .space_info(plan.statement.space)
                .await
                .map_err(domain)?;
            return crate::api::completed(
                operation,
                rtk_api::dto::Committed {
                    generation: info.policy_generation,
                    seq: info.cursor,
                },
            )
            .map(Some);
        }
        TypedDecision::Succession { statement, .. } => {
            endpoint
                .confirm_succession(proposal.id, confirmation.clone())
                .await
                .map_err(|error| {
                    if let Some(reason) = error.explanation() {
                        return Error::Explained { outcome: error.outcome(), reason };
                    }
                    let reason = match error.outcome() {
                        Outcome::SeparationRequired => {
                            "Use rtkd device confirm on your own separate device and give its answer to rtk confirm --args @FILE. A shared shell cannot approve a takeover."
                        }
                        Outcome::DeclinedByRecipientPolicy => {
                            "You declined the takeover. Your vote was not issued."
                        }
                        _ => {
                            "The checkpoint or this device changed. Ask the operator for a current offer and review it again on a separate device."
                        }
                    };
                    Error::refused(error.outcome(), reason)
                })?;
            let committed = if endpoint
                .spaces()
                .await
                .map_err(domain)?
                .contains(&statement.space)
            {
                let info = endpoint.space_info(statement.space).await.map_err(domain)?;
                rtk_api::dto::Committed {
                    generation: info.policy_generation,
                    seq: info.cursor,
                }
            } else {
                rtk_api::dto::Committed {
                    generation: statement.generation,
                    seq: statement.anchor.seq,
                }
            };
            return crate::api::completed(operation, committed).map(Some);
        }
        _ => return Ok(None),
    };
    let held = endpoint.broker_regressed();
    endpoint
        .confirm_recovery(proposal.id, confirmation.clone())
        .await
        .map_err(domain)?;
    // What was held for the broker's lost record goes out in a new session.
    if held
        && !endpoint.broker_regressed()
        && let Ok(client) = runtime.sequencer().await
    {
        client.reconnect();
    }
    let Some(space) = space else {
        return crate::api::reported(
            operation,
            Outcome::DurablyQueued,
            None,
            Some("the broker is told of this device's present state when it is attached again"),
        )
        .map(Some);
    };
    let info = endpoint.space_info(space).await.map_err(domain)?;
    // Acknowledgment stands even if a fresh plan cannot be prepared yet.
    // Only a member's own conflicting signatures justify automatic exclusion.
    if prepare
        && matches!(
            endpoint.fork_response(space).await,
            Ok(rtk_sdk::ForkResponse::MemberReinitialize { .. })
        )
    {
        let template = if info.members.len() <= 2 {
            rtk_policy::SpaceTemplate::Solo
        } else {
            info.template
        };
        let template = rtk_policy::TemplateDocument::builtin(template);
        if let Err(error) = endpoint
            .propose_reinitialization(space, None, Vec::new(), template)
            .await
        {
            rtk_env::log::note!(
                Warn,
                rtk_env::log::Step::Control,
                "recovery proposal unavailable after acknowledgment",
                space,
                outcome = error.outcome()
            );
        }
    }
    crate::api::completed(
        operation,
        rtk_api::dto::Committed {
            generation: info.policy_generation,
            seq: info.cursor,
        },
    )
    .map(Some)
}

fn voters(statement: &rtk_delivery::SuccessionStatement) -> Vec<rtk_types::PrincipalId> {
    statement
        .selection
        .iter()
        .flat_map(|s| s.voters.iter().copied())
        .collect()
}

/// A list of late changes: one that somebody hands over now, or one that the members have already.
enum Missed {
    Brought(rtk_proto::Signed<rtk_broker::succession::fresh::LaterChanges>),
    Waiting(rtk_types::Seq),
}

/// How a person decides on a list that waits at `position`.
fn decide_with(space: rtk_types::SpaceId, position: rtk_types::Seq) -> String {
    format!(
        "An administrator accepts it with `rtk space recover --args '{{\"step\":\"take-missed\",\"space\":\"{space}\",\"position\":{},\"accept\":true}}'`, or declines it with \"accept\":false.",
        position.0
    )
}

fn waiting_text(list: &rtk_sdk::WaitingChanges) -> String {
    let source = match (list.told, list.proven) {
        (Some(from), true) => format!(
            "This device joined later and cannot check them. {from} says that their own signed messages prove them."
        ),
        (Some(from), false) => format!(
            "This device joined later and knows of them from {from}. Nothing but the first person's device says so."
        ),
        (None, _) => "Nothing but that person's device says so.".into(),
    };
    format!(
        "After the move {} brought restrictions that nobody here had seen: {}. {source}",
        list.by,
        list.changes.join("; ")
    )
}

/// What waits in `space`, as `rtk space recovery` shows it to every member.
async fn waiting_changes(
    endpoint: &rtk_sdk::Endpoint,
    space: rtk_types::SpaceId,
) -> Result<Vec<String>> {
    let lists = endpoint.waiting_changes(space).await.map_err(domain)?;
    Ok(lists
        .iter()
        .map(|list| {
            let how = decide_with(space, list.message.seq);
            format!("{} {how}", waiting_text(list))
        })
        .collect())
}

/// The same among the decisions that wait for this person.
pub(super) async fn waiting(
    endpoint: &rtk_sdk::Endpoint,
    space: rtk_types::SpaceId,
) -> Result<Vec<rtk_api::dto::ApprovalAskView>> {
    let lists = endpoint.waiting_changes(space).await.map_err(domain)?;
    Ok(lists
        .iter()
        .filter(|list| list.may_decide)
        .map(|list| rtk_api::dto::ApprovalAskView {
            reply_review: false,
            later_changes: true,
            message: list.message,
            requester: list.by,
            operation: "space:late-changes".into(),
            rendered: format!(
                "{} {}",
                waiting_text(list),
                decide_with(space, list.message.seq)
            ),
        })
        .collect())
}

/// Hand a list to the members of `space` or take the one that waits there, decide if this person
/// does, and make what counts.
async fn take_missed(
    runtime: &EndpointRuntime,
    space: rtk_types::SpaceId,
    list: Missed,
    accept: Option<bool>,
) -> Result<Vec<String>> {
    let endpoint = runtime.endpoint();
    let client = runtime.sequencer_for(space).await?;
    let mut said = Vec::new();
    let position = match list {
        Missed::Waiting(position) => Some(position),
        Missed::Brought(account) => {
            let (known, queued) = endpoint
                .bring_late(space, account)
                .await
                .map_err(fresh_error)?;
            for late in known {
                let change = late.change;
                let fate = if late.proven.is_some() {
                    "takes something away. Its own signed message proves it, so it counts here"
                } else if change.applied {
                    "takes something away. It counts here once an administrator accepts it"
                } else {
                    "does not come along. An administrator can make it again"
                };
                let from: Vec<_> = change.known_to.iter().map(ToString::to_string).collect();
                said.push(format!(
                    "Position {}, {}, says {}: {fate}.",
                    change.position.0,
                    change.text,
                    from.join(", ")
                ));
            }
            match queued {
                Some(id) => Some(accepted(runtime, &client, space, id).await?),
                None => None,
            }
        }
    };
    let waits = endpoint.waiting_changes(space).await.map_err(domain)?;
    if let (Some(accept), Some(list)) = (
        accept,
        waits.iter().find(|list| Some(list.message.seq) == position),
    ) {
        let id = endpoint
            .decide_late(space, list.message.seq, accept)
            .await
            .map_err(domain)?;
        accepted(runtime, &client, space, id).await?;
        let word = if accept { "Accepted" } else { "Declined" };
        said.push(format!("{word}: {}.", list.changes.join("; ")));
    } else if accept.is_some() && said.is_empty() {
        return Err(Error::refused(
            Outcome::NotFound,
            "No list waits at this position. `rtk space recovery` shows what waits.",
        ));
    } else {
        said.extend(waiting_changes(endpoint, space).await?);
    }
    said.extend(make_late(runtime, space).await?);
    Ok(said)
}

/// Wait until the queued message `id` is accepted and applied here.
async fn accepted(
    runtime: &EndpointRuntime,
    client: &rtk_sdk::BrokerClient,
    space: rtk_types::SpaceId,
    id: rtk_sdk::OutboxId,
) -> Result<rtk_types::Seq> {
    client.flush();
    let seq = client.wait_accepted(id, LATE_WAIT).await.map_err(domain)?;
    applied(runtime, space, seq).await?;
    Ok(seq)
}

const LATE_WAIT: std::time::Duration = std::time::Duration::from_secs(30);

async fn applied(
    runtime: &EndpointRuntime,
    space: rtk_types::SpaceId,
    seq: rtk_types::Seq,
) -> Result<()> {
    let endpoint = runtime.endpoint();
    let reached = async {
        while endpoint.space_info(space).await.map_err(domain)?.cursor < seq {
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        Ok::<_, Error>(())
    };
    tokio::time::timeout(LATE_WAIT, reached).await.map_err(|_| {
        Error::refused(
            Outcome::OutcomeUnknown { reason: None },
            "The change was accepted, but this device has not received it yet. Repeat this step once it is connected.",
        )
    })?
}

/// Make what counts in `space` and this device may make, one ordinary change after another.
async fn make_late(runtime: &EndpointRuntime, space: rtk_types::SpaceId) -> Result<Vec<String>> {
    let endpoint = runtime.endpoint();
    let client = runtime.sequencer_for(space).await?;
    let mut said = Vec::new();
    let mut before = Vec::new();
    loop {
        let list = endpoint.take_late(space).await.map_err(domain)?;
        let Some((text, step)) = list.queued else {
            said.extend(
                list.refused
                    .into_iter()
                    .map(|text| format!("Left to somebody else with the right to do it: {text}.")),
            );
            said.extend(list.failed.into_iter().map(|(text, outcome)| {
                format!("Not made, because the conversation does not take it as it stands ({outcome}): {text}. Look at its rules and change them yourself.")
            }));
            return Ok(said);
        };
        client.flush();
        let seq = match step {
            rtk_sdk::LateStep::Commit(id) => endpoint.commit_native_change(&client, id).await,
            rtk_sdk::LateStep::Message(id) => client.wait_accepted(id, LATE_WAIT).await,
        }
        .map_err(domain)?;
        // The next comparison needs this change in the rules held here.
        applied(runtime, space, seq).await?;
        // An accepted change that left everything as it was would be asked for without end.
        if before.iter().filter(|made| **made == text).count() >= 16 {
            return Err(Error::refused(
                Outcome::CasConflict,
                "A restriction was accepted and still does not show in the rules. Look at the space before you repeat this step.",
            ));
        }
        said.push(format!("Made here: {text}."));
        before.push(text);
    }
}

/// The spaces with work, and a word in the log where they could not be read.
fn late<T: Default>(found: rtk_sdk::Result<T>) -> T {
    found.unwrap_or_else(|error| {
        rtk_env::log::note!(
            Warn,
            rtk_env::log::Step::Control,
            "what is still to do after a move could not be read",
            outcome = rtk_types::HasOutcome::outcome(&error)
        );
        T::default()
    })
}

/// Make in the background what counts and nobody made yet, as long as the daemon runs.
pub(super) async fn late_duties(context: std::sync::Arc<super::DispatchContext>) {
    let mut tick = tokio::time::interval(std::time::Duration::from_secs(10));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tick.tick().await;
        let Ok(runtime) = context.endpoint() else {
            continue;
        };
        for space in late(runtime.endpoint().tell_late().await) {
            match runtime.sequencer_for(space).await {
                Ok(client) => client.flush(),
                Err(error) => rtk_env::log::note!(
                    Warn,
                    rtk_env::log::Step::Control,
                    "what waits after a move cannot be told yet",
                    space,
                    outcome = error.outcome()
                ),
            }
        }
        for space in late(runtime.endpoint().late_due().await) {
            if let Err(error) = make_late(&runtime, space).await {
                rtk_env::log::note!(
                    Debug,
                    rtk_env::log::Step::Control,
                    "late restrictions deferred",
                    space,
                    outcome = error.outcome()
                );
            }
        }
    }
}

/// What one member's device gives to a comparison: its history if it has a vote, and after a loss
/// which changes it knows of.
#[derive(Serialize, serde::Deserialize)]
struct Known {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    history: Option<rtk_proto::Signed<rtk_broker::succession::fresh::History>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    later: Option<rtk_proto::Signed<rtk_broker::succession::fresh::LaterChanges>>,
}

fn fresh_error(error: rtk_sdk::SdkError) -> Error {
    if error.explanation().is_some() {
        return succession_error(error);
    }
    let reason = match error.outcome() {
        Outcome::CasConflict => {
            "To change your vote, use retire-vote and give the signed request to the server you named. Use record-retirement with its signed receipt before voting again. A membership agreement alone needs no retirement."
        }
        Outcome::PolicyDenied => {
            "Ask exactly the required voters for their own checked records and separate approvals. Use one from each person for the same inspection and settings."
        }
        Outcome::Fenced | Outcome::HeaderMismatch => {
            "The membership, signed histories or group checkpoint do not agree. Compare the original records with the other members. Ask the operator to preserve both journals."
        }
        Outcome::SeparationRequired => {
            "Approve on your own separate device. A shared shell cannot approve a takeover."
        }
        Outcome::CapabilityAbsent => {
            "Ask the operator and the members for the original signed records of every previous move."
        }
        _ => return succession_error(error),
    };
    Error::refused(error.outcome(), reason)
}

fn succession_error(error: rtk_sdk::SdkError) -> Error {
    match error.explanation() {
        Some(reason) => Error::Explained {
            outcome: error.outcome(),
            reason,
        },
        None => Error::refused(error.outcome(), why(error.outcome())),
    }
}

fn why(error: Outcome) -> &'static str {
    match error {
        Outcome::PolicyStaleSyncRequired => {
            "Ask this server's operator for a new inspection. Its signed check must be within five minutes of this device's clock."
        }
        Outcome::DependencyMissing | Outcome::HeaderMismatch | Outcome::Fenced => {
            "This device and the server do not hold the same complete history and generation. Ask the operator to restore every position. Discarding a tail is unavailable."
        }
        Outcome::CasConflict => {
            "This decision conflicts with a previous one. Only the server you named can retire your vote. Use retire-vote and record-retirement before voting again."
        }
        Outcome::SignatureInvalid => {
            "Ask the replacement operator for an offer signed by the named server."
        }
        Outcome::NotAdmitted => {
            "Each person needs their original voting device and its current membership."
        }
        Outcome::PolicyInputStale => {
            "The sealed and published policies must agree. Ask the policy author to finish publication and let every device catch up."
        }
        _ => {
            "Ask the policy author to name this replacement before loss. Each member needs their original device. Only the designated principals can vote."
        }
    }
}

// Only the bridge can inspect its own link decisions and original registration.
// Give no details of its attachment, credentials, diary or other conversations.
async fn pair_evidence(
    _context: &DispatchContext,
    runtime: &EndpointRuntime,
    bridge: rtk_types::PrincipalId,
    _space: rtk_types::SpaceId,
) -> &'static str {
    if runtime.principal() != bridge {
        return "Ask the bridge operator to check the first invitation, both policies and the original account link against current enrollment.";
    }
    #[cfg(all(any(unix, windows), feature = "notify"))]
    if _context.state_dir.join("bridge-role/bridge.db").is_file()
        && let Ok(store) = crate::bridge_role::store(_context)
    {
        return match store.pair_voters(runtime.endpoint(), _space).await {
            Ok(voters) if voters.len() == 1 => {
                "The original unlinked pair requires its counterpart’s vote."
            }
            Ok(_) => {
                "Both the counterpart and the linked person must vote, even if the linked person never joined."
            }
            Err(rtk_bridges::Error(Outcome::NotAdmitted)) => {
                "Check the counterpart’s admission and the linked person’s enrolled device. A missing device cannot reduce the vote."
            }
            Err(rtk_bridges::Error(Outcome::PolicyInputStale)) => {
                "The original link or policy cannot be confirmed. Check for a changed link and let both policies catch up."
            }
            Err(_) => {
                "Check the original invitation, membership lock, distinct roles, signed account link and live registrations. The voter list is unverified."
            }
        };
    }
    "The original bridge records are unavailable here. A missing member cannot prove that a platform account is unlinked."
}

async fn succession(
    operation: OperationId,
    context: &DispatchContext,
    runtime: &EndpointRuntime,
    input: rtk_api::dto::SuccessionRequest,
) -> Result<Value> {
    use data_encoding::HEXLOWER;
    use rtk_api::dto::{SuccessionView, SuccessorServerView};
    use rtk_broker::succession::Offer;
    use rtk_proto::{BrokerId, Signed};
    let space = input.space;
    let endpoint = runtime.endpoint();
    let pin = endpoint.pair_service(space).await.map_err(domain)?;
    if pin.is_some()
        || (!endpoint.spaces().await.map_err(domain)?.contains(&space)
            && (!input.offers.is_empty()
                || endpoint
                    .succession_vote(space)
                    .await
                    .map_err(domain)?
                    .is_some()))
    {
        return Box::pin(super::pair_succession::dispatch(
            operation, context, runtime, input, pin,
        ))
        .await;
    }
    let info = endpoint.space_info(space).await.map_err(domain)?;
    match info.kind {
        rtk_sdk::SpaceKind::Direct { .. } | rtk_sdk::SpaceKind::Group => {}
        rtk_sdk::SpaceKind::BridgedPair { bridge, .. } => {
            let evidence = pair_evidence(context, runtime, bridge, space).await;
            return Err(Error::Explained {
                outcome: Outcome::CapabilityAbsent,
                reason: format!(
                    "{} {evidence} The bridge cannot vote. No votes taken. Before loss the bridge needed a separately approved home server for its private delivery records and original attachment, and a separate connection for this conversation. This version cannot verify that continuity. Keep the records and check unfinished posts before retrying.",
                    info.label_text
                ),
            });
        }
        _ => {
            return Err(Error::absent(
                "A private notebook has no second voter. Choose a direct conversation.",
            ));
        }
    }
    if info.state == rtk_sdk::SpaceState::Contradicted {
        let (_, reason) = response(endpoint, space).await?;
        return Err(Error::Explained {
            outcome: Outcome::CapabilityAbsent,
            reason,
        });
    }
    if input.name.is_some() || input.approve || !input.offers.is_empty() {
        runtime.require_succession_route()?;
    }
    if !input.votes.is_empty() && input.offers.is_empty() {
        return Err(Error::malformed(
            "Give the signed offer from the operator with the votes so this device can check what the voters approved.",
        ));
    }
    if input.quorum.is_some()
        && (info.kind != rtk_sdk::SpaceKind::Group || input.name.as_ref().is_none_or(Vec::is_empty))
    {
        return Err(Error::malformed(
            "Choose a quorum only when naming servers for a group.",
        ));
    }
    if input.offers.len() > 8
        || input.votes.len() > rtk_broker::succession::MAX_VOTES
        || ((input.approve || input.follow) && input.offers.len() != 1)
        || (input.follow && (input.approve || input.votes.is_empty()))
    {
        return Err(Error::malformed(
            "Supply one offer to approve or follow. To follow, include the required votes from the people who approved it. You can inspect up to eight offers and supply up to 128 votes.",
        ));
    }
    if let Some(names) = input.name {
        if !names.is_empty() {
            endpoint
                .check_successor_naming(space)
                .await
                .map_err(succession_error)?;
        }
        if input.approve || !input.offers.is_empty() || !input.votes.is_empty() || names.len() > 8 {
            return Err(Error::malformed(
                "Name up to eight replacement servers in a separate step.",
            ));
        }
        if info.kind == rtk_sdk::SpaceKind::Group {
            endpoint.check_space_administration(space).await.map_err(|e| Error::refused(e.outcome(), "Ask a current administrator to publish the group’s successors and voting threshold."))?;
        } else if endpoint
            .managed_policy(space)
            .await
            .map_err(domain)?
            .creator
            != runtime.principal()
        {
            return Err(Error::refused(
                Outcome::PolicyDenied,
                "Ask the creator of this direct conversation to name its replacements.",
            ));
        }
        let ids = names
            .iter()
            .map(|name| {
                let bytes = HEXLOWER
                    .decode(name.as_bytes())
                    .ok()
                    .and_then(|bytes| bytes.try_into().ok())
                    .ok_or_else(|| {
                        Error::malformed(
                            "Ask the operator for the server's 64-digit lowercase broker ID.",
                        )
                    })?;
                Ok(BrokerId::from_bytes(bytes))
            })
            .collect::<Result<std::collections::BTreeSet<_>>>()?;
        if ids.len() != names.len()
            || ids.contains(&BrokerId::from_key(
                &endpoint.sequencer_key(space).await.map_err(domain)?,
            ))
        {
            return Err(Error::malformed(
                "Give each new server once and omit the current one.",
            ));
        }
        super::space::apply_policy(
            space,
            info.policy_generation,
            rtk_sdk::space_management::PolicyChange {
                successors: Some(ids),
                succession_quorum: input.quorum.map(usize::from),
                ..Default::default()
            },
            runtime,
        )
        .await.map_err(|error| {
            if info.kind == rtk_sdk::SpaceKind::Group && error.outcome() == Outcome::PolicyDenied {
                Error::refused(error.outcome(), "Ask an administrator to choose more than half of the current administrators, no more than their total and at most 128.")
            } else { error }
        })?;
    }
    let policy = endpoint.managed_policy(space).await.map_err(domain)?;
    let rule = policy
        .succession
        .as_ref()
        .map(|p| {
            format!(
                "{} Voters check message and notice positions in pages of up to {}.",
                p.rule(),
                rtk_broker::succession::LARGEST_PAGE
            )
        })
        .unwrap_or_default();
    let behind_partners = endpoint
        .people_behind_partners(space)
        .await
        .map_err(domain)?;
    let rule = match behind_partners {
        0 => rule,
        n => format!(
            "{rule} People who reach this conversation through another organization's server: {n}. They reach a replacement once the operator of that server added it beside the lost one with rtkd server peer replace. Tell them which servers you name here."
        ),
    };
    let eligible = policy.succession.as_ref().is_some_and(|plan| {
        plan.group
            .as_ref()
            .is_none_or(|g| g.principals.contains(&runtime.principal()))
    });
    if input.approve && !eligible {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "Only the published voters can approve this move. Ask them for their votes, then use rtk space successors --follow.",
        ));
    }
    let plan = policy.succession;
    let ids = plan
        .as_ref()
        .map(|plan| plan.brokers.clone())
        .unwrap_or_default();
    let mut offers = std::collections::BTreeMap::new();
    for raw in input.offers {
        let offer: Signed<Offer> = parse(
            &raw,
            "Ask the replacement operator for a complete signed offer.",
        )?;
        let proposal = &offer.statement.proposal;
        // The list can have the server by a key that it replaced since.
        let named = plan
            .as_ref()
            .and_then(|plan| plan.name_of(&proposal.changes, proposal.successor).ok()?);
        if proposal.space != space || named.is_none_or(|id| offers.insert(id, offer).is_some()) {
            return Err(Error::refused(
                Outcome::PolicyDenied,
                "The offer must name this space and one of its prearranged servers. Ask the creator for the list.",
            ));
        }
    }
    let mut votes = input
        .votes
        .iter()
        .map(|v| parse::<rtk_delivery::SuccessionVote>(v, "Ask each person for their signed vote."))
        .collect::<Result<Vec<_>>>()?;
    let (own, withheld) = match endpoint.succession_vote(space).await {
        Ok(vote) => (vote, None),
        Err(error @ rtk_sdk::SdkError::SuccessionHistory(_)) => (None, error.explanation()),
        Err(error) => return Err(domain(error)),
    };
    if let Some(vote) = &own
        && !input.follow
        && !votes
            .iter()
            .any(|v| v.statement.device == vote.statement.device)
    {
        votes.push(vote.clone())
    }
    if input.follow {
        let offer = offers
            .values()
            .next()
            .ok_or_else(|| Error::malformed("Ask the operator for the signed offer."))?;
        endpoint.follow_succession(offer.clone(), votes.clone()).await.map_err(|error| {
            if let Some(reason) = error.explanation() {
                return Error::Explained { outcome: error.outcome(), reason };
            }
            Error::refused(error.outcome(), "Ask the operator for the original offer and exactly the required votes. The local history, membership and published policy must match. Direct conversations require each person’s own approval.")
        })?;
    }
    let current = BrokerId::from_key(&endpoint.sequencer_key(space).await.map_err(domain)?);
    let mut successors = Vec::new();
    for id in ids {
        let mut view = SuccessorServerView {
            broker: HEXLOWER.encode(id.as_bytes()),
            ready_for_approval: false,
            can_take_over: false,
            reason: "Ask this server's operator for a signed offer from the surviving storage."
                .into(),
        };
        if id == current {
            view.reason = "This server now sequences the conversation.".into();
        }
        if let Some(offer) = offers.remove(&id) {
            match endpoint.inspect_succession(offer.clone()).await {
                Err(error) if input.approve => {
                    return Err(succession_error(error));
                }
                Err(error) => {
                    view.reason = error
                        .explanation()
                        .unwrap_or_else(|| why(error.outcome()).into())
                }
                Ok(statement) => {
                    if input.approve {
                        match endpoint
                            .approve_succession(offer.statement.proposal.clone(), None)
                            .await
                        {
                            Err(rtk_sdk::SdkError::CeremonyRequired(proposal)) => {
                                return crate::api::reported(
                                    operation,
                                    Outcome::CeremonyRequired,
                                    Some(proposal),
                                    Some(
                                        "Read the proposed replacement with rtk confirm. Take rtk --json proposal get to rtkd device confirm on a separate device and return its answer with rtk confirm --args @FILE. Give the operator your vote from rtk --json space successors.",
                                    ),
                                );
                            }
                            Err(e) => return Err(succession_error(e)),
                            Ok(_) => {}
                        }
                    }
                    view.ready_for_approval = eligible;
                    view.can_take_over = endpoint
                        .check_succession_votes(offer.statement.proposal, votes.clone())
                        .await
                        .is_ok();
                    let files = rtk_sdk::files_ahead(offer.statement.files.as_ref());
                    view.reason = if view.can_take_over {
                        format!(
                            "The required voters approved the complete history through {}. {files} The operator must recheck the live stores at installation.",
                            statement.anchor.seq.0
                        )
                    } else {
                        format!(
                            "History agrees through {}. {files} {rule} Ask each required voter for their own vote.",
                            statement.anchor.seq.0
                        )
                    };
                }
            }
        }
        successors.push(view);
    }
    let installed = endpoint.installation(space).await.ok();
    let guidance = if input.follow {
        "The votes are verified. This daemon will check the installation when it connects."
    } else if let Some(reason) = withheld.as_deref() {
        reason
    } else if successors.is_empty() {
        "The creator or a group administrator must name replacements before the original server is lost."
    } else if own
        .as_ref()
        .zip(installed.as_ref())
        .is_some_and(|(vote, proof)| vote.statement.decision == proof.statement.0)
    {
        "This device has verified the installation. The former server can never take this conversation back."
    } else if own.is_some() {
        "Give your signed vote to the operator. The daemon checks the quorum and follows the installed replacement automatically."
    } else if !eligible {
        "Ask the voters for the offer and votes. Run rtk space successors with --follow, --offer and one --vote per required voter."
    } else {
        "Check each signed offer and approve one server. Installation permanently retires the old server for this conversation."
    };
    crate::api::completed(
        operation,
        SuccessionView {
            space,
            current: HEXLOWER.encode(current.as_bytes()),
            successors,
            offer: None,
            vote: own.as_ref().map(text).transpose()?,
            guidance: format!("{rule} {guidance}").trim().into(),
        },
    )
}
