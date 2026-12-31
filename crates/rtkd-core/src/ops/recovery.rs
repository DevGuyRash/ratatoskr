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

fn text<T: Serialize>(value: &T) -> Result<String> {
    let text = data_encoding::BASE64.encode(&rtk_codec::to_vec(value).map_err(domain)?);
    if text.len() > MAX_TEXT {
        return Err(Error::refused(Outcome::Overloaded, "recovery text size"));
    }
    Ok(text)
}
fn parse<T: DeserializeOwned + Serialize>(text: &str, what: &'static str) -> Result<T> {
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
        (OperationId::SpaceRecovery, Request::SpaceRecovery(input)) => {
            crate::api::completed(operation, status(endpoint.endpoint(), input.space).await?)
        }
        (OperationId::SpaceRecover, Request::SpaceRecover(input)) => {
            let answer = recover(operation, &endpoint, input).await;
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
    let trouble = endpoint.trouble(space).await.map_err(domain)?;
    let prepared = match &trouble.contradiction {
        Some((fork, _)) => endpoint
            .pending_reinitialization(space, fork.evidence)
            .await
            .map_err(domain)?,
        None => None,
    };
    let only_inviter = endpoint
        .space_info(space)
        .await
        .map_err(domain)?
        .only_inviter;
    let recovered_from = match endpoint
        .managed_policy(space)
        .await
        .map_err(domain)?
        .recovery
    {
        Some(recovery) => Some(RecoveredFromView {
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
    };
    let nothing_known = format!("{} {SPACE_LOST}", super::ONLY_THE_SERVER_SAYS);
    Ok(SpaceRecoveryView {
        space,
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
                guidance = if only_inviter { BEHIND_ALONE } else { BEHIND };
            }
            if fork.kind == rtk_sdk::EVIDENCE_CONFLICT {
                guidance = OTHER_EVIDENCE;
            }
            ContradictionView {
                evidence: fork.kind,
                evidence_digest: data_encoding::HEXLOWER.encode(&fork.evidence),
                fault,
                disputed_with: trouble.disputed_with.iter().copied().collect(),
                guidance: match prepared {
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

fn respond(response: Option<rtk_sdk::ForkResponse>) -> (ForkFault, &'static str) {
    match response {
        Some(rtk_sdk::ForkResponse::MemberReinitialize { member, checkpoint }) => (
            ForkFault::Member {
                principal: member,
                last_before: checkpoint,
            },
            "PRD §7.7: this member's own signature shows the conflict. The other members can go on in a new space without it: one of them runs `rtk space recover` with the step `propose`. Nothing after the last position before the fork carries over.",
        ),
        Some(rtk_sdk::ForkResponse::BrokerSuccession {
            generation,
            checkpoint,
            ..
        }) => (
            ForkFault::Broker {
                generation,
                last_before: checkpoint,
            },
            "PRD §7.7, §18.4: the broker signed two different items for one position. The space needs a new sequencer, appointed by its administrators, before its members can go on; a new space on this broker would rest on the same broker.",
        ),
        Some(rtk_sdk::ForkResponse::CustodianRevoked {
            creator, handle, ..
        }) => (
            ForkFault::Custodian { creator, handle },
            "PRD §7.7: one custodian signed two uses of the same place in this secret's budget, so its state was rolled back or runs twice, and nobody can say how often the secret was used. Its key does not count any more on this device. Whoever created the secret has to rotate the credential at its source, that is at the service that issued it, before sharing it again. Whoever runs that custodian has to set up a new one. Then agree over another channel who goes on: one of you runs `rtk space recover` with the step `propose` and names them in `members`.",
        ),
        Some(rtk_sdk::ForkResponse::ConflictingReservations { .. }) => (
            ForkFault::Unattributed,
            "PRD §7.7: two custodians each say that they won the same use of this secret. That does not show who is wrong: the server may have shown them different histories. Whoever created the secret should rotate the credential at its source, that is at the service that issued it, because it was used more often than allowed. Compare over another channel what the other members see. Then one of you runs `rtk space recover` with the step `propose` and names in `members` everybody who goes on.",
        ),
        None => (
            ForkFault::Unattributed,
            "PRD §7.7: the evidence does not show who conflicted, so who goes on is your decision. `disputed_with` lists whose statement or change this device disagreed with; that proves nothing against them. Compare over another channel what the other members see. Then one of you runs `rtk space recover` with the step `propose` and names in `members` everybody who goes on.",
        ),
    }
}

async fn recover(
    operation: OperationId,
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
            let refused = if source.state != rtk_sdk::SpaceState::Contradicted {
                Some(
                    "PRD §7.7: this space is not stopped here; `rtk space create` starts another one",
                )
            } else if members.is_none()
                && let (ForkFault::Unattributed | ForkFault::Custodian { .. }, guidance) =
                    respond(endpoint.fork_response(space).await.ok())
            {
                Some(guidance)
            } else {
                None
            };
            if let Some(reason) = refused {
                return crate::api::reported(operation, Outcome::PolicyDenied, None, Some(reason));
            }
            let members: Option<std::collections::BTreeSet<_>> =
                members.map(|members| members.into_iter().chain([me]).collect());
            // Whoever is left alone goes on alone: no other template describes that.
            let alone = match &members {
                Some(members) => members.len() == 1,
                None => source.members.len() <= 2,
            };
            let template = runtime.release_template(if alone {
                rtk_policy::SpaceTemplate::Solo
            } else {
                source.template
            })?;
            let proposed = match endpoint
                .propose_reinitialization(space, members, carry, template)
                .await
            {
                Ok(proposed) => proposed,
                Err(error) if error.outcome() == Outcome::Fenced => {
                    return crate::api::reported(
                        operation,
                        Outcome::Fenced,
                        None,
                        Some(respond(endpoint.fork_response(space).await.ok()).1),
                    );
                }
                Err(error) => return Err(domain(error)),
            };
            crate::api::completed(
                operation,
                SpaceRecoverResult {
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
                    space,
                    proposal: None,
                    handovers: Vec::new(),
                },
            )
        }
    }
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
    let space = match decision {
        TypedDecision::AcknowledgeContradiction(decision) => Some(decision.space),
        TypedDecision::AcknowledgeEvidenceGap(decision) => Some(decision.space),
        TypedDecision::AcknowledgeRegression(decision) => decision.space,
        TypedDecision::Reinitialize(decision) => Some(decision.plan.source),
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
        if let Ok(template) = runtime.release_template(template)
            && let Err(error) = endpoint
                .propose_reinitialization(space, None, Vec::new(), template)
                .await
        {
            tracing::warn!(outcome = %error.outcome(), "recovery proposal unavailable after acknowledgment");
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
