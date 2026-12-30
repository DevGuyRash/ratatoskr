//! Intact bridged conversations (§6.11, §17.6, §18.4). Only the bridge gets
//! the private service check. P outside MLS gets a signature over a checkpoint,
//! never its history, roster, generation records, private carrier or attachment.
use super::recovery::{parse, text};
use super::*;
use data_encoding::HEXLOWER;
use rtk_api::dto::{SuccessionRequest, SuccessionView, SuccessorServerView};
use rtk_broker::succession::{Continuity, Offer, PairBallot};
use rtk_proto::{BrokerId, Signed};
use rtk_types::SpaceId;

const REPORT: &str = "Ask the bridge operator to check the original join, link, home service and attachment against this offer. Give the signed bridge report as --offer.";
const CHECK: &str = "Inspect the replacement operator’s matching offer on this device first. Check both policy copies, the original membership, complete history and current home authority.";

#[cfg(all(any(unix, windows), feature = "notify"))]
async fn continuing(
    context: &DispatchContext,
    runtime: &EndpointRuntime,
    space: SpaceId,
) -> Result<()> {
    let missing = || {
        Error::refused(
            Outcome::DependencyMissing,
            "Restore the original private carrier on the separately provisioned home. A new notebook cannot recover outstanding deliveries.",
        )
    };
    let carrier = std::fs::read_to_string(context.state_dir.join("bridge-role/carrier"))
        .map_err(|_| missing())?
        .trim()
        .parse::<SpaceId>()
        .map_err(|_| missing())?;
    let home = runtime.sequencer().await?;
    crate::bridge_role::store(context)?.continuing_pair(runtime.endpoint(), &home, space, carrier)
        .await.map_err(|error| Error::refused(error.outcome(), match error.outcome() {
            Outcome::NotAdmitted => "Wait for the counterpart to confirm joining through the original attachment. Check the linked person’s enrolled device.",
            Outcome::PolicyInputStale => "The account link, policy or enrollment has changed or is stale. Restore current home authority and verify the original evidence.",
            _ => "The original home, private delivery records and attachment must remain independently approved and reachable. Check both registrations and the original account link before voting.",
        }))
}

#[cfg(not(all(any(unix, windows), feature = "notify")))]
async fn continuing(_: &DispatchContext, _: &EndpointRuntime, _: SpaceId) -> Result<()> {
    Err(Error::absent(
        "Run this check on the bridge daemon with its original private records.",
    ))
}

pub(super) async fn dispatch(
    operation: OperationId,
    context: &DispatchContext,
    runtime: &EndpointRuntime,
    input: SuccessionRequest,
    pin: Option<rtk_sdk::pair_service::PairService>,
) -> Result<Value> {
    let endpoint = runtime.endpoint();
    let space = input.space;
    if input.name.is_some()
        || input.quorum.is_some()
        || input.offers.len() > 1
        || (input.follow && input.approve)
        || (!input.follow && !input.votes.is_empty())
        || (input.follow && !(1..=2).contains(&input.votes.len()))
        || ((input.follow || input.approve) && input.offers.is_empty())
    {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "The pair’s list and voters are fixed at creation. Review one offer at a time. Only the bridge follows with the operator offer and the complete votes.",
        ));
    }
    let mut report = None;
    let mut inspected = None;
    let mut files = String::new();
    let mut decision = None;
    let mut following = None;
    let current;
    let plan;
    let mut guidance = REPORT.to_owned();
    if let Some(pin) = pin {
        plan = pin.plan().map_err(domain)?;
        current = BrokerId::from_key(&endpoint.sequencer_key(space).await.map_err(domain)?);
        let pair = plan.pair.as_ref().ok_or_else(|| Error::absent(CHECK))?;
        let bridge = runtime.principal() == pair.bridge;
        if input.follow && !bridge || input.approve && bridge {
            return Err(Error::refused(
                Outcome::PolicyDenied,
                "The bridge cannot vote. Only the bridge needs to follow the decision of the voters.",
            ));
        }
        if let Some(raw) = input.offers.first() {
            if bridge {
                let offer: Signed<Offer> = parse(raw, CHECK)?;
                if offer.statement.proposal.space != space {
                    return Err(Error::malformed(CHECK));
                }
                continuing(context, runtime, space).await?;
                if input.follow {
                    let mut votes = Vec::new();
                    let mut report = None;
                    for raw in &input.votes {
                        let ballot: PairBallot =
                            parse(raw, "Give exactly the required pair votes.")?;
                        if report
                            .as_ref()
                            .is_some_and(|held| held != &ballot.continuity)
                            || ballot.continuity.statement.statement
                                != ballot.vote.statement.decision
                        {
                            return Err(Error::refused(Outcome::PolicyInputStale, REPORT));
                        }
                        report = Some(ballot.continuity);
                        votes.push(ballot.vote);
                    }
                    following = Some(BrokerId::from_key(&offer.statement.proposal.successor));
                    endpoint
                        .follow_succession(offer, votes)
                        .await
                        .map_err(|e| Error::refused(e.outcome(), CHECK))?;
                    guidance = "The votes match. This bridge will verify the installed decision before resuming the pair on its own connection.".into();
                } else {
                    let proof = endpoint
                        .attest_pair(offer)
                        .await
                        .map_err(|e| Error::refused(e.outcome(), CHECK))?;
                    report = Some(text(&proof)?);
                    guidance = "Give this signed report as --offer to voters in the group. The counterpart must first inspect the original operator offer. This report is not a vote.".into();
                }
            } else if let Ok(proof) = parse::<Signed<Continuity>>(raw, REPORT) {
                if proof.statement.statement.space != space {
                    return Err(Error::malformed(REPORT));
                }
                let offer = endpoint
                    .review_pair(proof)
                    .await
                    .map_err(|e| Error::refused(e.outcome(), CHECK))?;
                let statement = endpoint
                    .inspect_succession(offer.clone())
                    .await
                    .map_err(|e| Error::refused(e.outcome(), CHECK))?;
                inspected = Some(statement.new_broker);
                files = rtk_sdk::files_ahead(offer.statement.files.as_ref());
                if input.approve {
                    decision = Some(
                        endpoint
                            .approve_succession(offer.statement.proposal, None)
                            .await,
                    );
                }
            } else {
                if input.approve {
                    return Err(Error::refused(Outcome::DependencyMissing, REPORT));
                }
                let offer: Signed<Offer> = parse(raw, CHECK)?;
                if offer.statement.proposal.space != space {
                    return Err(Error::malformed(CHECK));
                }
                endpoint
                    .inspect_succession(offer)
                    .await
                    .map_err(|e| Error::refused(e.outcome(), CHECK))?;
            }
        }
    } else {
        // A represented nonmember cannot subscribe or learn even the operator's
        // private metadata. Their own provision and the bridge signature must match.
        if input.follow {
            return Err(Error::refused(
                Outcome::NotAdmitted,
                "Voting does not join this conversation.",
            ));
        }
        let proof = if let Some(raw) = input.offers.first() {
            let ballot: PairBallot = parse(
                raw,
                "Ask the counterpart for the file from rtk --json space successors after they approved this checkpoint.",
            )?;
            if ballot.continuity.statement.statement.space != space {
                return Err(Error::malformed(REPORT));
            }
            endpoint
                .review_represented(ballot.clone())
                .await
                .map_err(|e| Error::refused(e.outcome(), REPORT))?;
            inspected = Some(ballot.continuity.statement.statement.new_broker);
            files = rtk_sdk::files_ahead(ballot.continuity.statement.files.as_ref());
            let proof = ballot.continuity.clone();
            if input.approve {
                decision = Some(endpoint.approve_represented(ballot, None).await);
            }
            proof
        } else {
            endpoint
                .pair_ballot(space)
                .await
                .map_err(domain)?
                .ok_or_else(|| Error::refused(Outcome::NotAdmitted, REPORT))?
                .continuity
        };
        plan = proof.statement.plan.clone();
        current = BrokerId::from_key(&proof.statement.previous);
    }
    match decision {
        Some(Err(rtk_sdk::SdkError::CeremonyRequired(proposal))) => {
            return crate::api::reported(
                operation,
                Outcome::CeremonyRequired,
                Some(proposal),
                Some(
                    "Review the checkpoint with rtk confirm and confirm on a separate device. Return your signed vote from rtk --json space successors.",
                ),
            );
        }
        Some(Err(e)) => return Err(Error::refused(e.outcome(), CHECK)),
        _ => {}
    }
    let vote = endpoint
        .pair_ballot(space)
        .await
        .map_err(domain)?
        .as_ref()
        .map(text)
        .transpose()?;
    if vote.is_some() {
        guidance = "Give the signed vote to the replacement operator and the bridge. A vote does not add a member or move any other space.".into();
    }
    if vote.is_some()
        && plan.pair.as_ref().is_some_and(|rule| {
            rule.counterpart == runtime.principal() && rule.represented.is_some()
        })
    {
        report.clone_from(&vote);
        guidance.push_str(
            " Give this file to the represented person outside the group as their --offer.",
        );
    }
    let successors = plan
        .brokers
        .iter()
        .map(|id| SuccessorServerView {
            broker: HEXLOWER.encode(id.as_bytes()),
            ready_for_approval: inspected == Some(*id),
            can_take_over: following == Some(*id),
            reason: if current == *id {
                "This server now sequences the conversation.".into()
            } else if inspected == Some(*id) {
                format!("{files} {guidance}")
            } else {
                guidance.clone()
            },
        })
        .collect();
    crate::api::completed(
        operation,
        SuccessionView {
            space,
            current: HEXLOWER.encode(current.as_bytes()),
            successors,
            offer: report,
            vote,
            guidance: format!("{} {guidance}", plan.rule()),
        },
    )
}
