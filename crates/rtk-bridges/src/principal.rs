//! The member's side of the bridge dialogue (PRD §17.6, §20.1): linking a platform account,
//! confirming a typed operation a linked account proposed, and listing what is attached.
//!
//! Nothing here runs under the bridge's authority. A confirmation is checked against a device
//! the endpoint's own authenticated chain lists for the principal; a proposal is accepted only
//! from the bridge the attachment named, and only once.
use crate::dialogue::{Dialogue, find, only_bridge, read_all, send};
use crate::error::mapped;
use crate::identity::{Account, ConfirmedOperation, EnrolledDevice, Operation, confirm};
use crate::outbound::{CopyFiles, CopyState};
use crate::store::{BridgeStore, key};
use crate::{Error, Result};
use rtk_env::log::{Step, note};
use rtk_proto::{CeremonyConfirmation, Proposal, Signed};
use rtk_sdk::{BridgeAttachment, BrokerClient, ControlRecord, Endpoint};
use rtk_types::{
    DeviceId, MessageRef, Outcome, PrincipalId, ProposalId, RegistrationId, Seq, SpaceId, Timestamp,
};
use std::collections::BTreeMap;

/// Ask `bridge` to link `account` to this endpoint's principal. The bridge answers by posting a
/// one-time code to the platform account and a challenge back to this principal alone.
pub async fn request_link(
    endpoint: &Endpoint,
    client: &BrokerClient,
    space: SpaceId,
    registration: RegistrationId,
    account: Account,
) -> Result<MessageRef> {
    account.validate()?;
    send(
        endpoint,
        client,
        space,
        &Dialogue::LinkRequest {
            registration,
            account,
        },
    )
    .await
}

/// Ask to end a link. The bridge checks the sender against its current
/// mapping and the space's administrator rights. Read its reply with [`link_result`].
pub async fn unlink(
    endpoint: &Endpoint,
    client: &BrokerClient,
    space: SpaceId,
    registration: RegistrationId,
    account: Account,
    principal: PrincipalId,
) -> Result<MessageRef> {
    account.validate()?;
    send(
        endpoint,
        client,
        space,
        &Dialogue::Unlink {
            registration,
            account,
            principal,
        },
    )
    .await
}

/// The bridge's challenge to a link request of this endpoint: the proposal to render and have
/// an enrolled device confirm. `None` until the bridge has delivered the code.
pub async fn challenge(
    endpoint: &Endpoint,
    space: SpaceId,
    bridge: PrincipalId,
    request: MessageRef,
) -> Result<Option<Proposal>> {
    Ok(challenge_answer(endpoint, space, bridge, request)
        .await?
        .and_then(std::result::Result::ok))
}

/// The challenge or the earliest instant the requester can ask again.
pub async fn challenge_answer(
    endpoint: &Endpoint,
    space: SpaceId,
    bridge: PrincipalId,
    request: MessageRef,
) -> Result<Option<std::result::Result<Proposal, rtk_types::Timestamp>>> {
    // The bridge answers a request after it, so nothing earlier is read.
    find(
        endpoint,
        space,
        request.seq,
        |record, dialogue| match dialogue {
            Dialogue::LinkChallenge {
                request: answered,
                proposal,
                ..
            } if *answered == request && only_bridge(record.sender, bridge).is_ok() => {
                Some(Ok(proposal.clone()))
            }
            Dialogue::LinkLimited {
                request: answered,
                retry_at,
                ..
            } if *answered == request && only_bridge(record.sender, bridge).is_ok() => {
                Some(Err(*retry_at))
            }
            _ => None,
        },
    )
    .await
}

/// Send the code the human received on the platform, with the confirmation their enrolled
/// device signed over the rendered proposal.
#[allow(clippy::too_many_arguments)]
pub async fn confirm_link(
    endpoint: &Endpoint,
    client: &BrokerClient,
    space: SpaceId,
    registration: RegistrationId,
    proposal: ProposalId,
    code: String,
    confirmation: Signed<CeremonyConfirmation>,
) -> Result<MessageRef> {
    send(
        endpoint,
        client,
        space,
        &Dialogue::LinkConfirm {
            registration,
            proposal,
            code,
            confirmation,
        },
    )
    .await
}

/// The bridge's verdict on one confirmation, named by the message `confirm_link` returned:
/// `None` while it is pending, `Some(None)` once the account is linked, and `Some(Some(outcome))`
/// when it was refused (a wrong or lapsed code, a device that is not enrolled, a shared shell).
pub async fn link_result(
    endpoint: &Endpoint,
    space: SpaceId,
    bridge: PrincipalId,
    confirmation: MessageRef,
) -> Result<Option<Option<Outcome>>> {
    find(
        endpoint,
        space,
        confirmation.seq,
        |record, dialogue| match dialogue {
            Dialogue::LinkResult {
                confirmation: answered,
                outcome,
                ..
            } if *answered == confirmation && only_bridge(record.sender, bridge).is_ok() => {
                Some(outcome.clone())
            }
            _ => None,
        },
    )
    .await
}

/// Typed operations `bridge` proposed to this principal, as the linked principal or as an approver
/// the space's policy names, that nobody has confirmed yet.
pub async fn operation_proposals(
    endpoint: &Endpoint,
    store: &BridgeStore,
    space: SpaceId,
    bridge: PrincipalId,
) -> Result<Vec<(Proposal, Operation)>> {
    operation_proposals_for(endpoint, store, space, bridge, None).await
}

/// Limit a bridge's proposals to the attachment being displayed, when specified.
pub async fn operation_proposals_for(
    endpoint: &Endpoint,
    store: &BridgeStore,
    space: SpaceId,
    bridge: PrincipalId,
    registration: Option<RegistrationId>,
) -> Result<Vec<(Proposal, Operation)>> {
    let me = principal(endpoint).await?;
    let records = read_all(endpoint, space, Seq(0)).await?;
    let unread = endpoint.unreadable_controls(space).await.map_err(mapped)?;
    // What it proposed for an attachment that ended ended with it, also when it is attached again.
    let attached = endpoint.bridge_attachments(space).await.map_err(mapped)?;
    let pair = matches!(endpoint.space_info(space).await.map_err(mapped)?.kind,
        rtk_sdk::SpaceKind::BridgedPair { bridge: member, .. } if member == bridge);
    // The bridge says whom the policy names; this member's own view of the policy decides.
    let named = endpoint
        .approvers(space, vec![bridge])
        .await
        .map_err(mapped)?
        .contains(&me);
    let mut out = Vec::new();
    for (record, dialogue) in &records {
        let Some(proposal) = dialogue
            .as_ref()
            .filter(|_| only_bridge(record.sender, bridge).is_ok())
            .filter(|dialogue| {
                let id = dialogue.registration();
                registration.is_none_or(|wanted| wanted == id)
                    && (pair
                        || attached.iter().any(|held| {
                            held.attachment.registration == id
                                && held.attachment.bridge == bridge
                                && record.message.seq > held.begun
                        }))
            })
            .and_then(|dialogue| dialogue.operation_for(me))
        else {
            continue;
        };
        // A bridge that did not learn whether it was heard says the same proposal again.
        if proposal.class != rtk_proto::CeremonyClass::BridgeProposedOperation
            || out
                .iter()
                .any(|(held, _): &(Proposal, _)| held.id == proposal.id)
            || taken(&records, bridge, proposal.id)
                .is_some_and(|(by, _)| by != (me, endpoint.device()))
            || in_doubt(&records, &unread, bridge, proposal.id)
            || crate::identity::routed(&proposal).map_or(true, |routed| routed && !named)
            || store
                .get::<bool>(key_of(proposal.id)?)
                .await?
                .unwrap_or(false)
        {
            continue;
        }
        if let Ok(operation) = serde_json::from_slice::<Operation>(&proposal.decision) {
            out.push((proposal, operation));
        }
    }
    Ok(out)
}

/// Whether somebody may have taken `proposal` before the device that [`taken`] names, in a message
/// this endpoint cannot read: a burn of what they said must not make the operation run again.
fn in_doubt(
    records: &[(ControlRecord, Option<Dialogue>)],
    unread: &[Seq],
    bridge: PrincipalId,
    proposal: ProposalId,
) -> bool {
    let asked = records.iter().find(|(record, dialogue)| {
        only_bridge(record.sender, bridge).is_ok()
            && matches!(dialogue, Some(Dialogue::OperationProposal { proposal: p, .. }) if p.id == proposal)
    });
    let Some((asked, _)) = asked else {
        return false;
    };
    let taken = taken(records, bridge, proposal).map(|(_, said)| said.seq);
    unread
        .iter()
        .any(|seq| *seq > asked.message.seq && taken.is_none_or(|taken| *seq < taken))
}

/// What `bridge` last said became of its copy of `message`, which burned: when it was posted, its
/// state and its files.
pub async fn burned_copy(
    endpoint: &Endpoint,
    bridge: PrincipalId,
    registration: RegistrationId,
    message: MessageRef,
) -> Result<Option<(Timestamp, CopyState, CopyFiles)>> {
    // It is said after the message, so nothing earlier is read.
    let mut last = None;
    for (record, dialogue) in read_all(endpoint, message.space, message.seq).await? {
        if let Some(Dialogue::CopyBurned {
            registration: of,
            message: burned,
            posted_at,
            state,
            files,
        }) = dialogue
            && (of, burned) == (registration, message)
            && only_bridge(record.sender, bridge).is_ok()
        {
            last = Some((posted_at, state, files));
        }
    }
    Ok(last)
}

/// The device that confirmed `proposal` first in the space's own order, which every member reads
/// alike. Only a principal it was proposed to can take it.
fn taken(
    records: &[(ControlRecord, Option<Dialogue>)],
    bridge: PrincipalId,
    proposal: ProposalId,
) -> Option<((PrincipalId, DeviceId), MessageRef)> {
    let mut held = None;
    for (record, dialogue) in records {
        match dialogue {
            Some(asked @ Dialogue::OperationProposal { proposal: p, .. })
                if p.id == proposal && only_bridge(record.sender, bridge).is_ok() =>
            {
                held = held.or(Some(asked));
            }
            Some(Dialogue::OperationTaken { proposal: p, .. })
                if *p == proposal
                    && held.is_some_and(|asked: &Dialogue| {
                        asked.operation_for(record.sender).is_some()
                    }) =>
            {
                return Some(((record.sender, record.device), record.message));
            }
            _ => {}
        }
    }
    None
}

/// Confirm one proposed operation on an enrolled device of this principal. The proposal is used
/// once, whoever of those it was proposed to confirms it first in the space's order; the operation
/// then runs only through this endpoint's own request path, under this principal's current
/// authority, never the bridge's.
#[allow(clippy::too_many_arguments)]
pub async fn confirm_operation(
    endpoint: &Endpoint,
    client: &BrokerClient,
    store: &BridgeStore,
    space: SpaceId,
    bridge: PrincipalId,
    proposal: ProposalId,
    confirmation: Option<&Signed<CeremonyConfirmation>>,
    now: Timestamp,
) -> Result<ConfirmedOperation> {
    let (found, operation) = operation_proposals(endpoint, store, space, bridge)
        .await?
        .into_iter()
        .find(|(held, _)| held.id == proposal)
        .ok_or(Error(Outcome::NotFound))?;
    let confirmation = confirmation.ok_or(Error(Outcome::CeremonyRequired))?;
    let (key, valid_until) = endpoint
        .confirming_device(found.principal, &confirmation.statement)
        .await
        .map_err(mapped)?;
    confirm(
        store,
        &found,
        Some(confirmation),
        &EnrolledDevice {
            principal: found.principal,
            device: confirmation.statement.device,
            key,
            valid_until,
        },
        now,
    )?;
    // Said in the space before anything runs, so that of two who confirmed only one runs it. One
    // that was said by this device and stopped short of running is carried on from here.
    let records = read_all(endpoint, space, Seq(0)).await?;
    let said = match taken(&records, bridge, proposal) {
        Some((_, said)) => said.seq,
        None => {
            let registration = records
                .iter()
                .find_map(|(_, dialogue)| match dialogue {
                    Some(Dialogue::OperationProposal {
                        registration,
                        proposal: p,
                        ..
                    }) if p.id == proposal => Some(*registration),
                    _ => None,
                })
                .ok_or(Error(Outcome::NotFound))?;
            let taking = Dialogue::OperationTaken {
                registration,
                proposal,
            };
            send(endpoint, client, space, &taking).await?.seq
        }
    };
    // Who was first is known only once everything sequenced before it is held.
    let deadline = tokio::time::Instant::now() + TAKEN_WAIT;
    while endpoint.space_position(space).await.map_err(mapped)?.cursor < said {
        if tokio::time::Instant::now() >= deadline {
            return Err(Outcome::TargetUnavailable.into());
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    let records = read_all(endpoint, space, Seq(0)).await?;
    let unread = endpoint.unreadable_controls(space).await.map_err(mapped)?;
    if taken(&records, bridge, proposal).map(|(by, _)| by)
        != Some((found.principal, endpoint.device()))
        || in_doubt(&records, &unread, bridge, proposal)
        || !operation_proposals(endpoint, store, space, bridge)
            .await?
            .iter()
            .any(|(p, _)| *p == found)
    {
        return Err(Outcome::PolicyDenied.into());
    }
    // Single use: a second confirmation of the same proposal finds it spent.
    let spent = key_of(proposal)?;
    store
        .transaction(move |tx| {
            if crate::store::get::<bool>(tx, &spent)?.unwrap_or(false) {
                return Err(Outcome::PolicyDenied.into());
            }
            crate::store::put(tx, &spent, &true)
        })
        .await?;
    Ok(ConfirmedOperation::new(found.principal, operation))
}
/// How long the space's order may take to come back to the device that confirmed.
const TAKEN_WAIT: std::time::Duration = std::time::Duration::from_secs(30);

async fn principal(endpoint: &Endpoint) -> Result<PrincipalId> {
    Ok(endpoint
        .identity()
        .await
        .map_err(mapped)?
        .certificate
        .statement
        .principal)
}
fn key_of(proposal: ProposalId) -> Result<Vec<u8>> {
    key("operation-consumed", &proposal)
}

/// The attachments that stand in `space`, as its members agree on them, without those the authority
/// journal has ended before the space was told.
pub async fn attachments(
    endpoint: &Endpoint,
    client: &BrokerClient,
    space: SpaceId,
) -> Result<Vec<BridgeAttachment>> {
    let mut out = Vec::new();
    for held in endpoint.bridge_attachments(space).await.map_err(mapped)? {
        let attachment = held.attachment;
        let attacher = (attachment.attacher, held.device);
        match crate::bridge::journal_ended(client, space, attachment.registration, attacher).await {
            Ok(false) => out.push(attachment),
            Ok(true) | Err(Error(Outcome::NotFound)) => {}
            Err(error) => return Err(error),
        }
    }
    Ok(out)
}

/// Open invitations into a bridged pair that `bridge` made for this principal and this principal has
/// not yet answered.
pub async fn pair_invitations(
    endpoint: &Endpoint,
    space: SpaceId,
    bridge: PrincipalId,
) -> Result<Vec<(RegistrationId, SpaceId, Signed<rtk_sdk::Invitation>)>> {
    let now = endpoint.now();
    let invited = last_invitations(endpoint, space, bridge).await?;
    Ok(invited
        .into_iter()
        .filter(|(_, (_, invitation, answered))| !answered && invitation.statement.expires > now)
        .map(|(registration, (pair, invitation, _))| (registration, pair, invitation))
        .collect())
}

/// The last invitation into each bridged pair that `bridge` made for this principal, and whether this
/// principal consented to it. An earlier one is over once there is another.
async fn last_invitations(
    endpoint: &Endpoint,
    space: SpaceId,
    bridge: PrincipalId,
) -> Result<BTreeMap<RegistrationId, (SpaceId, Signed<rtk_sdk::Invitation>, bool)>> {
    let me = principal(endpoint).await?;
    let records = read_all(endpoint, space, Seq(0)).await?;
    let answered: Vec<_> = records
        .iter()
        .filter_map(|(record, dialogue)| match dialogue {
            Some(Dialogue::PairOffer { offer, .. }) if record.sender == me => {
                Some(offer.invitation.clone())
            }
            _ => None,
        })
        .collect();
    Ok(records
        .into_iter()
        .filter_map(|(record, dialogue)| match dialogue? {
            Dialogue::PairInvitation {
                registration,
                space: pair,
                invitation,
            } if only_bridge(record.sender, bridge).is_ok()
                && invitation.statement.invitee == me
                && invitation.statement.space == pair
                && matches!(&invitation.statement.policy.kind, rtk_sdk::SpaceKind::BridgedPair {
                    bridge: through, counterpart, ..
                } if (*through, *counterpart) == (bridge, me)) =>
            {
                let answered = answered.contains(&invitation);
                Some((registration, (pair, invitation, answered)))
            }
            _ => None,
        })
        .collect())
}

/// What this endpoint's own contact consent made of a bridged pair invitation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PairAnswer {
    /// `allow`: the consent was signed and sent to the bridge.
    Offered(MessageRef),
    /// `ask`: held in the airlock until this principal decides in a ceremony; the offer is sent
    /// with [`send_pair_offer`] once it has.
    Held,
}

/// Evaluate a bridged pair invitation under this principal's own consent (`via-bridge` contact
/// is its own subject, `ask` for humans and `deny` for agents by default, PRD §12.9) and, on
/// `allow`, send the signed consent to the bridge.
pub async fn answer_pair(
    endpoint: &Endpoint,
    client: &BrokerClient,
    space: SpaceId,
    registration: RegistrationId,
    invitation: Signed<rtk_sdk::Invitation>,
) -> Result<PairAnswer> {
    let pair = invitation.statement.space;
    match endpoint
        .consider_invitation(invitation)
        .await
        .map_err(mapped)?
    {
        rtk_sdk::JoinDecision::Offer(offer) => Ok(PairAnswer::Offered(
            send_pair_offer(endpoint, client, space, registration, pair, *offer).await?,
        )),
        rtk_sdk::JoinDecision::Held { .. } => Ok(PairAnswer::Held),
        rtk_sdk::JoinDecision::Declined => Err(Outcome::DeclinedByRecipientPolicy.into()),
    }
}

/// Send the signed consent the airlock produced once this principal decided.
pub async fn send_pair_offer(
    endpoint: &Endpoint,
    client: &BrokerClient,
    space: SpaceId,
    registration: RegistrationId,
    pair: SpaceId,
    offer: rtk_sdk::JoinOffer,
) -> Result<MessageRef> {
    send(
        endpoint,
        client,
        space,
        &Dialogue::PairOffer {
            registration,
            space: pair,
            offer,
        },
    )
    .await
}

/// What this endpoint did with the last invitation into a bridged pair, kept with that invitation so
/// it is considered once.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
enum Considered {
    /// The consent was sent to the bridge.
    Offered,
    /// Held in the airlock until this principal decides in a ceremony.
    Held,
    /// Declined by this principal's consent or in the airlock: they are not asked about this pair again.
    Closed,
}

/// What serving the bridged pairs a space's bridge offers this principal did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PairReport {
    /// Invitations whose consent was sent to the bridge.
    pub offered: Vec<RegistrationId>,
    /// Invitations now waiting in the airlock for this principal's ceremony.
    pub held: Vec<RegistrationId>,
    /// Invitations this principal's consent declined, which the bridge was told.
    pub declined: Vec<RegistrationId>,
    /// Pair spaces joined.
    pub joined: Vec<SpaceId>,
}

/// How many invitations may find no place in one pass before the others wait for the next. What a
/// standing rule decides needs no place, so the first refusal does not end it.
const MAX_TURNED_AWAY: usize = 4;

/// Serve the bridged pairs `bridge` offers this principal in `space` (PRD §6.11, §17.6 "Start
/// talking"): each new invitation is judged once by this principal's own `via-bridge` contact
/// consent, an invitation held in the airlock is answered when the principal has accepted it in a
/// ceremony, and every Welcome the bridge left is joined, which the bridge is told once. The consent is the principal's, never
/// the bridge's; a decline reaches the platform user only as "cannot be reached".
pub async fn serve_pairs(
    endpoint: &Endpoint,
    client: &BrokerClient,
    store: &BridgeStore,
    space: SpaceId,
    bridge: PrincipalId,
) -> Result<PairReport> {
    let mut report = PairReport::default();
    let invited = last_invitations(endpoint, space, bridge).await?;
    // The pass begins where the last one stopped asking for a place.
    let turn = key("pair-turn", &(space, bridge))?;
    let first: Option<RegistrationId> = store.get(turn.clone()).await?;
    let (mut turned_away, mut next) = (0, None);
    let (before, from): (Vec<_>, Vec<_>) = invited
        .iter()
        .partition(|(registration, _)| first.is_some_and(|first| **registration < first));
    for (registration, (pair, invitation, answered)) in from.into_iter().chain(before) {
        let (registration, pair, answered) = (*registration, *pair, *answered);
        let invitation = invitation.clone();
        let seen = key("pair-considered", &registration)?;
        let mut before: Option<(Considered, Signed<rtk_sdk::Invitation>)> =
            store.get(seen.clone()).await?;
        // What they declined stays declined, however late this endpoint comes to read of it.
        if let Some((state @ Considered::Held, about)) = &mut before
            && endpoint.invitation_declined(about).await.map_err(mapped)?
        {
            *state = Considered::Closed;
            store.put(seen.clone(), (*state, about.clone())).await?;
        }
        let before = before.and_then(|(before, about)| {
            (before == Considered::Closed || about == invitation).then_some(before)
        });
        if answered || invitation.statement.expires <= endpoint.now() {
            continue;
        }
        let considered = invitation.clone();
        let now = match before {
            Some(Considered::Held) => {
                // The airlock holds it until the ceremony. Once it is gone while the invitation is
                // open, either the principal accepted it (an offer waits to be sent) or it was
                // declined.
                let waiting = endpoint
                    .airlock()
                    .await
                    .map_err(mapped)?
                    .iter()
                    .any(|item| item.space == pair);
                if waiting {
                    continue;
                }
                match endpoint.accepted_join_offer(pair).await.map_err(mapped)? {
                    Some(offer) => {
                        endpoint
                            .keep_bridged_pair(pair, registration, space, bridge)
                            .await
                            .map_err(mapped)?;
                        send_pair_offer(endpoint, client, space, registration, pair, offer).await?;
                        report.offered.push(registration);
                        Considered::Offered
                    }
                    None => Considered::Closed,
                }
            }
            Some(_) => continue,
            None if turned_away == MAX_TURNED_AWAY => {
                next.get_or_insert(registration);
                continue;
            }
            None => {
                // If a standing rule about contact takes it, nobody is told where their words go, and
                // they cross only if the manifest opts in to this bridge.
                endpoint
                    .keep_bridged_pair(pair, registration, space, bridge)
                    .await
                    .map_err(mapped)?;
                match answer_pair(endpoint, client, space, registration, invitation).await {
                    Ok(PairAnswer::Offered(_)) => {
                        report.offered.push(registration);
                        Considered::Offered
                    }
                    Ok(PairAnswer::Held) => {
                        report.held.push(registration);
                        Considered::Held
                    }
                    // Enough waits before this principal. This one stays outside until there is room.
                    Err(Error(Outcome::Overloaded)) => {
                        turned_away += 1;
                        continue;
                    }
                    Err(Error(Outcome::DeclinedByRecipientPolicy)) => {
                        send(
                            endpoint,
                            client,
                            space,
                            &Dialogue::PairDeclined {
                                registration,
                                space: pair,
                            },
                        )
                        .await?;
                        // The platform user is told only that nobody is reached, whatever the
                        // reason. Whose rule it was reads it here, on their own device.
                        rtk_env::log::note!(
                            Refused,
                            rtk_env::log::Step::Bridge,
                            "your own contact consent declined a conversation from a platform",
                            registration = registration,
                            space = space,
                            bridge = bridge,
                            outcome = Outcome::DeclinedByRecipientPolicy
                        );
                        report.declined.push(registration);
                        Considered::Closed
                    }
                    Err(error) => return Err(error),
                }
            }
        };
        store.put(seen, (now, considered)).await?;
    }
    if let Some(next) = next {
        store.put(turn, next).await?;
    }
    report.joined = accept_pair_welcomes(endpoint, space, bridge).await?;
    for (registration, (pair, ..)) in invited {
        let said = key("pair-joined-said", &registration)?;
        let inside = endpoint.space_info(pair).await;
        if inside.is_ok_and(|info| info.state == rtk_sdk::SpaceState::Active)
            && !store.get(said.clone()).await?.unwrap_or(false)
        {
            let joined = Dialogue::PairJoined {
                registration,
                space: pair,
            };
            send(endpoint, client, space, &joined).await?;
            store.put(said, true).await?;
        }
    }
    Ok(report)
}

/// Join every bridged pair `bridge` has admitted this principal to and this endpoint has not
/// yet joined. Returns the pair spaces joined.
pub async fn accept_pair_welcomes(
    endpoint: &Endpoint,
    space: SpaceId,
    bridge: PrincipalId,
) -> Result<Vec<SpaceId>> {
    let me = principal(endpoint).await?;
    let mut joined = Vec::new();
    for (record, dialogue) in read_all(endpoint, space, Seq(0)).await? {
        let Some(Dialogue::PairWelcome {
            space: pair,
            welcome,
            ..
        }) = dialogue
        else {
            continue;
        };
        if only_bridge(record.sender, bridge).is_err()
            || welcome.invitation.statement.invitee != me
            || welcome.invitation.statement.space != pair
            || endpoint.space_info(pair).await.is_ok()
        {
            continue;
        }
        match endpoint.accept_welcome(welcome).await.map_err(mapped) {
            Ok(_) => joined.push(pair),
            // A stale welcome never blocks the pair joins after it.
            Err(error) if !crate::bridge::transient(&error.0) => {
                note!(
                    Refused,
                    Step::Bridge,
                    "pair welcome refused; the next one is tried",
                    space,
                    pair,
                    bridge,
                    outcome = error.0
                );
            }
            Err(error) => return Err(error),
        }
    }
    Ok(joined)
}

/// The link proposal `bridge` issued under `proposal`, for rendering or to show what was linked.
pub async fn proposal(
    endpoint: &Endpoint,
    space: SpaceId,
    bridge: PrincipalId,
    proposal: ProposalId,
) -> Result<Option<Proposal>> {
    find(endpoint, space, Seq(0), |record, dialogue| match dialogue {
        Dialogue::LinkChallenge { proposal: held, .. }
            if held.id == proposal && only_bridge(record.sender, bridge).is_ok() =>
        {
            Some(held.clone())
        }
        _ => None,
    })
    .await
}
