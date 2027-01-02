//! What a bridge and a member say to each other inside an attachment's space (PRD §17.6
//! "Identity of bridged humans", "Typed operations from a bridge", "Start talking").
//!
//! A bridge is a member of the space it serves, so the ceremonies that need both sides cross as
//! sealed controls in that space, not as new broker protocol. The member's device, not the
//! bridge, confirms: a link needs a one-time code confirmed on an enrolled device, and a typed
//! operation from a linked platform account is a proposal the linked principal confirms under
//! its own authority.
//!
//! Every member of the space can read these controls, so none of them carries anything the
//! space has not already seen or that could be used by anyone but its subject: a confirmation
//! is bound to the requesting principal's own device and works once, a proposal repeats an
//! operation the bridge already sealed into the space as data. They are addressed by the
//! identifiers only the requester holds, not by an audience restriction: the broker delivers
//! nothing outside an audience, and a member that never receives a sequence number stalls its
//! cursor.
use crate::error::{malformed, mapped};
use crate::identity::Account;
use crate::{Error, Result};
use rtk_proto::{CeremonyConfirmation, ControlPayload, Payload, Proposal, Signed};
use rtk_sdk::{BrokerClient, Compose, ControlRecord, Endpoint};
use rtk_types::{
    MessageRef, Outcome, PrincipalId, ProposalId, RegistrationId, Seq, SpaceId, WakeLevel,
};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, time::Duration};

/// The control name every dialogue message carries.
pub const DIALOGUE: &str = "rtk-bridges.dialogue";
const WAIT: Duration = Duration::from_secs(30);

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum Dialogue {
    /// Member to bridge: begin linking this platform account to the sender.
    LinkRequest {
        registration: RegistrationId,
        account: Account,
    },
    /// Bridge to member: the code went to the platform account; confirm on an enrolled device.
    LinkChallenge {
        registration: RegistrationId,
        request: MessageRef,
        proposal: Proposal,
    },
    LinkLimited {
        registration: RegistrationId,
        request: MessageRef,
        retry_at: rtk_types::Timestamp,
    },
    /// Member to bridge: the code as the human typed it, and the device's signed confirmation.
    LinkConfirm {
        registration: RegistrationId,
        proposal: ProposalId,
        code: String,
        confirmation: Signed<CeremonyConfirmation>,
    },
    /// Member to bridge: remove this mapping, personally or as space administrator.
    Unlink {
        registration: RegistrationId,
        account: Account,
        principal: PrincipalId,
    },
    /// Bridge to member: the outcome of a confirmation or unlink request.
    LinkResult {
        registration: RegistrationId,
        confirmation: MessageRef,
        outcome: Option<Outcome>,
    },
    /// Bridge to whoever may confirm a typed operation a platform account sent: the linked
    /// principal the proposal names, or, for an account nobody can confirm for, each of the
    /// `approvers` the space's policy names, for whom the proposal reads as their own. It carries
    /// no authority.
    OperationProposal {
        registration: RegistrationId,
        proposal: Proposal,
        approvers: BTreeSet<PrincipalId>,
    },
    /// Bridge to the counterpart of a conversation a platform user started: the invitation into
    /// the bridged pair space (PRD §6.11). The counterpart's own `via-bridge` contact consent
    /// decides what happens to it.
    PairInvitation {
        registration: RegistrationId,
        space: SpaceId,
        invitation: Signed<rtk_sdk::Invitation>,
    },
    /// Counterpart to bridge: its signed consent to that exact invitation.
    PairOffer {
        registration: RegistrationId,
        space: SpaceId,
        offer: rtk_sdk::JoinOffer,
    },
    /// Bridge to counterpart: the Welcome of the admitted counterpart.
    PairWelcome {
        registration: RegistrationId,
        space: SpaceId,
        welcome: rtk_sdk::Welcome,
    },
    /// Counterpart to bridge: its own consent declined the conversation. The platform user is told
    /// only that the person cannot be reached this way (`declined-by-recipient-policy`).
    PairDeclined {
        registration: RegistrationId,
        space: SpaceId,
    },
    /// Member to everyone: the sender's device confirmed this proposed operation and is about to
    /// run it. The space's own order decides between two who confirmed: the first one sequenced
    /// runs it, and nobody else does.
    OperationTaken {
        registration: RegistrationId,
        proposal: ProposalId,
    },
    /// Bridge to the space: the platform accepted content or just a placeholder (§21.1).
    Mirrored {
        registration: RegistrationId,
        message: MessageRef,
        placeholder: bool,
    },
    /// Bridge to everyone: what became of its copy of a burned message. The last one about a message
    /// counts.
    CopyBurned {
        registration: RegistrationId,
        message: MessageRef,
        posted_at: rtk_types::Timestamp,
        state: crate::outbound::CopyState,
        files: crate::outbound::CopyFiles,
    },
    /// The bridge reports a stop before sharing the Matrix room key, or its end.
    MatrixHold {
        registration: RegistrationId,
        held: bool,
    },
    /// Counterpart to bridge: a device of theirs joined the conversation and reads what is said there.
    PairJoined {
        registration: RegistrationId,
        space: SpaceId,
    },
}

/// Seal `dialogue` into `space`.
pub async fn send(
    endpoint: &Endpoint,
    client: &BrokerClient,
    space: rtk_types::SpaceId,
    dialogue: &Dialogue,
) -> Result<MessageRef> {
    // Each durable reply describes one proposal, change of copy state or
    // admission. A stop after acceptance must reuse the same outbox row.
    let once = match dialogue {
        Dialogue::LinkChallenge { .. }
        | Dialogue::LinkLimited { .. }
        | Dialogue::LinkResult { .. }
        | Dialogue::CopyBurned { .. }
        | Dialogue::PairWelcome { .. } => {
            let bytes = rtk_codec::to_vec(&("rtk-bridges.reply", dialogue)).map_err(malformed)?;
            let mut key = [0; 16];
            key.copy_from_slice(&rtk_crypto::sha256(&bytes)[..16]);
            Some(rtk_types::RequestId::from_bytes(key))
        }
        _ => None,
    };
    let outbox = queue(endpoint, space, dialogue, once).await?;
    client.wait_accepted(outbox, WAIT).await.map_err(mapped)?;
    endpoint.sent_ref(outbox).await.map_err(mapped)
}

pub(crate) async fn queue(
    endpoint: &Endpoint,
    space: SpaceId,
    dialogue: &Dialogue,
    once: Option<rtk_types::RequestId>,
) -> Result<rtk_sdk::OutboxId> {
    let info = endpoint.space_info(space).await.map_err(mapped)?;
    let body = rtk_codec::to_vec(dialogue).map_err(malformed)?;
    let submission = once.map(|key| (key, rtk_crypto::sha256(&body)));
    let mut compose = Compose::new(
        space,
        info.main_thread,
        Payload::Control(ControlPayload::Domain {
            name: DIALOGUE.into(),
            body,
        }),
    );
    compose.wake = WakeLevel::None;
    match submission {
        Some((key, intent)) => endpoint.send_idempotent(compose, key, intent).await,
        None => endpoint.send(compose).await,
    }
    .map_err(mapped)
}

/// What this endpoint holds of the dialogue in `space` after `after`: the message, its sender and
/// the decoded body, absent when it does not decode. Messages not addressed here are absent.
pub async fn read(
    endpoint: &Endpoint,
    space: rtk_types::SpaceId,
    after: Seq,
    limit: usize,
) -> Result<Vec<(ControlRecord, Option<Dialogue>)>> {
    Ok(endpoint
        .control_records(space, DIALOGUE.into(), after, limit)
        .await
        .map_err(mapped)?
        .into_iter()
        .map(|record| {
            let dialogue = rtk_codec::from_slice::<Dialogue>(&record.body).ok();
            (record, dialogue)
        })
        .collect())
}

/// Dialogue messages read per page. A page bounds the work of one read; it never bounds how
/// long a conversation may be.
const PAGE: usize = 256;

/// The first answer `choose` finds among the dialogue messages after `after`, reading page by
/// page until it finds one or the log ends.
pub async fn find<T>(
    endpoint: &Endpoint,
    space: rtk_types::SpaceId,
    mut after: Seq,
    mut choose: impl FnMut(&ControlRecord, &Dialogue) -> Option<T>,
) -> Result<Option<T>> {
    loop {
        let page = read(endpoint, space, after, PAGE).await?;
        let Some((last, _)) = page.last() else {
            return Ok(None);
        };
        after = last.message.seq;
        let full = page.len() == PAGE;
        for (record, dialogue) in &page {
            if let Some(dialogue) = dialogue
                && let Some(found) = choose(record, dialogue)
            {
                return Ok(Some(found));
            }
        }
        if !full {
            return Ok(None);
        }
    }
}

/// Every dialogue message after `after`, page by page.
pub async fn read_all(
    endpoint: &Endpoint,
    space: rtk_types::SpaceId,
    mut after: Seq,
) -> Result<Vec<(ControlRecord, Option<Dialogue>)>> {
    let mut all = Vec::new();
    loop {
        let page = read(endpoint, space, after, PAGE).await?;
        let Some((last, _)) = page.last() else {
            return Ok(all);
        };
        after = last.message.seq;
        let full = page.len() == PAGE;
        all.extend(page);
        if !full {
            return Ok(all);
        }
    }
}

/// The registration a dialogue message is about.
impl Dialogue {
    pub fn registration(&self) -> RegistrationId {
        match self {
            Self::LinkRequest { registration, .. }
            | Self::LinkChallenge { registration, .. }
            | Self::LinkLimited { registration, .. }
            | Self::Unlink { registration, .. }
            | Self::LinkConfirm { registration, .. }
            | Self::LinkResult { registration, .. }
            | Self::OperationProposal { registration, .. }
            | Self::PairInvitation { registration, .. }
            | Self::PairOffer { registration, .. }
            | Self::PairWelcome { registration, .. }
            | Self::PairDeclined { registration, .. }
            | Self::PairJoined { registration, .. }
            | Self::OperationTaken { registration, .. }
            | Self::MatrixHold { registration, .. }
            | Self::Mirrored { registration, .. }
            | Self::CopyBurned { registration, .. } => *registration,
        }
    }
    /// The operation this proposes to `principal`, if it does, as theirs to confirm.
    pub(crate) fn operation_for(&self, principal: PrincipalId) -> Option<Proposal> {
        let Self::OperationProposal {
            proposal,
            approvers,
            ..
        } = self
        else {
            return None;
        };
        (proposal.principal == principal || approvers.contains(&principal)).then(|| Proposal {
            principal,
            ..proposal.clone()
        })
    }
}

/// A ceremony the member's own endpoint must refuse to start from anything but its own act.
pub(crate) fn only_bridge(sender: PrincipalId, bridge: PrincipalId) -> Result<()> {
    if sender == bridge {
        Ok(())
    } else {
        Err(Error(Outcome::PolicyDenied))
    }
}

use crate::bridge::{Bridge, transient};
use crate::identity::EnrolledDevice;
use crate::mirror::fresh_request;
use crate::outbound::{Delivery, PlatformTransport};
use crate::registration::Registration;
use crate::store::{BridgeStore, get, key, put};
use rtk_env::log::{Step, note};
use rtk_sdk::{EffectOutcome, EffectRunner};
use rtk_types::RequestId;

/// Dialogue messages one page of a serving pass reads, and the pages a pass reads.
const SERVE_PAGE: usize = 32;
const PASS_PAGES: usize = 8;

/// What one pass over a bridge's dialogue did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DialogueReport {
    /// Messages handled to a conclusion.
    pub handled: usize,
    /// Messages refused for good, each with the typed reason; the pass moved on.
    pub refused: Vec<Outcome>,
    /// Why the pass stopped early.
    pub deferred: Option<Outcome>,
    /// Consents to bridged pairs that could not be taken yet, each with the reason. They are kept
    /// for the next pass and hold up nothing else.
    pub waiting: Vec<Outcome>,
}

/// How long one pass tries at most to bring in those whose consents are kept.
const TAKING: Duration = Duration::from_secs(20);

#[derive(Clone, Serialize, Deserialize)]
struct LinkProgress {
    proposal: Proposal,
    delivered: bool,
    sent: bool,
}

impl<T: PlatformTransport> Bridge<T> {
    /// Serve what members of the attachment's space have said to this bridge. A fault in one
    /// message never stops the pass: a definite refusal is reported to the sender where it can
    /// be, and only a transient fault ends the pass before that message.
    pub async fn serve_dialogue(&self, registration: &Registration) -> Result<DialogueReport> {
        let config = registration.config();
        let mut report = DialogueReport::default();
        self.sync(registration).await?;
        drop(registration.admit(self.clock.now()).await?);
        if !self.ready(config.id).await? {
            return Ok(report);
        }
        let me = self.principal().await?;
        if registration.is_pair().await?
            && let Err(error) = self.tell_pair_link(registration).await
        {
            note!(
                Warn,
                Step::Bridge,
                "pair link notice deferred until next pass",
                registration = config.id,
                outcome = error.0
            );
        }
        let cursor_key = key("dialogue-cursor", &config.id)?;
        let mut cursor: Seq = self.store.get(cursor_key.clone()).await?.unwrap_or(Seq(0));
        // A pass reads a bounded number of pages, so one busy space cannot hold the loop; the
        // cursor carries the rest to the next pass.
        let mut records = Vec::new();
        let mut from = cursor;
        for _ in 0..PASS_PAGES {
            let page = read(&self.endpoint, config.space, from, SERVE_PAGE).await?;
            let full = page.len() == SERVE_PAGE;
            let Some((last, _)) = page.last() else {
                break;
            };
            from = last.message.seq;
            records.extend(page);
            if !full {
                break;
            }
        }
        for (record, dialogue) in records {
            let verdict = match dialogue {
                _ if record.sender == me => Ok(()),
                Some(Dialogue::LinkRequest {
                    registration: id,
                    account,
                }) if id == config.id => self.link_request(registration, &record, account).await,
                Some(Dialogue::Unlink {
                    registration: id,
                    account,
                    principal,
                }) if id == config.id => {
                    self.unlink(registration, &record, account, principal).await
                }
                Some(Dialogue::LinkConfirm {
                    registration: id,
                    proposal,
                    code,
                    confirmation,
                }) if id == config.id => {
                    self.link_confirm(registration, &record, proposal, &code, confirmation)
                        .await
                }
                Some(Dialogue::PairOffer {
                    registration: pair,
                    space,
                    offer,
                }) => {
                    self.keep_consent(registration, &record, pair, space, offer)
                        .await
                }
                Some(Dialogue::PairDeclined {
                    registration: pair,
                    space,
                }) => self.pair_declined(&record, pair, space).await,
                Some(Dialogue::PairJoined {
                    registration: pair,
                    space,
                }) => self.pair_joined(&record, pair, space).await,
                Some(Dialogue::OperationTaken {
                    registration: id,
                    proposal,
                }) if id == config.id => self.operation_settled(id, proposal).await,
                _ => Ok(()),
            };
            match verdict {
                Ok(()) => report.handled += 1,
                Err(error) if transient(&error.0) => {
                    report.deferred = Some(error.0);
                    break;
                }
                Err(error) => report.refused.push(error.0),
            }
            cursor = record.message.seq;
            let slot = cursor_key.clone();
            self.store
                .transaction(move |tx| {
                    put(tx, &slot, &cursor)?;
                    crate::store::delete(tx, &key("unlink-done", &record.message)?)
                })
                .await?;
        }
        self.take_consents(registration, &mut report).await?;
        Ok(report)
    }

    /// Keep the counterpart's consent to a bridged pair this bridge opened for
    /// [`take_consents`](Self::take_consents). Only the invitee is heard, about an invitation of
    /// this bridge that is still open or was the last. The latest consent counts, unless they are
    /// being admitted by an earlier one.
    async fn keep_consent(
        &self,
        via: &Registration,
        record: &ControlRecord,
        pair: RegistrationId,
        space: SpaceId,
        offer: rtk_sdk::JoinOffer,
    ) -> Result<()> {
        let held = Registration::open(self.store.clone(), pair).await?;
        if !held.is_pair().await?
            || held.config().space != space
            || offer.invitation.statement.space != space
            || offer.invitation.statement.invitee != record.sender
            || self.is("pair-admitted", pair).await?
        {
            return Err(Outcome::PolicyDenied.into());
        }
        // One that comes too late for the last invitation is kept too: whoever waits for it is told.
        if self.last_invitation(pair).await?.as_ref() != Some(&offer.invitation)
            && !self.is_open(&offer.invitation).await?
        {
            return Err(Outcome::NotAdmitted.into());
        }
        if self.under_way(pair).await?.is_some() {
            return Err(Outcome::CasConflict.into());
        }
        self.store.put(key("pair-consent", &pair)?, offer).await?;
        let waiting = key("pair-consents", &via.config().id)?;
        let mut pairs: BTreeSet<RegistrationId> =
            self.store.get(waiting.clone()).await?.unwrap_or_default();
        pairs.insert(pair);
        self.store.put(waiting, pairs).await
    }

    /// Try to admit everybody whose consent is kept, side by side and for at most [`TAKING`]. One
    /// that cannot be taken yet is kept for the next pass, as long as it is good. Where it cannot be
    /// taken any more, the platform user is told.
    async fn take_consents(&self, via: &Registration, report: &mut DialogueReport) -> Result<()> {
        let waiting = key("pair-consents", &via.config().id)?;
        let mut pairs: BTreeSet<RegistrationId> =
            self.store.get(waiting.clone()).await?.unwrap_or_default();
        let tried = pairs.clone().into_iter().map(async |pair| {
            // On the heap: it is by far the largest thing a dialogue pass waits for.
            let taken = Box::pin(async {
                match self.take_consent(via, pair).await {
                    Err(error) if !waits(&error.0) => match self.give_up(pair).await {
                        Err(untold) if waits(&untold.0) => Err(untold),
                        _ => Err(error),
                    },
                    taken => taken,
                }
            });
            let taken = tokio::time::timeout(TAKING, taken).await;
            (
                pair,
                taken.unwrap_or_else(|_| Err(Outcome::DurablyQueued.into())),
            )
        });
        for (pair, taken) in futures::future::join_all(tried).await {
            match taken {
                Err(error) if waits(&error.0) => {
                    report.waiting.push(error.0);
                    continue;
                }
                Err(error) => report.refused.push(error.0),
                Ok(()) => {}
            }
            self.store.delete(key("pair-consent", &pair)?).await?;
            pairs.remove(&pair);
            self.store.put(waiting.clone(), pairs.clone()).await?;
        }
        Ok(())
    }

    /// Admit the counterpart of `pair` by the consent kept for it, through the SDK's ordinary
    /// admission, and hand them the Welcome. An admission under way is finished, not begun again, and
    /// one that the broker refused uses the consent up: another needs another invitation (PRD §6.11).
    /// Whoever's device is no longer in the space where it finds the Welcome gets it once that device
    /// is back, and the platform user is told meanwhile that they cannot be reached.
    async fn take_consent(&self, via: &Registration, pair: RegistrationId) -> Result<()> {
        // They declined since.
        let Some(offer) = self.consent(pair).await? else {
            return Ok(());
        };
        let endpoint = &self.endpoint;
        let invitation = offer.invitation.clone();
        let agreed = offer.certificate.statement.device;
        let session = self.client_for(invitation.statement.space).await?;
        let client = session.as_ref();
        let done = async || {
            let forgotten = endpoint.forget_native_admission(&invitation).await;
            forgotten.map_err(mapped)
        };
        // An earlier pass stopped after it handed them the Welcome.
        if self.is("pair-admitted", pair).await? {
            return done().await;
        }
        let begun = endpoint.native_admission(&invitation).await;
        let admission = match begun.map_err(mapped)? {
            Some(admission) if crate::attach::has_failed(endpoint, admission).await? => {
                return Err(Outcome::NotAdmitted.into());
            }
            Some(admission) => admission,
            None => {
                if !self.is_good(via, pair, &offer).await? {
                    return Err(Outcome::NotAdmitted.into());
                }
                crate::attach::begin_admission(endpoint, client, self.kt.as_ref(), offer, None)
                    .await?
            }
        };
        rtk_env::failpoint!("bridge.pair.begun").map_err(|_| Error(Outcome::JournalUnavailable))?;
        let welcome = match crate::attach::finish_admission(endpoint, client, admission).await {
            Ok(welcome) => welcome,
            Err(_) if crate::attach::has_failed(endpoint, admission).await? => {
                return Err(Outcome::NotAdmitted.into());
            }
            // Nobody knows yet whether they are in.
            Err(_) => return Err(Outcome::DurablyQueued.into()),
        };
        endpoint
            .publish_pair_policy(client, admission.space)
            .await
            .map_err(mapped)?;
        if !self.reaches(via, agreed).await? {
            self.pair_unreachable(pair).await?;
            return Err(Outcome::TargetUnavailable.into());
        }
        send(
            endpoint,
            &self.client,
            via.config().space,
            &Dialogue::PairWelcome {
                registration: pair,
                space: admission.space,
                welcome,
            },
        )
        .await?;
        rtk_env::failpoint!("bridge.pair.welcomed")
            .map_err(|_| Error(Outcome::JournalUnavailable))?;
        self.store.put(key("pair-admitted", &pair)?, true).await?;
        done().await
    }

    /// Whether `device` is in the space that `via` serves. The Welcome of the device that agreed is
    /// left there, and another device of the same person cannot use it.
    async fn reaches(&self, via: &Registration, device: rtk_types::DeviceId) -> Result<bool> {
        let here = self.endpoint.space_info(via.config().space).await;
        Ok(here.map_err(mapped)?.devices.contains(&device))
    }

    /// Take the device that was admitted into `pair` out of it again if it left the space `via` before
    /// it had its Welcome, so that its person can be invited on the device they use now.
    async fn drop_stranded(&self, via: &Registration, pair: RegistrationId) -> Result<()> {
        let Some(offer) = self.consent(pair).await? else {
            return Ok(());
        };
        let (space, device) = (
            offer.invitation.statement.space,
            offer.certificate.statement.device,
        );
        if self.is("pair-admitted", pair).await?
            || self.under_way(pair).await?.is_none()
            || self.reaches(via, device).await?
        {
            return Ok(());
        }
        let endpoint = &self.endpoint;
        let inside = endpoint.space_info(space).await.map_err(mapped)?;
        if inside.devices.contains(&device) {
            let removal = endpoint.queue_native_removal(space, device).await;
            let removal = removal.map_err(mapped)?;
            let removed = endpoint.commit_native_change(&self.client, removal).await;
            removed.map_err(mapped)?;
        }
        // The consent goes last: until then this is done again.
        let forgotten = endpoint.forget_native_admission(&offer.invitation).await;
        forgotten.map_err(mapped)?;
        self.store.delete(key("pair-consent", &pair)?).await
    }

    /// Whether the counterpart of `pair` can be admitted by `offer`: the invitation is open, they did
    /// not decline since, and the device that agreed is still in the space that `via` serves, where it
    /// finds its Welcome. The admission itself refuses a consent that has run out.
    async fn is_good(
        &self,
        via: &Registration,
        pair: RegistrationId,
        offer: &rtk_sdk::JoinOffer,
    ) -> Result<bool> {
        Ok(self.is_open(&offer.invitation).await?
            && !self.is("pair-declined", pair).await?
            && self
                .reaches(via, offer.certificate.statement.device)
                .await?)
    }

    /// Nobody comes into `pair` by the last invitation any more: the platform user is told, and may
    /// ask for another one.
    async fn give_up(&self, pair: RegistrationId) -> Result<()> {
        // First what lets the user ask again: whatever becomes of the words.
        if let Some(last) = self.last_invitation(pair).await? {
            let (space, invitee) = (last.statement.space, last.statement.invitee);
            let ended = self.endpoint.end_invitations(space, invitee).await;
            ended.map_err(mapped)?;
        }
        rtk_env::failpoint!("bridge.pair.given_up")
            .map_err(|_| Error(Outcome::JournalUnavailable))?;
        self.pair_unreachable(pair).await
    }

    /// The consent kept for `pair`.
    async fn consent(&self, pair: RegistrationId) -> Result<Option<rtk_sdk::JoinOffer>> {
        self.store.get(key("pair-consent", &pair)?).await
    }

    /// The admission begun with the consent kept for `pair`, unless the broker refused it for good.
    async fn under_way(&self, pair: RegistrationId) -> Result<Option<rtk_sdk::PendingAdmission>> {
        let Some(offer) = self.consent(pair).await? else {
            return Ok(None);
        };
        crate::attach::under_way(&self.endpoint, &offer.invitation).await
    }

    /// The last invitation made for the counterpart of `pair`, whether or not it went out yet.
    async fn last_invitation(
        &self,
        pair: RegistrationId,
    ) -> Result<Option<Signed<rtk_sdk::Invitation>>> {
        self.store.get(key("pair-invitation", &pair)?).await
    }

    async fn is_open(&self, invitation: &Signed<rtk_sdk::Invitation>) -> Result<bool> {
        let open = self.endpoint.invitation_is_open(invitation).await;
        open.map_err(mapped)
    }

    /// Whether `pair` is marked as `what`.
    async fn is(&self, what: &str, pair: RegistrationId) -> Result<bool> {
        Ok(self.store.get(key(what, &pair)?).await? == Some(true))
    }

    /// Tell the platform user, once for each invitation, that whom they wanted to talk to cannot be
    /// reached, in words that say nothing of why.
    async fn pair_unreachable(&self, pair: RegistrationId) -> Result<()> {
        let held = Registration::open(self.store.clone(), pair).await?;
        let invitation = self.last_invitation(pair).await?;
        let about = statement_about(held.config().space, &("pair-declined", pair, invitation))?;
        self.deliver_direct(
            &held,
            about,
            &held.config().target,
            Some(crate::start::UNREACHABLE.into()),
        )
        .await
    }

    /// The counterpart's consent declined a pair this bridge opened: the platform user is told. Only
    /// the counterpart the pair names can decline it. A consent of theirs that was not acted on yet
    /// goes with it. One that they are being admitted by is told of once that has failed.
    async fn pair_declined(
        &self,
        record: &ControlRecord,
        pair: RegistrationId,
        space: SpaceId,
    ) -> Result<()> {
        self.of_counterpart(record, pair, space).await?;
        if self.is("pair-admitted", pair).await? {
            return Ok(());
        }
        self.store.put(key("pair-declined", &pair)?, true).await?;
        if self.under_way(pair).await?.is_some() {
            return Ok(());
        }
        self.store.delete(key("pair-consent", &pair)?).await?;
        self.pair_unreachable(pair).await
    }

    /// The counterpart is in: a platform user who was told that they are not reads so, once for each
    /// conversation, however often it is said.
    async fn pair_joined(
        &self,
        record: &ControlRecord,
        pair: RegistrationId,
        space: SpaceId,
    ) -> Result<()> {
        let held = self.of_counterpart(record, pair, space).await?;
        let info = self.endpoint.space_info(space).await.map_err(mapped)?;
        if !info.members.contains(&record.sender) {
            return Err(Outcome::NotAdmitted.into());
        }
        // Only the counterpart can say its device has consumed the Welcome.
        self.store.put(key("pair-joined", &pair)?, true).await?;
        let config = held.config();
        let awaited = pair_awaited(config, &config.target, record.sender)?;
        let Some(asked) = self.store.get::<String>(awaited).await? else {
            return Ok(());
        };
        let about = joined_statement(space, pair)?;
        let words = crate::start::HAS_JOINED.replace("{handle}", &asked);
        self.deliver_direct(&held, about, &held.config().target, Some(words))
            .await
    }

    /// The pair that `record` speaks of, whose counterpart is the only one to say anything about it.
    async fn of_counterpart(
        &self,
        record: &ControlRecord,
        pair: RegistrationId,
        space: SpaceId,
    ) -> Result<Registration> {
        let held = Registration::open(self.store.clone(), pair).await?;
        let info = self.endpoint.space_info(space).await.map_err(mapped)?;
        if !held.is_pair().await?
            || held.config().space != space
            || !matches!(
                info.kind,
                rtk_sdk::SpaceKind::BridgedPair { counterpart, .. } if counterpart == record.sender
            )
        {
            return Err(Outcome::PolicyDenied.into());
        }
        Ok(held)
    }

    async fn link_request(
        &self,
        registration: &Registration,
        record: &ControlRecord,
        account: Account,
    ) -> Result<()> {
        let config = registration.config();
        let now = self.clock.now();
        if account.platform != config.platform || account.workspace != config.namespace {
            return Err(Outcome::PolicyDenied.into());
        }
        account.validate()?;
        let progress_key = key("link-progress", &(config.id, record.message))?;
        let direct_key = key("direct-flight", &(config.id, record.message))?;
        let mut progress: Option<LinkProgress> = self.store.get(progress_key.clone()).await?;
        let planned = self
            .store
            .get::<Option<RequestId>>(direct_key)
            .await?
            .flatten()
            .is_some();
        let mut text = None;
        if progress.as_ref().is_none_or(|p| !p.delivered && !planned) {
            // The code exists only in the delivery that carries it: a challenge whose delivery
            // was never planned is made again.
            let keys = match self.transport.keys_of(registration, &account.user).await {
                Ok(keys) => keys,
                Err(error) => {
                    note!(
                        Refused,
                        Step::Bridge,
                        "a link code is said only in an encrypted room the person shares with the bridge alone",
                        registration = config.id,
                        outcome = error.0
                    );
                    return Err(error);
                }
            };
            // One per requester, three distinct requests per account in a sliding
            // code lifetime. A crash before delivery reuses the same reservation.
            let sender = key("link-sender", &record.sender)?;
            let recipient = key("link-requests", &account)?;
            let request = record.message;
            let limited = self
                .store
                .transaction(move |tx| {
                    let mut active: Vec<(MessageRef, rtk_types::Timestamp)> =
                        get(tx, &recipient)?.unwrap_or_default();
                    active.retain(|(_, until)| now < *until);
                    if active.iter().any(|(id, _)| *id == request) {
                        return Ok(None);
                    }
                    if let Some((last, until)) =
                        get::<(MessageRef, rtk_types::Timestamp)>(tx, &sender)?
                        && last != request
                        && now < until
                    {
                        return Ok(Some(until));
                    }
                    if active.len() >= 3 {
                        return Ok(active.iter().map(|r| r.1).min());
                    }
                    let reservation = (request, now.saturating_add(crate::identity::LINK_LIFETIME));
                    active.push(reservation);
                    put(tx, &sender, &reservation)?;
                    put(tx, &recipient, &active)?;
                    Ok(None)
                })
                .await?;
            if let Some(retry_at) = limited {
                note!(
                    Refused,
                    Step::Bridge,
                    "link code request limit reached",
                    registration = config.id
                );
                send(
                    &self.endpoint,
                    &self.client,
                    config.space,
                    &Dialogue::LinkLimited {
                        registration: config.id,
                        request,
                        retry_at,
                    },
                )
                .await
                .map_err(|_| Error(Outcome::JournalUnavailable))?;
                return Err(Outcome::PolicyDenied.into());
            }
            let (proposal, code) = self
                .identities()
                .challenge(
                    account.clone(),
                    keys,
                    record.sender,
                    now,
                    &mut rtk_crypto::OsRng,
                )
                .await?;
            text = Some(format!(
                "Your Ratatoskr link code is {}. Enter it on a device you have enrolled to link \
                 this account; it works once and lapses in five minutes. If you did not ask for \
                 this, ignore it.",
                code.as_str()
            ));
            let begun = LinkProgress {
                proposal,
                delivered: false,
                sent: false,
            };
            self.store.put(progress_key.clone(), begun.clone()).await?;
            progress = Some(begun);
        }
        let Some(mut progress) = progress else {
            return Err(Outcome::Failed.into());
        };
        if !progress.delivered {
            self.deliver_direct(registration, record.message, &account.user, text)
                .await?;
            progress.delivered = true;
            self.store
                .put(progress_key.clone(), progress.clone())
                .await?;
        }
        if !progress.sent {
            send(
                &self.endpoint,
                &self.client,
                config.space,
                &Dialogue::LinkChallenge {
                    registration: config.id,
                    request: record.message,
                    proposal: progress.proposal.clone(),
                },
            )
            .await?;
            rtk_env::failpoint!("bridge.link.prompted")
                .map_err(|_| Error(Outcome::JournalUnavailable))?;
            progress.sent = true;
            self.store.put(progress_key, progress).await?;
        }
        Ok(())
    }

    async fn unlink(
        &self,
        registration: &Registration,
        record: &ControlRecord,
        account: Account,
        principal: PrincipalId,
    ) -> Result<()> {
        let config = registration.config();
        let decision = async {
            if account.platform != config.platform || account.workspace != config.namespace {
                return Err(Error(Outcome::PolicyDenied));
            }
            let admin_in = if record.sender == principal {
                None
            } else {
                self.endpoint
                    .require_fresh_authority_in(config.space)
                    .await
                    .map_err(crate::bridge::read_error)?;
                let authority = self
                    .endpoint
                    .authority_view(config.space, record.sender)
                    .await
                    .map_err(crate::bridge::read_error)?;
                if !authority
                    .rights
                    .iter()
                    .any(|right| right.as_str() == "space:admin")
                {
                    return Err(Error(Outcome::PolicyDenied));
                }
                Some(config.space)
            };
            let changed = self.identities()
                .end_link(account, principal, admin_in, Some(record.message))
                .await?;
            if changed && admin_in.is_some() {
                let thread = self.endpoint.space_info(config.space).await
                    .map_err(crate::bridge::read_error)?.main_thread;
                let name = principal.to_string();
                let text = format!(
                    "{name}, an administrator stopped use of your platform account link in this space."
                );
                let mut notice = Compose::new(
                    config.space,
                    thread,
                    Payload::Text(rtk_proto::TextPayload { text, supersedes: None }),
                );
                notice.mentions.push(rtk_proto::Mention {
                    target: rtk_proto::MentionTarget::Principal(principal),
                    start: 0,
                    end: name.len() as u32,
                });
                let digest = rtk_crypto::sha256(&key("link-disabled-notice", &record.message)?);
                let mut bytes = [0; 16];
                bytes.copy_from_slice(&digest[..16]);
                self.endpoint.send_idempotent(notice, RequestId::from_bytes(bytes), digest)
                    .await.map_err(crate::bridge::read_error)?;
            }
            Ok(())
        }
        .await;
        let outcome = match decision {
            Ok(()) => None,
            Err(error) if transient(&error.0) || error.0 == Outcome::Failed => {
                return Err(Error(Outcome::JournalUnavailable));
            }
            Err(error) => {
                note!(
                    Refused,
                    Step::Bridge,
                    "platform account unlink refused",
                    registration = config.id,
                    outcome = error.0
                );
                Some(error.0)
            }
        };
        send(
            &self.endpoint,
            &self.client,
            config.space,
            &Dialogue::LinkResult {
                registration: config.id,
                confirmation: record.message,
                outcome,
            },
        )
        .await
        .map_err(|_| Error(Outcome::JournalUnavailable))?;
        Ok(())
    }

    async fn link_confirm(
        &self,
        registration: &Registration,
        record: &ControlRecord,
        proposal: ProposalId,
        code: &str,
        confirmation: Signed<CeremonyConfirmation>,
    ) -> Result<()> {
        let config = registration.config();
        let now = self.clock.now();
        let outcome = match self.enrolled(record.sender, &confirmation.statement).await {
            Ok(device) => self
                .identities()
                .confirm_in(
                    proposal,
                    code,
                    Some(&confirmation),
                    &device,
                    now,
                    Some(config.space),
                )
                .await
                .err()
                .map(|error| error.0),
            Err(error) if transient(&error.0) => return Err(error),
            Err(error) => Some(error.0),
        };
        send(
            &self.endpoint,
            &self.client,
            config.space,
            &Dialogue::LinkResult {
                registration: config.id,
                confirmation: record.message,
                outcome,
            },
        )
        .await?;
        Ok(())
    }

    /// A device of `principal` as the SDK's authenticated device-set chain holds it.
    async fn enrolled(
        &self,
        principal: PrincipalId,
        confirmation: &rtk_proto::CeremonyConfirmation,
    ) -> Result<EnrolledDevice> {
        let device = confirmation.device;
        let (key, valid_until) = self
            .endpoint
            .confirming_device(principal, confirmation)
            .await
            .map_err(mapped)?;
        Ok(EnrolledDevice {
            principal,
            device,
            key,
            valid_until,
        })
    }

    /// A statement from the bridge to one platform account, journaled before it is sent. It is
    /// planned once under `about` and resumed from the attempt log after a crash; `text` is
    /// needed only for the first plan.
    pub(crate) async fn deliver_direct(
        &self,
        registration: &Registration,
        about: MessageRef,
        user: &str,
        text: Option<String>,
    ) -> Result<()> {
        let config = registration.config();
        let now = self.clock.now();
        let flight_key = key("direct-flight", &(config.id, about))?;
        let done_key = key("direct-done", &(config.id, about))?;
        if self
            .store
            .get::<bool>(done_key.clone())
            .await?
            .unwrap_or(false)
        {
            return Ok(());
        }
        let runner = EffectRunner::new(self.endpoint.clone());
        let held = self
            .store
            .get::<Option<RequestId>>(flight_key.clone())
            .await?
            .flatten();
        let (delivery, request) = match held {
            Some(request) => {
                if let Some(standing) = Delivery::settled(
                    registration,
                    &runner,
                    &self.client,
                    self.carrier,
                    request,
                    about,
                    crate::outbound::Part::Statement,
                )
                .await?
                {
                    if standing == rtk_sdk::EffectStanding::Done {
                        return self.store.put(done_key, true).await;
                    }
                    self.store.put(flight_key, None::<RequestId>).await?;
                    // Retry the original dialogue step so even a lapsed link
                    // challenge is generated afresh before planning.
                    if standing == rtk_sdk::EffectStanding::NotDone {
                        return Err(Outcome::JournalUnavailable.into());
                    }
                    return Err(Outcome::Failed.into());
                }
                let delivery =
                    Delivery::restore_in(registration, &runner, self.carrier, request).await?;
                (delivery, request)
            }
            None => {
                let text = text.ok_or(Error(Outcome::JournalUnavailable))?;
                #[cfg_attr(not(feature = "email"), allow(unused_mut))]
                let mut delivery = Delivery::direct(registration, about, user, &text, now)?
                    .carried_in(self.carrier);
                // Whoever answers this mail from the address it went to can read what goes there.
                #[cfg(feature = "email")]
                if config.platform == crate::Platform::Email {
                    let said = key("mail-said", &delivery.answerable())?;
                    self.store.put(said, user.to_ascii_lowercase()).await?;
                }
                let request = fresh_request();
                self.store.put(flight_key.clone(), Some(request)).await?;
                delivery
                    .submit(
                        &self.endpoint,
                        &self.client,
                        self.carrier,
                        self.principal().await?,
                        config.platform,
                        request,
                        now,
                    )
                    .await?;
                (delivery, request)
            }
        };
        let mut outcome = self.run(registration, &delivery, request).await;
        if matches!(&outcome, Err(Error(Outcome::Fenced))) {
            runner
                .claim(
                    &self.client,
                    self.carrier,
                    request,
                    rtk_types::Generation(1),
                )
                .await
                .map_err(mapped)?;
            outcome = self.run(registration, &delivery, request).await;
        }
        match outcome? {
            EffectOutcome::Done { .. }
            | EffectOutcome::DoneWithoutAnswer { .. }
            | EffectOutcome::Recovered { .. } => {
                rtk_env::failpoint!("bridge.direct.accepted")
                    .map_err(|_| Error(Outcome::JournalUnavailable))?;
                self.store.put(done_key, true).await
            }
            EffectOutcome::FailedDefinite { response, .. } => {
                self.store.put(flight_key, None::<RequestId>).await?;
                Err(Error(
                    std::str::from_utf8(&response.body)
                        .ok()
                        .and_then(|body| body.parse::<Outcome>().ok())
                        .unwrap_or(Outcome::Failed),
                ))
            }
            EffectOutcome::Abandoned => {
                self.store.put(flight_key, None::<RequestId>).await?;
                Err(Outcome::Failed.into())
            }
            EffectOutcome::OutcomeUnknown { reason } => {
                Err(Error(Outcome::OutcomeUnknown { reason }))
            }
        }
    }
}

/// Whether a consent that met `outcome` can still be taken later: something this bridge has to know
/// first is not here yet, or a change of the pair by the bridge itself is under way.
fn waits(outcome: &Outcome) -> bool {
    transient(outcome) || *outcome == Outcome::CasConflict
}

/// A stand-in for the message a statement to a platform user is about when it answers something
/// never sealed into the space (a request to start talking, a counterpart's decline). It names the
/// statement in the ledger, once, and refers to no author's message.
pub(crate) fn statement_about(
    space: SpaceId,
    what: &(impl Serialize + ?Sized),
) -> Result<MessageRef> {
    let digest = rtk_crypto::sha256(
        &rtk_codec::to_vec(&("rtk-bridges.statement", what)).map_err(malformed)?,
    );
    Ok(MessageRef {
        space,
        seq: Seq(0),
        header_digest: rtk_types::HeaderDigest::from_bytes(digest),
    })
}

/// The one direct statement that names a particular open pair.
pub(crate) fn joined_statement(space: SpaceId, pair: RegistrationId) -> Result<MessageRef> {
    statement_about(space, &("pair-joined", pair))
}

/// What a bridge says about a conversation a platform user started, before and after it makes
/// anything (PRD §6.11, §17.6 "Start talking").
pub const BRIDGED_LABEL: &str = "Bridged conversation with {user} through {bridge} on {platform}. The bridge operator and {platform} read everything here.";
pub const NATIVE_OFFER: &str = "You have an enrolled device. Open a direct conversation on it, or say you would rather keep talking here and a bridged conversation will be created instead.";

/// How long a bridged pair is served after the platform user last asked for it.
const PAIR_TERM: rtk_types::DurationMs = rtk_types::DurationMs::from_days(30);

/// How far the counterpart of a pair that a platform user asked for came.
#[derive(PartialEq, Eq)]
pub(crate) enum Progress {
    /// They were not asked yet, or are not in yet.
    Waits,
    In,
    Declined,
}

/// Where the pair between `account` and `counterpart` is kept.
fn pair_start(account: &Account, counterpart: PrincipalId) -> Result<Vec<u8>> {
    key(
        "pair-start",
        &(
            account.platform,
            &account.workspace,
            &account.user,
            counterpart,
        ),
    )
}

/// Private evidence of the first invitation. Invitations can be renewed later.
/// Neither an attachment registration nor a link ceremony belongs in the pair.
#[derive(Serialize, Deserialize)]
struct PairOrigin {
    account: Account,
    pair: RegistrationId,
    attachment: RegistrationId,
    carrier: SpaceId,
    invitation: Signed<rtk_sdk::Invitation>,
    link: Option<ProposalId>,
}

type LinkProof = (Proposal, Signed<CeremonyConfirmation>);

impl BridgeStore {
    /// All checks of a pair use the group that introduced it. Its own
    /// membership consists only of the bridge and the counterpart.
    pub(crate) async fn link_space(&self, space: Option<SpaceId>) -> Result<Option<SpaceId>> {
        let Some(id) = space else { return Ok(None) };
        let Some(origin) = self.get::<PairOrigin>(key("pair-origin", &id)?).await? else {
            return Ok(space);
        };
        Ok(Some(
            Registration::open(self.clone(), origin.attachment)
                .await?
                .config()
                .space,
        ))
    }

    /// Project verified hold changes incrementally for the member's bridge list.
    pub async fn matrix_hold(
        &self,
        endpoint: &Endpoint,
        space: SpaceId,
        bridge: PrincipalId,
        id: RegistrationId,
    ) -> Result<bool> {
        let slot = key("matrix-hold-view", &(endpoint.device(), space, bridge, id))?;
        let (mut cursor, mut held) = self
            .get::<(Seq, bool)>(slot.clone())
            .await?
            .unwrap_or((Seq(0), false));
        loop {
            let page = read(endpoint, space, cursor, PAGE).await?;
            if page.is_empty() {
                return Ok(held);
            }
            for (record, dialogue) in page {
                cursor = record.message.seq;
                if record.sender == bridge
                    && let Some(Dialogue::MatrixHold {
                        registration,
                        held: value,
                    }) = dialogue
                    && registration == id
                {
                    held = value;
                }
            }
            self.put(slot.clone(), (cursor, held)).await?;
        }
    }
    /// Before reporting continuity, prove that the independent home still
    /// serves the original carrier and the registration that introduced Q.
    pub async fn continuing_pair(
        &self,
        endpoint: &Endpoint,
        home: &BrokerClient,
        space: SpaceId,
        carrier: SpaceId,
    ) -> Result<()> {
        let origin: PairOrigin = self
            .get(key("pair-origin", &space)?)
            .await?
            .ok_or(Error(Outcome::DependencyMissing))?;
        let attachment = Registration::open(self.clone(), origin.attachment).await?;
        let via = attachment.config().space;
        let pin = endpoint
            .pair_service(space)
            .await
            .map_err(mapped)?
            .ok_or(Error(Outcome::PolicyDenied))?;
        if carrier != origin.carrier
            || carrier == space
            || carrier == via
            || endpoint.sequencer_key(carrier).await.map_err(mapped)? != pin.home
            || endpoint.sequencer_key(via).await.map_err(mapped)? != pin.home
        {
            return Err(Outcome::PolicyDenied.into());
        }
        home.refresh_authority().await.map_err(mapped)?;
        let notebook = endpoint.space_info(carrier).await.map_err(mapped)?;
        if notebook.state != rtk_sdk::SpaceState::Active
            || notebook.members != [origin.invitation.statement.inviter].into()
            || !crate::bridge::stands(endpoint, home, &attachment).await?
        {
            return Err(Outcome::PolicyDenied.into());
        }
        self.pair_voters(endpoint, space).await?;
        Ok(())
    }

    /// Inspect the bridge's own records before a possible §18.4 vote. This neither
    /// certifies home service nor gives the bridge a vote. Only the voters' IDs
    /// leave the check, never the link evidence or the other space's registration.
    pub async fn pair_voters(
        &self,
        endpoint: &Endpoint,
        space: SpaceId,
    ) -> Result<BTreeSet<PrincipalId>> {
        let (origin, link, proof) = self
            .transaction(move |tx| {
                let origin: PairOrigin = get(tx, &key("pair-origin", &space)?)?
                    .ok_or(Error(Outcome::DependencyMissing))?;
                let counterpart = origin.invitation.statement.invitee;
                let active: Option<(SpaceId, RegistrationId)> =
                    get(tx, &pair_start(&origin.account, counterpart)?)?;
                if active != Some((space, origin.pair))
                    || get::<bool>(tx, &key("pair-admitted", &origin.pair)?)? != Some(true)
                    || get::<bool>(tx, &key("pair-joined", &origin.pair)?)? != Some(true)
                {
                    return Err(Outcome::NotAdmitted.into());
                }
                let link: Option<crate::identity::LinkedAccount> =
                    get(tx, &key("account", &origin.account)?)?;
                let proof: Option<LinkProof> = get(tx, &key("account-proof", &origin.account)?)?;
                Ok((origin, link, proof))
            })
            .await?;
        let certificate = endpoint
            .identity()
            .await
            .map_err(mapped)?
            .certificate
            .statement;
        let counterpart = origin.invitation.statement.invitee;
        let rtk_sdk::SpaceKind::BridgedPair {
            linked_principal: original,
            ..
        } = &origin.invitation.statement.policy.kind
        else {
            return Err(Outcome::HeaderMismatch.into());
        };
        let attachment = Registration::open(self.clone(), origin.attachment).await?;
        let current = crate::identity::Identities::new(self.clone())
            .at(endpoint)
            .in_space(space)
            .linked(&origin.account)
            .await?;
        let represented = match (origin.link, link, proof) {
            _ if current.is_none() => None,
            (Some(id), Some(link), Some((proposal, signature)))
                if current.as_ref() == Some(&link)
                    && proposal.id == id
                    && proposal.class == rtk_proto::CeremonyClass::PlatformAccountLink
                    && link.account == origin.account
                    && proposal.decision
                        == crate::identity::link_decision(&link.account, &link.keys)? =>
            {
                // A missing device is not proof of zero enrollment. In particular
                // never reduce a linked pair to a one-person vote on that basis.
                let (key, valid_until) = endpoint
                    .confirming_device(link.principal, &signature.statement)
                    .await
                    .map_err(mapped)?;
                if endpoint.now() >= valid_until {
                    return Err(Outcome::NotAdmitted.into());
                }
                let enrolled = EnrolledDevice {
                    principal: link.principal,
                    device: link.device,
                    key,
                    valid_until,
                };
                crate::identity::confirm(
                    self,
                    &proposal,
                    Some(&signature),
                    &enrolled,
                    link.linked_at,
                )?;
                if let Some(pin) = endpoint.pair_service(space).await.map_err(mapped)?
                    && pin.enrollment != Some((link.device, key))
                {
                    return Err(Outcome::NotAdmitted.into());
                }
                Some(link.principal)
            }
            _ => return Err(Outcome::PolicyInputStale.into()),
        };
        if origin.invitation.statement.space != space
            || origin.invitation.statement.policy.kind
                != origin
                    .account
                    .pair_kind(&certificate, *original, counterpart)?
            || represented.is_some() && represented != *original
        {
            return Err(Outcome::HeaderMismatch.into());
        }
        endpoint
            .check_bridged_origin(origin.invitation)
            .await
            .map_err(mapped)?;
        let pair = Registration::open(self.clone(), origin.pair).await?;
        let config = pair.config();
        if !pair.is_pair().await?
            || attachment.is_pair().await?
            || config.space != space
            || attachment.config().space == space
            || config.registrant != certificate.principal
            || config.device != certificate.device
            || config.platform != origin.account.platform
            || config.namespace != origin.account.workspace
            || config.target != origin.account.direct_target()
            || !pair.is_live(endpoint.now()).await
            || !attachment.is_live(endpoint.now()).await
        {
            return Err(Outcome::PolicyDenied.into());
        }
        let quorum = rtk_delivery::SuccessionQuorum::Bridged {
            bridge: certificate.principal,
            counterpart,
            represented,
        };
        Ok(quorum.required().map_err(mapped)?.0)
    }
}

/// Where the name is kept by which the platform user reached at `target` asked for `counterpart` and
/// was told that they are not in yet. `config` is of the attachment or of the pair: both are on the
/// user's platform.
pub(crate) fn pair_awaited(
    config: &crate::registration::Config,
    target: &str,
    counterpart: PrincipalId,
) -> Result<Vec<u8>> {
    key(
        "pair-awaited",
        &(config.platform, &config.namespace, target, counterpart),
    )
}

/// The wording every surface shows for a bridged pair; "direct" never appears in it.
pub fn bridged_label(user: &str, bridge: PrincipalId, platform: crate::Platform) -> String {
    BRIDGED_LABEL
        .replace("{user}", user)
        .replace("{bridge}", &bridge.to_string())
        .replace("{platform}", platform.display_name())
}

/// What starting a conversation from a platform produced.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Started {
    /// What the platform user is offered, decided from their link and devices.
    pub offer: crate::identity::StartOffer,
    /// The bridged pair space, once it exists.
    pub space: Option<SpaceId>,
    /// The pair's registration, once it exists.
    pub registration: Option<RegistrationId>,
    /// What the bridge tells the platform user, before anything is created or after.
    pub statement: String,
}

impl<T: PlatformTransport> Bridge<T> {
    /// A platform user asks to talk to `counterpart`, a member of the attachment's space (PRD
    /// §17.6 "Start talking"). A user who exists only on the platform, or whose linked principal
    /// has no enrolled device, gets a bridged pair space; one whose principal has an enrolled
    /// device is first offered a direct space, and gets the pair only if they keep to the
    /// platform. The pair is locked to the bridge, the counterpart and (if linked) the
    /// principal, and its label names the bridge and the platform as plaintext recipients.
    pub async fn start_talking(
        &self,
        attachment: &Registration,
        account: Account,
        counterpart: PrincipalId,
        template: rtk_policy::TemplateDocument,
        keep_on_platform: bool,
    ) -> Result<Started> {
        let config = attachment.config();
        account.validate()?;
        if account.platform != config.platform || account.workspace != config.namespace {
            return Err(Outcome::PolicyDenied.into());
        }
        let (link, offer, said) = self
            .start_plan(config.space, &account, counterpart, keep_on_platform)
            .await?;
        if matches!(offer, crate::identity::StartOffer::NativeOrBridged { .. }) && !keep_on_platform
        {
            return Ok(Started {
                offer,
                space: None,
                registration: None,
                statement: said,
            });
        }
        let (space, id) = match self.pair_of(&account, counterpart).await? {
            Some((space, id)) if crate::bridge::pair_stands(&self.endpoint, space).await? => {
                self.drop_stranded(attachment, id).await?;
                (space, id)
            }
            _ => {
                let linked = link.as_ref().map(|link| link.principal);
                crate::bridge::boundary("bridge.pair.before_creation")?;
                let (space, invitation) = crate::identity::start_bridged(
                    &self.endpoint,
                    &account,
                    linked,
                    counterpart,
                    template,
                )
                .await?;
                crate::bridge::boundary("bridge.pair.before_registration")?;
                let id = RegistrationId::from_bytes({
                    let mut bytes = [0u8; 16];
                    rtk_crypto::rand_core::RngCore::fill_bytes(&mut rtk_crypto::OsRng, &mut bytes);
                    bytes
                });
                // Kept before anything is published: whatever stops this from here on, the next try
                // goes on with this pair and this invitation.
                let account = account.clone();
                let attachment = config.id;
                let carrier = self.carrier;
                let id = self
                    .store
                    .transaction(move |tx| {
                        if let Some(origin) = get::<PairOrigin>(tx, &key("pair-origin", &space)?)? {
                            if origin.invitation == invitation
                                && origin.attachment == attachment
                                && origin.carrier == carrier
                            {
                                return Ok(origin.pair);
                            }
                            return Err(Outcome::CasConflict.into());
                        }
                        let current: Option<crate::identity::LinkedAccount> =
                            get(tx, &key("account", &account)?)?;
                        if link.is_some() && current != link {
                            return Err(Outcome::PolicyInputStale.into());
                        }
                        let proof: Option<LinkProof> = get(tx, &key("account-proof", &account)?)?;
                        put(tx, &key("pair-invitation", &id)?, &invitation)?;
                        put(tx, &pair_start(&account, counterpart)?, &(space, id))?;
                        put(
                            tx,
                            &key("pair-origin", &space)?,
                            &PairOrigin {
                                account,
                                pair: id,
                                attachment,
                                carrier,
                                invitation,
                                link: link.and(proof).map(|(proposal, _)| proposal.id),
                            },
                        )?;
                        Ok(id)
                    })
                    .await?;
                crate::bridge::boundary("bridge.pair.after_registration")?;
                (space, id)
            }
        };
        self.open_pair(attachment, &account, space, id).await?;
        self.invite_into(config.space, id, space, counterpart)
            .await?;
        Ok(Started {
            offer,
            space: Some(space),
            registration: Some(id),
            statement: said,
        })
    }

    /// The linking ceremony can finish long after an invitation was accepted. A later
    /// service pass catches it even after restart. Never add that person to the old group.
    async fn tell_pair_link(&self, registration: &Registration) -> Result<()> {
        let config = registration.config();
        let info = self
            .endpoint
            .space_info(config.space)
            .await
            .map_err(mapped)?;
        let rtk_sdk::SpaceKind::BridgedPair {
            platform_user,
            counterpart,
            linked_principal,
            ..
        } = info.kind
        else {
            return Ok(());
        };
        if !info.members.contains(&counterpart) {
            return Ok(());
        }
        let Some(user) = platform_user.strip_prefix(&format!("{}/", config.namespace)) else {
            return Err(Outcome::TargetMismatch.into());
        };
        let account = Account {
            platform: config.platform,
            workspace: config.namespace.clone(),
            user: user.to_owned(),
        };
        if account.direct_target() != config.target
            || self.pair_of(&account, counterpart).await? != Some((config.space, config.id))
        {
            return Err(Outcome::TargetMismatch.into());
        }
        // Older stores cannot establish which space governed this pair.
        if self
            .store
            .get::<PairOrigin>(key("pair-origin", &config.space)?)
            .await?
            .is_none()
        {
            return Ok(());
        }
        let linked = self
            .identities()
            .in_space(config.space)
            .linked(&account)
            .await?
            .map(|link| link.principal)
            .filter(|id| *id != counterpart);
        let told = key("pair-link-state", &config.id)?;
        let last = match self.store.get::<Option<PrincipalId>>(told.clone()).await? {
            Some(last) => last,
            None => self
                .store
                .get::<PrincipalId>(key("pair-linked", &config.id)?)
                .await?
                .or(linked_principal),
        };
        if last == linked {
            return Ok(());
        }
        let id = self
            .endpoint
            .update_pair_link(config.space, linked)
            .await
            .map_err(mapped)?;
        self.client_for(config.space)
            .await?
            .wait_accepted(id, WAIT)
            .await
            .map_err(mapped)?;
        self.store.put(told, linked).await
    }

    /// The bridged pair between `account` and `counterpart`, once one was made.
    async fn pair_of(
        &self,
        account: &Account,
        counterpart: PrincipalId,
    ) -> Result<Option<(SpaceId, RegistrationId)>> {
        self.store.get(pair_start(account, counterpart)?).await
    }

    /// How far `counterpart` came towards talking with `account` through this bridge.
    pub(crate) async fn progress(
        &self,
        account: &Account,
        counterpart: PrincipalId,
    ) -> Result<Progress> {
        let Some((space, pair)) = self.pair_of(account, counterpart).await? else {
            return Ok(Progress::Waits);
        };
        Ok(if !self.is("pair-admitted", pair).await? {
            if self.is("pair-declined", pair).await? {
                Progress::Declined
            } else {
                Progress::Waits
            }
        } else if self.is("pair-joined", pair).await?
            && crate::bridge::pair_stands(&self.endpoint, space).await?
        {
            Progress::In
        } else {
            // The counterpart has yet to join, or the conversation is over.
            Progress::Waits
        })
    }

    /// Serve the pair `id` from now on for [`PAIR_TERM`], which begins anew whenever the platform user
    /// asks for it.
    async fn open_pair(
        &self,
        attachment: &Registration,
        account: &Account,
        space: SpaceId,
        id: RegistrationId,
    ) -> Result<()> {
        let config = attachment.config();
        let expires = self.clock.now().saturating_add(PAIR_TERM);
        match Registration::extend_pair(self.store.clone(), id, expires).await {
            Err(Error(Outcome::NotFound)) => {}
            Err(error) => return Err(error),
            Ok(held) => {
                self.remember(id).await?;
                if !self.ready(id).await? {
                    self.make_ready(&held, held.destination()?).await?;
                }
                return Ok(());
            }
        }
        let session = self.client_for(space).await?;
        self.endpoint
            .publish_space(&session, space)
            .await
            .map_err(mapped)?;
        if !std::sync::Arc::ptr_eq(&session, &self.client) {
            session.refresh_authority().await.map_err(mapped)?;
        }
        let registration = Registration::pair(
            crate::registration::Config {
                id,
                generation: rtk_types::Generation(1),
                space,
                registrant: self.principal().await?,
                device: self.endpoint.device(),
                platform: account.platform,
                mode: crate::registration::Mode::Mirror,
                credential: Some(self.provision.local.credential),
                destination_name: account.platform.display_name().into(),
                namespace: account.workspace.clone(),
                target: account.direct_target(),
                placement: config.placement.clone(),
                expires,
            },
            self.store.clone(),
        )
        .await?;
        self.remember(id).await?;
        self.make_ready(&registration, registration.destination()?)
            .await
    }

    /// Hand the counterpart of `pair` their invitation, in the space `via` that reaches them, unless
    /// they have it, came in or declined. Once the last one ended they are invited anew.
    async fn invite_into(
        &self,
        via: SpaceId,
        pair: RegistrationId,
        space: SpaceId,
        counterpart: PrincipalId,
    ) -> Result<()> {
        if self.is("pair-admitted", pair).await?
            || self.is("pair-declined", pair).await?
            || self.under_way(pair).await?.is_some()
        {
            return Ok(());
        }
        let last = match self.last_invitation(pair).await? {
            Some(last) if self.is_open(&last).await? => Some(last),
            _ => None,
        };
        let sent = key("pair-invitation-sent", &pair)?;
        let invitation = match last {
            Some(last) => {
                if self.store.get(sent.clone()).await?.as_ref() == Some(&last) {
                    return Ok(());
                }
                last
            }
            None => {
                // It was for the invitation that ended.
                self.store.delete(key("pair-consent", &pair)?).await?;
                let invitation = self.endpoint.invite(space, counterpart).await;
                let invitation = invitation.map_err(mapped)?;
                // Kept first: should the broker's answer not come, the same one is sent again.
                let made = key("pair-invitation", &pair)?;
                self.store.put(made, invitation.clone()).await?;
                invitation
            }
        };
        send(
            &self.endpoint,
            &self.client,
            via,
            &Dialogue::PairInvitation {
                registration: pair,
                space: invitation.statement.space,
                invitation: invitation.clone(),
            },
        )
        .await?;
        self.store.put(sent, invitation).await
    }

    /// What starting a conversation from `account` offers, and the words the bridge says about it
    /// before it creates anything (PRD §17.6): the link the account holds, what that earns, and
    /// the statement for the platform user.
    pub(crate) async fn start_plan(
        &self,
        space: SpaceId,
        account: &Account,
        counterpart: PrincipalId,
        keep_on_platform: bool,
    ) -> Result<(
        Option<crate::identity::LinkedAccount>,
        crate::identity::StartOffer,
        String,
    )> {
        let link = self.identities().in_space(space).linked(account).await?;
        let has_device = match &link {
            Some(link) => self
                .endpoint
                .has_enrolled_device(link.principal)
                .await
                .map_err(mapped)?,
            None => false,
        };
        let offer = crate::identity::start_offer(link.as_ref(), has_device);
        let said = if matches!(offer, crate::identity::StartOffer::NativeOrBridged { .. })
            && !keep_on_platform
        {
            // Only the authenticated principal ID and the closed platform vocabulary enter
            // this command. The person chooses their own target and handle on their device.
            format!(
                "{NATIVE_OFFER} On your device run `rtk dm {counterpart} --notify {} TARGET HANDLE`. Replace TARGET with your own destination and HANDLE with your notification credential handle. If consent is pending, repeat once they join. {}",
                account.platform.name(),
                crate::identity::BRIDGED_OFFER
            )
        } else {
            bridged_label(&account.user, self.principal().await?, account.platform)
        };
        Ok((link, offer, said))
    }
}
