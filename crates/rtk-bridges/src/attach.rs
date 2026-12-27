//! Attaching and detaching a mirror or relay-sealed bridge (PRD §17.6 "What a bridge is, by
//! mode", §6.9 approvals, §4.3 pre-send rule, §19 authority events; spec 14 §3.9–3.10).
//!
//! Attaching needs the right `bridge:attach`, a space that is not locked, fresh authority and the
//! space's own approval (§6.9): a standing-scope approval, decided in a ceremony by as many
//! distinct named approvers as the policy requires, that names the platform, states what it keeps
//! and bounds the attachment's reach and lifetime. It declares the plaintext recipient in the
//! authority journal first, seals the declaration and the approvals it relied on into the space,
//! and admits the bridge endpoint through the SDK's ordinary admission. It opts no author in.
//! Detaching is an authority event committed before this returns.
use crate::bridge::boundary;
use crate::error::{malformed, mapped};
use crate::platform::Milestones;
use crate::registration::{
    Approved, Config, Mode, Registration, RegistrationChecks, attachment_of,
};
use crate::store::{BridgeStore, key};
use crate::{Error, Platform, Result};
use rtk_labels::inventory::Placement;
use rtk_proto::{AuthorityEvent, BridgeMode, ControlPayload, RegistrationKind};
use rtk_types::{
    E3Stance, Generation, OperatingParty, Outcome, PrincipalId, ProposalId, RegistrationId,
    SpaceId, Timestamp,
};
use rtk_webhooks::registration::RegistrationJournal;
use serde::{Deserialize, Serialize};

/// The most messages an attachment carries under one approval unless its plan says otherwise.
pub const DEFAULT_REACH: u64 = 100_000;

/// What the attaching human asks the space to approve (PRD §17.6): the platform and mode, who
/// operates the bridge, and the words "this platform keeps what it receives", with the standing
/// scope's reach bound and the expiry that ends it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachPlan {
    pub registration: RegistrationId,
    pub space: SpaceId,
    pub bridge: PrincipalId,
    pub platform: Platform,
    pub mode: BridgeMode,
    pub operator: String,
    pub infrastructure: String,
    pub stance: E3Stance,
    /// The upper bound on how many messages the attachment carries.
    pub reach_bound: u64,
    pub expires: Timestamp,
    /// For relay-sealed mail, the attacher's armored OpenPGP certificate. It reaches the bridge
    /// only in the sealed announcement, never the public declaration, and the bridge trusts it
    /// only as far as the attacher's live mail-encryption binding names it (PRD §4.11, §17.6).
    pub relay_certificate: Option<String>,
}
impl AttachPlan {
    /// The attachment's platform configuration as the attacher declares it. The credential,
    /// workspace and conversation are the bridge operator's local provisioning, so the
    /// attacher's record names only what the space is told.
    pub fn config(&self, registrant: PrincipalId, device: rtk_types::DeviceId) -> Result<Config> {
        let party = |value: &str| -> Result<Option<OperatingParty>> {
            if value.trim().is_empty() {
                return Ok(None);
            }
            value
                .parse()
                .map(Some)
                .map_err(|_| Error(Outcome::Malformed))
        };
        Ok(Config {
            id: self.registration,
            generation: Generation(1),
            space: self.space,
            registrant,
            device,
            platform: self.platform,
            mode: match self.mode {
                BridgeMode::Mirror => Mode::Mirror,
                BridgeMode::RelaySealed => Mode::RelaySealed,
                BridgeMode::Notify => return Err(Outcome::PolicyDenied.into()),
            },
            credential: None,
            destination_name: self.platform.display_name().into(),
            // The workspace is the platform's own and unknown to the attacher.
            namespace: self.platform.name().into(),
            target: self.bridge.to_string(),
            // A missing operator or infrastructure makes the bridge host-operated (PRD §17.6).
            placement: Placement::Service {
                operator: party(&self.operator)?,
                infrastructure: party(&self.infrastructure)?,
            },
            expires: self.expires,
        })
    }
    /// The typed arguments the space's approvers sign for this plan: what they see rendered, and
    /// what the approvals the attachment relies on are bound to (PRD §17.6, §6.9).
    pub fn attachment(
        &self,
        registrant: PrincipalId,
        device: rtk_types::DeviceId,
    ) -> Result<rtk_sdk::BridgeAttachment> {
        let declaration = Registration::declaration_of(&self.config(registrant, device)?)?;
        attachment_of(&declaration, self.bridge, self.reach_bound)
    }
}

/// The attacher's authority-journal half. Declaring records the attachment for its
/// administrator in the authority journal; removal is committed to the independent journal
/// before this returns (PRD §19). The sealed announcement follows the bridge's admission,
/// because a member that joins later cannot read what was sealed before it joined.
pub struct BridgeJournal<'a> {
    pub endpoint: &'a rtk_sdk::Endpoint,
    pub client: &'a rtk_sdk::BrokerClient,
    pub space: SpaceId,
    pub registration: RegistrationId,
    removed: std::sync::Mutex<Option<rtk_proto::JournalHead>>,
}
impl<'a> BridgeJournal<'a> {
    pub fn new(
        endpoint: &'a rtk_sdk::Endpoint,
        client: &'a rtk_sdk::BrokerClient,
        space: SpaceId,
        registration: RegistrationId,
    ) -> Self {
        Self {
            endpoint,
            client,
            space,
            registration,
            removed: Default::default(),
        }
    }
    /// The authority journal head that recorded the removal, once there is one.
    pub fn removal(&self) -> Option<rtk_proto::JournalHead> {
        self.removed.lock().ok().and_then(|held| *held)
    }
}
impl RegistrationJournal for BridgeJournal<'_> {
    async fn declare(&self, _declaration: &ControlPayload) -> rtk_webhooks::Result<()> {
        use rtk_types::HasOutcome;
        let _: rtk_broker::wire::AuthorityAck = self
            .client
            .request(
                &rtk_broker::wire::BridgeDeclare {
                    space: self.space,
                    registration: self.registration,
                },
                std::time::Duration::from_secs(30),
            )
            .await
            .map_err(|error| rtk_webhooks::Error::new(error.outcome(), "bridge publication"))?;
        Ok(())
    }
    async fn remove(&self, event: &AuthorityEvent) -> rtk_webhooks::Result<()> {
        use rtk_types::HasOutcome;
        if event
            != &(AuthorityEvent::RegistrationRemoved {
                space: self.space,
                registration: self.registration,
                kind: RegistrationKind::Bridge,
            })
        {
            return Err(rtk_webhooks::Error::new(
                Outcome::PolicyDenied,
                "bridge removal binding",
            ));
        }
        let removed: rtk_broker::wire::BridgeRemoved = self
            .client
            .request(
                &rtk_broker::wire::BridgeRemove {
                    space: self.space,
                    registration: self.registration,
                },
                std::time::Duration::from_secs(30),
            )
            .await
            .map_err(|error| rtk_webhooks::Error::new(error.outcome(), "bridge removal journal"))?;
        if let Ok(mut held) = self.removed.lock() {
            *held = Some(removed.head);
        }
        Ok(())
    }
}

/// The same checks govern planning, attaching and each outgoing attempt.
pub(crate) async fn require_mode(endpoint: &rtk_sdk::Endpoint, mode: BridgeMode) -> Result<()> {
    endpoint
        .require_mechanism("consent.manifest")
        .await
        .map_err(mapped)?;
    endpoint
        .require_mechanism("consent.bridge-opt-in")
        .await
        .map_err(mapped)?;
    if mode == BridgeMode::RelaySealed {
        endpoint
            .require_mechanism("bridge.email.relay-sealed.hp")
            .await
            .map_err(mapped)?;
    }
    Ok(())
}

/// The guards of an attachment, decided now from the endpoint's own facts, so a stale answer
/// from an earlier call cannot attach (PRD §5.1: stale authority may not attach a bridge).
async fn guards(
    endpoint: &rtk_sdk::Endpoint,
    plan: &AttachPlan,
    #[cfg_attr(not(feature = "openpgp"), allow(unused_variables))] kt: Option<&rtk_sdk::KtSource>,
) -> Result<(Config, RegistrationChecks)> {
    require_mode(endpoint, plan.mode).await?;
    // The stance is the platform's declared E3 class, not a choice (PRD §17.6).
    if plan.stance != plan.platform.outbound_kind().default_stance() {
        return Err(Outcome::PolicyDenied.into());
    }
    if plan.mode == BridgeMode::RelaySealed
        && !crate::registration::relay_sealed_built(plan.platform)
    {
        return Err(Outcome::CapabilityAbsent.into());
    }
    // Relay-sealed mail goes to the attacher's own bound key: the certificate must be the one
    // the attacher's live mail-encryption binding names, now (PRD §4.11, §17.6).
    #[cfg(feature = "openpgp")]
    if plan.mode == BridgeMode::RelaySealed {
        let certificate = plan
            .relay_certificate
            .as_deref()
            .ok_or(Error(Outcome::Malformed))?;
        let me = endpoint
            .identity()
            .await
            .map_err(mapped)?
            .certificate
            .statement
            .principal;
        let binding = endpoint
            .mail_encryption_binding(me, kt)
            .await
            .map_err(mapped)?;
        crate::email::BoundEncryptionKey::from_binding(certificate, &binding, endpoint.now())?;
    }
    // The end of an attachment takes its bridge out of the space, and no person is anybody's bridge.
    if endpoint
        .is_known_person(plan.bridge)
        .await
        .map_err(mapped)?
    {
        return Err(Outcome::PolicyDenied.into());
    }
    let identity = endpoint.identity().await.map_err(mapped)?;
    let me = identity.certificate.statement.principal;
    let info = endpoint.space_info(plan.space).await.map_err(mapped)?;
    let rights = endpoint
        .authority_view(plan.space, me)
        .await
        .map_err(mapped)?
        .rights;
    let holds = rights.iter().any(|right| right.as_str() == "bridge:attach");
    let config = plan.config(me, endpoint.device())?;
    let locked = !matches!(info.kind, rtk_sdk::SpaceKind::Group);
    let checks = RegistrationChecks {
        caller: me,
        authority: endpoint
            .require_fresh_authority()
            .await
            .map_err(|error| rtk_types::HasOutcome::outcome(&error)),
        // `bridge:attach` does not exist in a direct, solo or bridged-pair space.
        space_policy: if holds && !locked {
            Ok(())
        } else {
            Err(Outcome::PolicyDenied)
        },
        // The space's approval is judged at the commit point, in `begin`.
        approval: Ok(()),
        approved_text: Some(config.approval_text()),
        locked,
        // Only the bridge's operator can see the repository: the bridge refuses to adopt an
        // attachment to a public one (PRD §25 E3).
        private_repository: true,
    };
    checks.authority.clone().map_err(Error)?;
    checks.space_policy.clone().map_err(Error)?;
    Ok((config, checks))
}

/// Whether `plan` could be attached now. It changes nothing, so a ceremony is not offered for an
/// attachment the guards would refuse. `kt` is where a fresh key-transparency lookup is read
/// when the one held cannot decide a relay-sealed attachment (§4.11).
pub async fn check(
    endpoint: &rtk_sdk::Endpoint,
    plan: &AttachPlan,
    kt: Option<&rtk_sdk::KtSource>,
) -> Result<()> {
    guards(endpoint, plan, kt).await.map(drop)
}

/// The space's approval of `plan` as the commit point judges it now, without consuming it: the
/// typed arguments approvers sign, and the approvals that count. Fails with the typed refusal §6.9
/// gives (`ceremony-required`, `separation-required`, `policy-denied`).
pub async fn approval(
    endpoint: &rtk_sdk::Endpoint,
    plan: &AttachPlan,
) -> Result<(rtk_sdk::BridgeAttachment, rtk_sdk::StandingApproval)> {
    let identity = endpoint.identity().await.map_err(mapped)?;
    let attachment =
        plan.attachment(identity.certificate.statement.principal, endpoint.device())?;
    let standing = endpoint
        .bridge_approval(plan.space, &attachment)
        .await
        .map_err(mapped)?;
    Ok((attachment, standing))
}

/// Remember the plan an approval was asked for, under the proposal that asks the approver, until
/// the attachment is made. Nothing about the approval itself is kept here.
pub async fn keep(store: &BridgeStore, proposal: ProposalId, plan: &AttachPlan) -> Result<()> {
    store
        .put(key("attach-plan", &proposal)?, plan.clone())
        .await
}

/// The plan an approval was asked for under `proposal`.
pub async fn kept(store: &BridgeStore, proposal: ProposalId) -> Result<Option<AttachPlan>> {
    store.get(key("attach-plan", &proposal)?).await
}

/// The attachment is made, or abandoned: the plan is not asked about again.
pub async fn forget(store: &BridgeStore, proposal: ProposalId) -> Result<()> {
    store.delete(key("attach-plan", &proposal)?).await
}

/// The first step of an attachment: the guards are decided, the space's approval is judged at the
/// commit point, and the attachment is recorded in the authority journal. The bridge is not yet a
/// member and nothing crosses. The approvals are consumed once the attachment is recorded, and a
/// retry of the same attachment finds them consumed by it.
pub async fn begin(
    endpoint: &rtk_sdk::Endpoint,
    client: &rtk_sdk::BrokerClient,
    store: BridgeStore,
    milestones: &Milestones,
    plan: &AttachPlan,
    kt: Option<&rtk_sdk::KtSource>,
    now: Timestamp,
) -> Result<Registration> {
    let (config, mut checks) = guards(endpoint, plan, kt).await?;
    let (attachment, standing) = approval(endpoint, plan).await?;
    checks.approval = Ok(());
    // What the announcement will carry is kept before anything is declared, so an attachment that
    // is recorded can always be announced.
    store
        .put(
            key("attach-approved", &plan.registration)?,
            Approved {
                reach_bound: plan.reach_bound,
                approval: standing.clone(),
                relay_certificate: plan.relay_certificate.clone(),
            },
        )
        .await?;
    let registration = match Registration::open(store.clone(), plan.registration).await {
        // A retry of an attachment that was recorded but whose approvals were not yet consumed.
        Ok(held) if held.config() == &config => held,
        Ok(_) => return Err(Outcome::CasConflict.into()),
        Err(Error(Outcome::NotFound)) => {
            Registration::attach(
                config,
                plan.bridge,
                checks,
                milestones,
                store,
                &BridgeJournal::new(endpoint, client, plan.space, plan.registration),
                now,
            )
            .await?
        }
        Err(error) => return Err(error),
    };
    endpoint
        .consume_bridge_approval(plan.space, &attachment, &standing)
        .await
        .map_err(mapped)?;
    Ok(registration)
}

/// How a bridge answers its invitation. Whoever attached it may never have met it, so it says who it
/// is.
#[derive(serde::Serialize, serde::Deserialize)]
pub struct Answer {
    pub offer: rtk_sdk::JoinOffer,
    pub card: rtk_sdk::IdentityCard,
}

/// Invite the bridge endpoint and leave the invitation for it at the broker. The bridge
/// answers with a signed offer of its own consent; nothing is admitted by this call. Repeating it
/// leaves the same invitation, unless that one ended meanwhile.
///
/// The bridge may never have met this endpoint, so the invitation says who made it: `kt` is where
/// this endpoint reads what the log shows of itself.
pub async fn invite(
    endpoint: &rtk_sdk::Endpoint,
    client: &rtk_sdk::BrokerClient,
    kt: Option<&rtk_sdk::KtSource>,
    registration: &Registration,
) -> Result<()> {
    let config = registration.config();
    let bridge = registration
        .bridge()
        .await?
        .ok_or(Error(Outcome::NotFound))?;
    let left = match open_invitation(endpoint, registration).await? {
        Some(left) => left,
        None => {
            let handoff = endpoint
                .invite_handoff(kt, config.space, bridge)
                .await
                .map_err(mapped)?;
            let left = Left {
                handoff,
                sent: false,
            };
            registration.put(INVITATION, left.clone()).await?;
            left
        }
    };
    let submit = rtk_broker::wire::BridgeHandoffSubmit {
        space: config.space,
        registration: config.id,
        invitation: Some(rtk_codec::to_vec(&left.handoff).map_err(malformed)?),
        offer: None,
        welcome: None,
        recipient: Some(bridge),
    };
    rtk_env::failpoint!("bridge.attach.inviting").map_err(|_| Error(Outcome::TargetUnavailable))?;
    let sent: rtk_sdk::Result<rtk_broker::wire::Accepted> = client.request(&submit, WAIT).await;
    match sent {
        // The bridge has answered already, so an earlier one had arrived.
        Err(error) if rtk_types::HasOutcome::outcome(&error) == Outcome::CasConflict => {}
        sent => drop(sent.map_err(mapped)?),
    }
    registration
        .put(INVITATION, Left { sent: true, ..left })
        .await
}

/// The invitation of an attachment's bridge, as its attacher keeps it.
const INVITATION: &str = "attachment-invitation";
#[derive(Clone, Serialize, Deserialize)]
struct Left {
    handoff: rtk_sdk::JoinHandoff,
    /// The broker has it.
    sent: bool,
}

/// The invitation made for the bridge of `registration`, while it can still let the bridge in.
async fn open_invitation(
    endpoint: &rtk_sdk::Endpoint,
    registration: &Registration,
) -> Result<Option<Left>> {
    let Some(left) = registration.get::<Left>(INVITATION).await? else {
        return Ok(None);
    };
    let rtk_sdk::JoinHandoff::Invitation(invitation, _) = &left.handoff else {
        return Ok(None);
    };
    let open = endpoint.invitation_is_open(invitation).await;
    Ok(open.map_err(mapped)?.then_some(left))
}

/// Take the attachment of `registration`, whose bridge is not in the space yet, one step further:
/// invite the bridge if no invitation of it waits at the broker, let it in once it answered, and find
/// it in the space if it came there otherwise. Whoever attached the bridge does this until it returns
/// `true`: the bridge is in.
pub async fn drive(
    endpoint: &rtk_sdk::Endpoint,
    client: &rtk_sdk::BrokerClient,
    kt: Option<&rtk_sdk::KtSource>,
    store: &BridgeStore,
    registration: &Registration,
) -> Result<bool> {
    let space = registration.config().space;
    // One call admits every bridge that has answered in the space. A fault with another one's answer
    // does not hold up this one.
    let offers = admit_offers(endpoint, client, kt, store, space).await;
    if registration.admitted().await? {
        return Ok(true);
    }
    // This device stopped while it let the bridge in: before the Welcome was left, or just after.
    if let Some(invitation) = registration.get(ADMITTING).await?
        && let Some(begun) = under_way(endpoint, &invitation).await?
    {
        let_in(endpoint, client, registration, &invitation, begun).await?;
        return Ok(true);
    }
    let bridge = registration
        .bridge()
        .await?
        .ok_or(Error(Outcome::NotFound))?;
    let info = endpoint.space_info(space).await.map_err(mapped)?;
    if info.members.contains(&bridge) {
        // One that is on its way out, as after a detach, is let in again when it is out.
        if endpoint.is_departing(space, bridge).await.map_err(mapped)? {
            return Ok(false);
        }
        if !same_operator(endpoint, registration, bridge).await? {
            return Ok(false);
        }
        registration.put(FOUND_INSIDE, true).await?;
        registration.mark_admitted().await?;
        return Ok(true);
    }
    offers?;
    if !open_invitation(endpoint, registration)
        .await?
        .is_some_and(|left| left.sent)
    {
        invite(endpoint, client, kt, registration).await?;
    }
    Ok(false)
}

/// The bridge was in the space before its attachment needed it there: a member before, or let in for
/// another attachment.
const FOUND_INSIDE: &str = "attachment-found-inside";
/// Whether the bridge of `registration` was in the space already, and not let in for this attachment. The
/// end of the attachment leaves it there.
pub async fn found_inside(registration: &Registration) -> Result<bool> {
    Ok(registration.get(FOUND_INSIDE).await?.unwrap_or(false))
}

/// Whether the space would still take the attachment of `registration` if it were announced now.
pub async fn still_approved(
    endpoint: &rtk_sdk::Endpoint,
    registration: &Registration,
) -> Result<bool> {
    let bridge = registration
        .bridge()
        .await?
        .ok_or(Error(Outcome::NotFound))?;
    let Some(approved) = registration.approved().await? else {
        return Ok(false);
    };
    let declaration = registration.declaration()?;
    let attachment = attachment_of(&declaration, bridge, approved.reach_bound)?;
    endpoint
        .approval_still_counts(registration.config().space, attachment, approved.approval)
        .await
        .map_err(mapped)
}

/// Admit every bridge that has answered an invitation of this endpoint in `space`, through the
/// SDK's ordinary admission and sequenced membership commit (PRD §17.6, §4.3). The broker
/// routes each Welcome to the bridge's device. Returns the registrations admitted.
pub async fn admit_offers(
    endpoint: &rtk_sdk::Endpoint,
    client: &rtk_sdk::BrokerClient,
    kt: Option<&rtk_sdk::KtSource>,
    store: &BridgeStore,
    space: SpaceId,
) -> Result<Vec<RegistrationId>> {
    let handoffs: rtk_broker::wire::BridgeHandoffs = client
        .request(&rtk_broker::wire::BridgeHandoffRead { space }, WAIT)
        .await
        .map_err(mapped)?;
    let mut admitted = Vec::new();
    let mut waits = None;
    for (registration, bytes) in handoffs.offers {
        // Only an attachment this endpoint made, and that is still live, admits anyone.
        let Ok(held) = Registration::open(store.clone(), registration).await else {
            continue;
        };
        if held.config().space != space || held.admitted().await? {
            continue;
        }
        // One offer that cannot be taken never blocks the offers after it: whoever sent it may have
        // made it so. A fault that may clear is returned after the pass.
        match admit_offer(endpoint, client, kt, &held, &bytes).await {
            Ok(true) => admitted.push(registration),
            Ok(false) => {}
            Err(error) if !crate::bridge::transient(&error.0) => {
                tracing::debug!(outcome = %error.0, "bridge offer refused");
            }
            Err(error) => {
                waits.get_or_insert(error);
            }
        }
    }
    waits.map_or(Ok(admitted), Err)
}

/// Admit the bridge whose join offer `bytes` answers `held`, and leave its Welcome at the broker.
/// Returns whether it did: an offer from someone else, or one that answers the invitation to another
/// space, admits nobody.
async fn admit_offer(
    endpoint: &rtk_sdk::Endpoint,
    client: &rtk_sdk::BrokerClient,
    kt: Option<&rtk_sdk::KtSource>,
    held: &Registration,
    bytes: &[u8],
) -> Result<bool> {
    held.admit(endpoint.now()).await?;
    // Nobody is let in for an attachment that the space would not take.
    if !still_approved(endpoint, held).await? {
        return Ok(false);
    }
    let Ok(Answer { offer, card }) = rtk_codec::from_slice(bytes) else {
        return tell_unreadable(held, bytes).await.map(|()| false);
    };
    let bridge = held.bridge().await?.ok_or(Error(Outcome::NotFound))?;
    let invitation = &offer.invitation.statement;
    if invitation.invitee != bridge || invitation.space != held.config().space {
        return Ok(false);
    }
    let invitation = offer.invitation.clone();
    // The broker may have taken the admission before this device stopped: then it is finished, and not
    // begun again.
    let begun = match under_way(endpoint, &invitation).await? {
        Some(begun) => begun,
        None => {
            endpoint.meet_invitee(bridge, card).await.map_err(mapped)?;
            if endpoint.is_known_person(bridge).await.map_err(mapped)? {
                return Err(Outcome::PolicyDenied.into());
            }
            if !same_operator(endpoint, held, bridge).await? {
                return Err(Outcome::PolicyDenied.into());
            }
            held.put(ADMITTING, invitation.clone()).await?;
            begin_admission(endpoint, client, kt, offer, Some(held.config().id)).await?
        }
    };
    let_in(endpoint, client, held, &invitation, begun).await?;
    Ok(true)
}

/// Whether the approvers of `held` were shown whoever operates `bridge` by the certificate of a device
/// it has now. A bridge whose certificates name nobody counts as the host's (PRD §17.6), so an
/// operator that was shown is not true of it. An attachment that names nobody was shown as the host's.
async fn same_operator(
    endpoint: &rtk_sdk::Endpoint,
    held: &Registration,
    bridge: rtk_types::PrincipalId,
) -> Result<bool> {
    let rtk_labels::inventory::Placement::Service {
        operator: Some(shown),
        ..
    } = &held.config().placement
    else {
        return Ok(true);
    };
    let devices = endpoint.identity_devices(bridge).await.map_err(mapped)?;
    let certified: Vec<_> = devices
        .into_iter()
        .filter_map(|device| match device.statement.key_custody {
            rtk_types::KeyCustody::OperatedBy(operator) => Some(operator),
            _ => None,
        })
        .collect();
    if certified.contains(shown) {
        return Ok(true);
    }
    let operator = certified.into_iter().next();
    held.put(OTHER_OPERATOR, CertifiedOperator { operator })
        .await?;
    Ok(false)
}
const OTHER_OPERATOR: &str = "attachment-other-operator";
/// Who operates a bridge by its own certificate, if that names anybody.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertifiedOperator {
    pub operator: Option<rtk_types::OperatingParty>,
}
/// What the certificate of the bridge of `registration` says of its operator, once that turned out to
/// be something else than its approvers were shown. The bridge is not let in for this attachment.
pub async fn other_operator(registration: &Registration) -> Result<Option<CertifiedOperator>> {
    registration.get(OTHER_OPERATOR).await
}

/// Say once that the answer `bytes` of the bridge of `held` cannot be read. One of another version
/// answers in another shape, and the attachment would end without anybody learning why.
async fn tell_unreadable(held: &Registration, bytes: &[u8]) -> Result<()> {
    const UNREADABLE: &str = "attachment-unreadable";
    let digest = rtk_crypto::sha256(bytes);
    if held.get(UNREADABLE).await? == Some(digest) {
        return Ok(());
    }
    held.put(UNREADABLE, digest).await?;
    let (space, registration) = (held.config().space, held.config().id);
    tracing::warn!(target: "rtk_service", %space, %registration, "the answer of the bridge cannot be read here, as when its service or this daemon runs an older version. Update both, then attach the bridge again");
    Ok(())
}

/// The invitation by which an attacher lets the bridge in, from before that begins.
const ADMITTING: &str = "attachment-admitting";

/// The admission begun with `invitation`, unless the broker refused it for good.
pub(crate) async fn under_way(
    endpoint: &rtk_sdk::Endpoint,
    invitation: &rtk_proto::Signed<rtk_sdk::Invitation>,
) -> Result<Option<rtk_sdk::PendingAdmission>> {
    let begun = endpoint.native_admission(invitation).await;
    Ok(match begun.map_err(mapped)? {
        Some(admission) if !has_failed(endpoint, admission).await? => Some(admission),
        _ => None,
    })
}

/// Whether the broker refused the commit of `admission` for good.
pub(crate) async fn has_failed(
    endpoint: &rtk_sdk::Endpoint,
    admission: rtk_sdk::PendingAdmission,
) -> Result<bool> {
    let status = endpoint.outbox_status(admission.commit).await;
    Ok(matches!(
        status.map_err(mapped)?,
        rtk_sdk::OutboxStatus::Failed(_)
    ))
}

/// Finish the admission `begun` of the bridge of `held`, and leave its Welcome at the broker. What was
/// done before is not done again, so whoever stopped in between repeats it.
async fn let_in(
    endpoint: &rtk_sdk::Endpoint,
    client: &rtk_sdk::BrokerClient,
    held: &Registration,
    invitation: &rtk_proto::Signed<rtk_sdk::Invitation>,
    begun: rtk_sdk::PendingAdmission,
) -> Result<()> {
    let welcome = finish_admission(endpoint, client, begun).await?;
    boundary("bridge.attach.added")?;
    let (space, bridge) = (held.config().space, invitation.statement.invitee);
    endpoint
        .note_let_in(space, held.config().id, bridge)
        .await
        .map_err(mapped)?;
    let submit = rtk_broker::wire::BridgeHandoffSubmit {
        space: held.config().space,
        registration: held.config().id,
        invitation: None,
        offer: None,
        welcome: Some(rtk_codec::to_vec(&welcome).map_err(malformed)?),
        recipient: None,
    };
    let _: rtk_broker::wire::Accepted = client.request(&submit, WAIT).await.map_err(mapped)?;
    boundary("bridge.attach.welcomed")?;
    let heard = endpoint.heard_from(space, bridge).await.map_err(mapped)?;
    let welcomed = Welcomed {
        at: endpoint.now(),
        heard,
    };
    held.put(WELCOMED, welcomed).await?;
    held.mark_admitted().await?;
    endpoint
        .forget_native_admission(invitation)
        .await
        .map_err(mapped)
}

/// When a bridge's Welcome was left at the broker, and how much the space had heard of the bridge.
const WELCOMED: &str = "attachment-welcomed";
#[derive(Clone, Copy, Serialize, Deserialize)]
struct Welcomed {
    at: Timestamp,
    heard: u64,
}

/// Whoever attached a bridge with a version before this one did not write down whom the attachment let
/// in. Its bridge is in and the attachment stands: note that it was for this one. Once is enough. Should
/// this device lose later what it knew, somebody else may have let the agent in since.
pub async fn note_from_before(
    endpoint: &rtk_sdk::Endpoint,
    registration: &Registration,
) -> Result<()> {
    if registration.get::<Welcomed>(WELCOMED).await?.is_some()
        || found_inside(registration).await?
        || registration.get(NOTED).await? == Some(true)
    {
        return Ok(());
    }
    let bridge = registration
        .bridge()
        .await?
        .ok_or(Error(Outcome::NotFound))?;
    let (space, id) = (registration.config().space, registration.config().id);
    endpoint
        .note_let_in(space, id, bridge)
        .await
        .map_err(mapped)?;
    registration.put(NOTED, true).await
}
const NOTED: &str = "attachment-noted";

/// Whether the bridge of `registration` was let in and will not come any more: it said nothing, and
/// the broker keeps its Welcome no longer.
pub async fn never_came(endpoint: &rtk_sdk::Endpoint, registration: &Registration) -> Result<bool> {
    let Some(welcomed) = registration.get::<Welcomed>(WELCOMED).await? else {
        return Ok(false);
    };
    let kept = rtk_broker::wire::BRIDGE_HANDOFF_KEPT;
    Ok(endpoint.now() >= welcomed.at.saturating_add(kept)
        && !has_come(endpoint, registration).await?)
}

/// Whether the bridge of `registration`, whose attachment stands, is in the space with a device that
/// joined: it said something since it was let in, or was in before.
pub async fn has_come(endpoint: &rtk_sdk::Endpoint, registration: &Registration) -> Result<bool> {
    let Some(welcomed) = registration.get::<Welcomed>(WELCOMED).await? else {
        return registration.admitted().await;
    };
    let bridge = registration
        .bridge()
        .await?
        .ok_or(Error(Outcome::NotFound))?;
    let space = registration.config().space;
    let heard = endpoint.heard_from(space, bridge).await;
    Ok(heard.map_err(mapped)? > welcomed.heard)
}

/// Whether the bridge of `registration` was let in, or that has begun.
pub async fn is_let_in(endpoint: &rtk_sdk::Endpoint, registration: &Registration) -> Result<bool> {
    if registration.admitted().await? {
        return Ok(true);
    }
    match registration.get(ADMITTING).await? {
        Some(invitation) => Ok(under_way(endpoint, &invitation).await?.is_some()),
        None => Ok(false),
    }
}

/// Seal the attachment's announcement into the space, once the bridge is a member that can
/// read it. The space's members judge it where it is sequenced: the attachment begins there.
pub async fn announce(
    endpoint: &rtk_sdk::Endpoint,
    registration: &Registration,
) -> Result<rtk_sdk::OutboxId> {
    let config = registration.config();
    let bridge = registration
        .bridge()
        .await?
        .ok_or(Error(Outcome::NotFound))?;
    let info = endpoint.space_info(config.space).await.map_err(mapped)?;
    endpoint
        .send(rtk_sdk::Compose::new(
            config.space,
            info.main_thread,
            rtk_proto::Payload::Control(registration.attachment(
                bridge,
                Some(registration.approved().await?.ok_or(
                    // Nothing was approved for this attachment, so there is nothing to announce.
                    Error(Outcome::CeremonyRequired),
                )?),
            )?),
        ))
        .await
        .map_err(mapped)
}

/// [`announce`] the attachment and wait until it stands.
pub async fn publish(
    endpoint: &rtk_sdk::Endpoint,
    client: &rtk_sdk::BrokerClient,
    registration: &Registration,
) -> Result<()> {
    let outbox = announce(endpoint, registration).await?;
    client.wait_accepted(outbox, WAIT).await.map_err(mapped)?;
    Ok(())
}

/// The attachment of `registration` is over: whom it let in has to leave. This device may have stopped
/// between letting the bridge in and noting it, or the broker may take the admission only now, so
/// whoever attached the bridge repeats this until the bridge is out.
pub async fn over(endpoint: &rtk_sdk::Endpoint, registration: &Registration) -> Result<()> {
    let (space, id) = (registration.config().space, registration.config().id);
    let mut noted = None;
    if let Some(invitation) = registration
        .get::<rtk_proto::Signed<rtk_sdk::Invitation>>(ADMITTING)
        .await?
        && let Some(begun) = under_way(endpoint, &invitation).await?
        && let rtk_sdk::OutboxStatus::Accepted { .. } =
            endpoint.outbox_status(begun.commit).await.map_err(mapped)?
    {
        endpoint
            .note_let_in(space, id, invitation.statement.invitee)
            .await
            .map_err(mapped)?;
        noted = Some(invitation);
    }
    endpoint
        .note_attachment_over(space, id)
        .await
        .map_err(mapped)?;
    // Whoever invites the same agent by hand from now on is not undone by this.
    if let Some(invitation) = noted {
        endpoint
            .forget_native_admission(&invitation)
            .await
            .map_err(mapped)?;
    }
    Ok(())
}

/// Detach: journal-first. Once this returns the authority journal records the removal; the
/// bridge endpoint observes it before its next post, and queued work never reaches the platform.
/// The members read what the bridge seals and none of them reads that journal, so the caller then
/// ends the attachment in the space ([`rtk_sdk::Endpoint::announce_detached`]).
pub async fn detach(
    endpoint: &rtk_sdk::Endpoint,
    client: &rtk_sdk::BrokerClient,
    registration: &Registration,
) -> Result<rtk_proto::JournalHead> {
    let journal = BridgeJournal::new(
        endpoint,
        client,
        registration.config().space,
        registration.config().id,
    );
    registration.remove(&journal).await?;
    over(endpoint, registration).await?;
    // Nothing the bridge still answers for this attachment lets it in. Should it be coming in right
    // now, it leaves again. Another attachment of the same bridge has an invitation of its own.
    let left = registration.get::<Left>(INVITATION).await?;
    let invited = left.and_then(|left| match left.handoff {
        rtk_sdk::JoinHandoff::Invitation(invitation, _) => Some(invitation),
        _ => None,
    });
    for invitation in invited.iter().chain(&registration.get(ADMITTING).await?) {
        match endpoint.end_invitation(invitation).await {
            Err(error) if rtk_types::HasOutcome::outcome(&error) == Outcome::CasConflict => {}
            ended => ended.map_err(mapped)?,
        }
    }
    journal.removal().ok_or(Error(Outcome::JournalUnavailable))
}

/// Detach an attachment that somebody else made, as an administrator of its space (PRD §19: the
/// authority journal takes it from its registrant and from an administrator). As with [`detach`],
/// the caller then ends it in the space.
pub async fn detach_as_administrator(
    endpoint: &rtk_sdk::Endpoint,
    client: &rtk_sdk::BrokerClient,
    space: SpaceId,
    registration: RegistrationId,
) -> Result<rtk_proto::JournalHead> {
    let journal = BridgeJournal::new(endpoint, client, space, registration);
    journal
        .remove(&AuthorityEvent::RegistrationRemoved {
            space,
            registration,
            kind: RegistrationKind::Bridge,
        })
        .await
        .map_err(mapped)?;
    journal.removal().ok_or(Error(Outcome::JournalUnavailable))
}

/// Admit the bridge endpoint through the SDK's ordinary admission and sequenced membership
/// commit (PRD §17.6, §4.3). `offer` is the bridge's signed consent to this exact invitation;
/// the returned welcome is for the bridge to accept.
pub async fn admit(
    endpoint: &rtk_sdk::Endpoint,
    client: &rtk_sdk::BrokerClient,
    kt: Option<&rtk_sdk::KtSource>,
    offer: rtk_sdk::JoinOffer,
) -> Result<rtk_sdk::Welcome> {
    let pending = begin_admission(endpoint, client, kt, offer, None).await?;
    finish_admission(endpoint, client, pending).await
}

/// The first half of [`admit`]: the commit that brings the candidate in is sealed, and not sent.
pub(crate) async fn begin_admission(
    endpoint: &rtk_sdk::Endpoint,
    client: &rtk_sdk::BrokerClient,
    kt: Option<&rtk_sdk::KtSource>,
    offer: rtk_sdk::JoinOffer,
    bridge: Option<RegistrationId>,
) -> Result<rtk_sdk::PendingAdmission> {
    let (space, candidate) = (
        offer.invitation.statement.space,
        offer.certificate.statement.principal,
    );
    endpoint
        .prepare_introductions(client, kt, space, candidate)
        .await
        .map_err(mapped)?;
    endpoint
        .admit_native_for(offer, bridge)
        .await
        .map_err(mapped)
}

/// The second half. It can be repeated until the broker's answer is known.
pub(crate) async fn finish_admission(
    endpoint: &rtk_sdk::Endpoint,
    client: &rtk_sdk::BrokerClient,
    pending: rtk_sdk::PendingAdmission,
) -> Result<rtk_sdk::Welcome> {
    endpoint
        .commit_native_change(client, pending.commit)
        .await
        .map_err(mapped)?;
    endpoint.welcome(pending).await.map_err(mapped)
}

const WAIT: std::time::Duration = std::time::Duration::from_secs(30);
