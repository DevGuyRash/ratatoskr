//! Attaching and detaching a mirror or relay-sealed bridge (PRD §17.6 "What a bridge is, by
//! mode", §6.9 approvals, §4.3 pre-send rule, §19 authority events; spec 14 §3.9–3.10).
//!
//! Attaching needs the right `bridge:attach`, a space that is not locked, fresh authority and a
//! ceremony-confirmed approval that names the platform and states what it keeps. It
//! declares the plaintext recipient in the authority journal first, seals the declaration into
//! the space, and admits the bridge endpoint through the SDK's ordinary admission. It opts no
//! author in. Detaching is an authority event committed before this returns.
use crate::error::{malformed, mapped};
use crate::identity::{self, EnrolledDevice};
use crate::platform::Milestones;
use crate::registration::{Config, Mode, Registration, RegistrationChecks};
use crate::store::{BridgeStore, get, key, put};
use crate::{Error, Platform, Result};
use rtk_crypto::Rng;
use rtk_labels::inventory::Placement;
use rtk_proto::{
    AuthorityEvent, BridgeMode, CeremonyClass, CeremonyConfirmation, ControlPayload, Proposal,
    RegistrationKind, Signed,
};
use rtk_types::{
    DurationMs, E3Stance, Generation, OperatingParty, Outcome, PrincipalId, ProposalId,
    RegistrationId, SpaceId, Timestamp,
};
use rtk_webhooks::registration::RegistrationJournal;
use serde::{Deserialize, Serialize};

/// What the attaching human approves, exactly as rendered to them (PRD §17.6): the platform
/// and mode, who operates the bridge, and the words "this platform keeps what it receives."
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
    pub expires: Timestamp,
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
    /// The ceremony text. A conforming client shows exactly this and signs its digest.
    pub fn render(&self, principal: PrincipalId) -> Result<String> {
        let config = self.config(principal, rtk_types::DeviceId::from_bytes([0; 16]))?;
        let mode = match self.mode {
            BridgeMode::Mirror => "mirror",
            _ => "relay-sealed",
        };
        Ok(format!(
            "Attach bridge {} to space {} in {} mode as {}. Operator: {}. Infrastructure: {}. \
             Effect stance: {}. {} This attaches the bridge; it does not opt any author in. \
             Until the bridge's declaration is sequenced and acknowledged, nothing crosses it.",
            self.bridge,
            self.space,
            mode,
            principal,
            or_undeclared(&self.operator),
            or_undeclared(&self.infrastructure),
            self.stance,
            config.approval_text(),
        ))
    }
}
fn or_undeclared(value: &str) -> &str {
    if value.trim().is_empty() {
        "undeclared (counted as host-operated)"
    } else {
        value
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct Pending {
    proposal: Proposal,
    plan: AttachPlan,
    confirmed: bool,
    consumed: bool,
}

/// The attacher's approval ceremony state. A proposal is one use: confirmed once on a
/// separate device, consumed once by the attachment it names.
#[derive(Clone)]
pub struct Approvals {
    store: BridgeStore,
}
impl Approvals {
    pub fn new(store: BridgeStore) -> Self {
        Self { store }
    }
    pub async fn propose(
        &self,
        plan: AttachPlan,
        principal: PrincipalId,
        now: Timestamp,
        rng: &mut (dyn Rng + Send),
    ) -> Result<Proposal> {
        let mut id = [0; 16];
        rng.fill_bytes(&mut id);
        let proposal = Proposal {
            id: ProposalId::from_bytes(id),
            class: CeremonyClass::HumanApproval,
            principal,
            decision: rtk_codec::to_vec(&plan).map_err(malformed)?,
            created_at: now,
            expiry: now.saturating_add(DurationMs::from_mins(5)),
        };
        self.store
            .put(
                key("attach-approval", &proposal.id)?,
                Pending {
                    proposal: proposal.clone(),
                    plan,
                    confirmed: false,
                    consumed: false,
                },
            )
            .await?;
        Ok(proposal)
    }
    /// The proposal as stored, for rendering to the human.
    pub async fn proposal(&self, id: ProposalId) -> Result<Proposal> {
        Ok(self
            .store
            .get::<Pending>(key("attach-approval", &id)?)
            .await?
            .ok_or(Error(Outcome::NotFound))?
            .proposal)
    }
    /// Record the human's confirmation of exactly the rendered plan. The device must be an
    /// active, separately enrolled device of the proposal's principal; a shared shell is
    /// `separation-required`.
    pub async fn confirm(
        &self,
        id: ProposalId,
        confirmation: Option<&Signed<CeremonyConfirmation>>,
        device: &EnrolledDevice,
        now: Timestamp,
    ) -> Result<()> {
        let pending: Pending = self
            .store
            .get(key("attach-approval", &id)?)
            .await?
            .ok_or(Error(Outcome::NotFound))?;
        if pending.consumed || pending.confirmed {
            return Err(Outcome::PolicyDenied.into());
        }
        identity::confirm(&pending.proposal, confirmation, device, now)?;
        self.store
            .transaction(move |tx| {
                let k = key("attach-approval", &id)?;
                let mut current: Pending = get(tx, &k)?.ok_or(Error(Outcome::NotFound))?;
                if current.confirmed || current.consumed {
                    return Err(Outcome::PolicyDenied.into());
                }
                current.confirmed = true;
                put(tx, &k, &current)
            })
            .await
    }
    /// Take the confirmed plan for the attachment. A plan is consumed once, by its own
    /// principal, before its proposal lapses.
    pub async fn consume(
        &self,
        id: ProposalId,
        principal: PrincipalId,
        now: Timestamp,
    ) -> Result<AttachPlan> {
        let pending: Pending = self
            .store
            .get(key("attach-approval", &id)?)
            .await?
            .ok_or(Error(Outcome::NotFound))?;
        if !pending.confirmed {
            return Err(Error(Outcome::CeremonyRequired));
        }
        if pending.proposal.principal != principal
            || pending.consumed
            || now
                >= pending
                    .proposal
                    .expiry
                    .saturating_add(DurationMs::from_mins(30))
        {
            return Err(Outcome::PolicyDenied.into());
        }
        self.store
            .transaction(move |tx| {
                let k = key("attach-approval", &id)?;
                let mut current: Pending = get(tx, &k)?.ok_or(Error(Outcome::NotFound))?;
                if !current.confirmed || current.consumed {
                    return Err(Outcome::PolicyDenied.into());
                }
                current.consumed = true;
                put(tx, &k, &current)?;
                Ok(current.plan)
            })
            .await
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

/// The guards of an attachment, decided now from the endpoint's own facts, so a stale answer
/// from an earlier call cannot attach (PRD §5.1: stale authority may not attach a bridge).
async fn guards(
    endpoint: &rtk_sdk::Endpoint,
    plan: &AttachPlan,
) -> Result<(Config, RegistrationChecks)> {
    // The stance is the platform's declared E3 class, not a choice (PRD §17.6).
    if plan.stance != plan.platform.outbound_kind().default_stance() {
        return Err(Outcome::PolicyDenied.into());
    }
    if plan.mode == BridgeMode::RelaySealed
        && !crate::registration::relay_sealed_built(plan.platform)
    {
        return Err(Outcome::CapabilityAbsent.into());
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
        // The caller consumed a confirmed approval to hold `plan`.
        approval: Ok(()),
        approved_text: Some(config.approval_text()),
        locked,
        private_repository: false,
    };
    checks.authority.clone().map_err(Error)?;
    checks.space_policy.clone().map_err(Error)?;
    Ok((config, checks))
}

/// Whether `plan` could be attached now. It changes nothing, so a ceremony is not offered for an
/// attachment the guards would refuse.
pub async fn check(endpoint: &rtk_sdk::Endpoint, plan: &AttachPlan) -> Result<()> {
    guards(endpoint, plan).await.map(drop)
}

/// The first step of an attachment: the guards are decided and the attachment is recorded in the
/// authority journal. The bridge is not yet a member and nothing crosses.
pub async fn begin(
    endpoint: &rtk_sdk::Endpoint,
    client: &rtk_sdk::BrokerClient,
    store: BridgeStore,
    milestones: &Milestones,
    plan: &AttachPlan,
    now: Timestamp,
) -> Result<Registration> {
    let (config, checks) = guards(endpoint, plan).await?;
    Registration::attach(
        config,
        plan.bridge,
        checks,
        milestones,
        store,
        &BridgeJournal::new(endpoint, client, plan.space, plan.registration),
        now,
    )
    .await
}

/// Invite the bridge endpoint and leave the invitation for it at the broker. The bridge
/// answers with a signed offer of its own consent; nothing is admitted by this call.
pub async fn invite(
    endpoint: &rtk_sdk::Endpoint,
    client: &rtk_sdk::BrokerClient,
    registration: &Registration,
) -> Result<()> {
    let config = registration.config();
    let bridge = registration
        .bridge()
        .await?
        .ok_or(Error(Outcome::NotFound))?;
    let invitation = endpoint
        .invite(config.space, bridge)
        .await
        .map_err(mapped)?;
    let _: rtk_broker::wire::Accepted = client
        .request(
            &rtk_broker::wire::BridgeHandoffSubmit {
                space: config.space,
                registration: config.id,
                invitation: Some(rtk_codec::to_vec(&invitation).map_err(malformed)?),
                offer: None,
                welcome: None,
                recipient: Some(bridge),
            },
            WAIT,
        )
        .await
        .map_err(mapped)?;
    Ok(())
}

/// Admit every bridge that has answered an invitation of this endpoint in `space`, through the
/// SDK's ordinary admission and sequenced membership commit (PRD §17.6, §4.3). The broker
/// routes each Welcome to the bridge's device. Returns the registrations admitted.
pub async fn admit_offers(
    endpoint: &rtk_sdk::Endpoint,
    client: &rtk_sdk::BrokerClient,
    store: &BridgeStore,
    space: SpaceId,
) -> Result<Vec<RegistrationId>> {
    let handoffs: rtk_broker::wire::BridgeHandoffs = client
        .request(&rtk_broker::wire::BridgeHandoffRead { space }, WAIT)
        .await
        .map_err(mapped)?;
    let mut admitted = Vec::new();
    for (registration, bytes) in handoffs.offers {
        // Only an attachment this endpoint made, and that is still live, admits anyone.
        let Ok(held) = Registration::open(store.clone(), registration).await else {
            continue;
        };
        if held.config().space != space || held.admitted().await? {
            continue;
        }
        held.admit(endpoint.now()).await?;
        let offer: rtk_sdk::JoinOffer = rtk_codec::from_slice(&bytes).map_err(malformed)?;
        let bridge = held.bridge().await?.ok_or(Error(Outcome::NotFound))?;
        if offer.invitation.statement.invitee != bridge {
            continue;
        }
        let welcome = admit(endpoint, client, offer).await?;
        let _: rtk_broker::wire::Accepted = client
            .request(
                &rtk_broker::wire::BridgeHandoffSubmit {
                    space,
                    registration,
                    invitation: None,
                    offer: None,
                    welcome: Some(rtk_codec::to_vec(&welcome).map_err(malformed)?),
                    recipient: None,
                },
                WAIT,
            )
            .await
            .map_err(mapped)?;
        held.mark_admitted().await?;
        admitted.push(registration);
    }
    Ok(admitted)
}

/// Seal the attachment's announcement into the space, once the bridge is a member that can
/// read it. The bridge adopts the attachment from this message and nothing else.
pub async fn publish(
    endpoint: &rtk_sdk::Endpoint,
    client: &rtk_sdk::BrokerClient,
    registration: &Registration,
) -> Result<()> {
    let config = registration.config();
    let bridge = registration
        .bridge()
        .await?
        .ok_or(Error(Outcome::NotFound))?;
    let info = endpoint.space_info(config.space).await.map_err(mapped)?;
    let outbox = endpoint
        .send(rtk_sdk::Compose::new(
            config.space,
            info.main_thread,
            rtk_proto::Payload::Control(registration.attachment(bridge)?),
        ))
        .await
        .map_err(mapped)?;
    client.wait_accepted(outbox, WAIT).await.map_err(mapped)?;
    Ok(())
}

/// Detach: journal-first. Once this returns the authority journal records the removal; the
/// bridge endpoint observes it before its next post, and queued work never reaches the platform.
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
    journal.removal().ok_or(Error(Outcome::JournalUnavailable))
}

/// Admit the bridge endpoint through the SDK's ordinary admission and sequenced membership
/// commit (PRD §17.6, §4.3). `offer` is the bridge's signed consent to this exact invitation;
/// the returned welcome is for the bridge to accept.
pub async fn admit(
    endpoint: &rtk_sdk::Endpoint,
    client: &rtk_sdk::BrokerClient,
    offer: rtk_sdk::JoinOffer,
) -> Result<rtk_sdk::Welcome> {
    let pending = endpoint.admit(offer).await.map_err(mapped)?;
    endpoint
        .bind_native_admission(pending)
        .await
        .map_err(mapped)?;
    endpoint
        .commit_native_change(client, pending.commit)
        .await
        .map_err(mapped)?;
    endpoint.welcome(pending).await.map_err(mapped)
}

const WAIT: std::time::Duration = std::time::Duration::from_secs(30);
