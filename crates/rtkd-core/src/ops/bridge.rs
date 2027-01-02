//! Mirror and relay-sealed bridge attachments, from the member's own endpoint (PRD §17.6 "What a
//! bridge is, by mode", §6.9 approvals, §19 authority events, §25 E3).
//!
//! The daemon is the attaching principal's side: it proposes the attachment for a ceremony on a
//! device, records it in the authority journal, invites the bridge through the broker, admits the
//! bridge's answer, announces the attachment in the space and, for every author, publishes the
//! consent projection their own manifest opts into. The bridge is a separate member endpoint; it
//! never acts under this principal's authority.
use super::*;

/// What a build without bridges says (PRD §22.8: an optional capability is `capability-absent`).
#[cfg(not(feature = "notify"))]
const ABSENT: &str = "bridges are not built into this daemon (PRD §22.8)";

pub(super) async fn dispatch(
    operation: OperationId,
    request: Request,
    context: Arc<DispatchContext>,
) -> Result<Value> {
    if operation != request.operation() {
        return Err(Error::malformed("bridge operation mismatch"));
    }
    #[cfg(not(feature = "notify"))]
    {
        let _ = (request, context);
        crate::api::reported(operation, Outcome::CapabilityAbsent, None, Some(ABSENT))
    }
    #[cfg(feature = "notify")]
    {
        enabled::dispatch(operation, request, context).await
    }
}

/// One attachment as an explain trace shows it: the attachment this endpoint can see (or made
/// and removed), and whether it was removed.
pub(super) async fn diagnostic(
    context: &DispatchContext,
    id: rtk_types::RegistrationId,
) -> Result<(rtk_api::dto::BridgeView, bool)> {
    #[cfg(not(feature = "notify"))]
    {
        let _ = (context, id);
        Err(Error::absent(ABSENT))
    }
    #[cfg(feature = "notify")]
    {
        enabled::diagnostic(context, id).await
    }
}

/// What a bridge of `mode` keeps from whom, property by property (PRD §17.6, §3.2).
pub(super) async fn assurance(
    endpoint: &rtk_sdk::Endpoint,
    space: rtk_types::SpaceId,
    mode: rtk_proto::BridgeMode,
    platform: rtk_api::dto::Platform,
    operator: &str,
    infrastructure: &str,
) -> rtk_labels::BridgeAssurance {
    let party = |name: &str| name.parse().ok();
    let placement = rtk_labels::inventory::Placement::Service {
        operator: party(operator),
        infrastructure: party(infrastructure),
    };
    let name = format!("{platform:?}").to_lowercase();
    let shown = rtk_sdk::platform_display(&name).map_or(name.clone(), str::to_owned);
    // The check refuses where the host may read nothing: the answer is then that it would.
    let hosted = endpoint.host_disclosure(space, placement).await;
    rtk_labels::bridge_assurance(mode, hosted.unwrap_or(true), shown)
}

pub(super) struct Preview {
    /// The mode the attachment gets.
    pub(super) mode: rtk_proto::BridgeMode,
    pub authorization: rtk_delivery::BridgeAuthorization,
    pub registration: Option<rtk_types::RegistrationId>,
    pub own_consent: bool,
}
pub(super) async fn preflight(
    context: &DispatchContext,
    input: &rtk_api::dto::BridgeAttachRequest,
) -> Result<Preview> {
    #[cfg(not(feature = "notify"))]
    {
        let _ = (context, input);
        Err(Error::absent(ABSENT))
    }
    #[cfg(feature = "notify")]
    {
        enabled::preflight(context, input).await
    }
}

#[cfg(feature = "notify")]
pub(crate) mod enabled {
    use super::*;
    use rtk_api::dto::{
        BridgeDetached, BridgeProposalView, BridgeState, BridgeView, Committed, PageRequest,
        Platform, ProposalView, Rce,
    };
    use rtk_bridges::{
        attach::{self, AttachPlan},
        identity::Account,
        principal,
        registration::Registration,
        store::BridgeStore,
    };
    use rtk_env::Clock;
    use rtk_env::log::{Step, note};
    use rtk_types::{PrincipalId, RegistrationId, SpaceId};
    use serde::{Deserialize, Serialize};
    use std::{collections::BTreeMap, sync::Mutex, time::Duration};

    /// How long the member waits for the bridge to answer a link request or a confirmation:
    /// the bridge serves its dialogue every few seconds.
    const DIALOGUE_WAIT: Duration = Duration::from_secs(40);
    const POLL: Duration = Duration::from_millis(250);
    /// How long a detach waits for the bridge to be out of the space. Its service asks to leave
    /// within a few seconds, and an administrator's device removes it at once.
    const TAKING_OUT: Duration = Duration::from_secs(10);

    /// An attachment this endpoint made, as the daemon keeps it between calls. The codec it is kept in
    /// reads a record only with every field there, so none is ever left out.
    #[derive(Clone, PartialEq, Serialize, Deserialize)]
    pub(crate) struct Record {
        pub(crate) owner: PrincipalId,
        pub(crate) space: SpaceId,
        pub(crate) attachment: rtk_sdk::BridgeAttachment,
        pub(crate) removed: bool,
        /// Why it is over although nobody detached it, until its owner takes it off the list.
        pub(crate) withdrawn: Option<String>,
        /// The bridge's offer was admitted and its Welcome left for it.
        pub(crate) admitted: bool,
        /// The attachment's announcement was sequenced, and with it judged by every member.
        pub(crate) announced: bool,
        /// The announcement, and the message that ends the attachment, as last queued.
        pub(crate) announcing: Option<rtk_sdk::OutboxId>,
        pub(crate) ending: Option<rtk_sdk::OutboxId>,
        /// The members held it as standing once, and the bridge is not known to have stayed away.
        pub(crate) stood: bool,
    }
    impl Record {
        pub(crate) fn id(&self) -> RegistrationId {
            self.attachment.registration
        }
        /// What its owner's list shows of it. `stands` says whether it stands in its space.
        async fn view(
            self,
            context: &DispatchContext,
            endpoint: &rtk_sdk::Endpoint,
            stands: bool,
        ) -> Result<BridgeView> {
            let state = if self.withdrawn.is_some() || self.removed {
                if self.stood {
                    BridgeState::Ended
                } else {
                    BridgeState::NotJoined
                }
            } else {
                let registration = Registration::open(store(context)?, self.id())
                    .await
                    .map_err(domain)?;
                if stands
                    && attach::has_come(endpoint, &registration)
                        .await
                        .map_err(domain)?
                {
                    BridgeState::Joined
                } else if attach::is_let_in(endpoint, &registration)
                    .await
                    .map_err(domain)?
                {
                    BridgeState::Admitting
                } else {
                    BridgeState::Waiting
                }
            };
            Ok(BridgeView {
                withdrawn: self.withdrawn,
                ..view(self.space, self.attachment, state)?
            })
        }
    }

    /// Whether the message `id` is still on its way to the space.
    pub(crate) async fn on_its_way(
        endpoint: &rtk_sdk::Endpoint,
        id: Option<rtk_sdk::OutboxId>,
    ) -> rtk_sdk::Result<bool> {
        let Some(id) = id else { return Ok(false) };
        Ok(matches!(
            endpoint.outbox_status(id).await?,
            rtk_sdk::OutboxStatus::Queued | rtk_sdk::OutboxStatus::Held(_)
        ))
    }
    /// Whether the space's members hold the attachment of `record` as standing.
    pub(crate) async fn stands(
        endpoint: &rtk_sdk::Endpoint,
        record: &Record,
    ) -> rtk_sdk::Result<bool> {
        let held = endpoint.bridge_attachments(record.space).await?;
        let id = record.id();
        Ok(held.iter().any(|row| row.attachment.registration == id))
    }
    /// End the attachment of `record`, which the journal has removed, in its space, unless it does
    /// not stand there or the message that ends it is on its way. Returns whether it was queued.
    pub(crate) async fn end_in_space(
        endpoint: &rtk_sdk::Endpoint,
        record: &mut Record,
    ) -> rtk_sdk::Result<bool> {
        if !stands(endpoint, record).await? || on_its_way(endpoint, record.ending).await? {
            return Ok(false);
        }
        let (space, id) = (record.space, record.id());
        record.ending = Some(endpoint.announce_detached(space, id).await?);
        Ok(true)
    }

    pub(crate) async fn records(context: &DispatchContext) -> Result<Vec<Record>> {
        match tokio::fs::read(context.state_dir.join("bridge/attachments.rce")).await {
            Ok(bytes) => rtk_codec::from_slice(&bytes).map_err(Error::unreadable("bridge index")),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(error) => Err(error.into()),
        }
    }
    pub(crate) async fn save(context: &DispatchContext, records: &[Record]) -> Result<()> {
        let directory = context.state_dir.join("bridge");
        rtk_ipc::ensure_secure_socket_dir(&directory)?;
        let bytes = rtk_codec::to_vec(records).map_err(|_| Error::malformed("bridge index"))?;
        use tokio::io::AsyncWriteExt;
        let temporary = directory.join("attachments.partial");
        let mut options = tokio::fs::OpenOptions::new();
        options.create(true).truncate(true).write(true);
        #[cfg(unix)]
        options.mode(0o600);
        let mut file = options.open(&temporary).await?;
        file.write_all(&bytes).await?;
        file.sync_all().await?;
        tokio::fs::rename(temporary, directory.join("attachments.rce")).await?;
        Ok(())
    }

    /// One store per state directory: every registration gate lives in it, so detaching waits
    /// for calls admitted through any caller of the same store.
    pub(crate) fn store(context: &DispatchContext) -> Result<BridgeStore> {
        static STORES: std::sync::OnceLock<Mutex<BTreeMap<std::path::PathBuf, BridgeStore>>> =
            std::sync::OnceLock::new();
        let directory = context.state_dir.join("bridge");
        let mut stores = STORES
            .get_or_init(Default::default)
            .lock()
            .map_err(|_| Error::refused(Outcome::Failed, "bridge stores"))?;
        if let Some(store) = stores.get(&directory) {
            return Ok(store.clone());
        }
        rtk_ipc::ensure_secure_socket_dir(&directory)?;
        let pool = Arc::new(
            rtk_crypto::ComputePool::new(
                1.try_into()
                    .map_err(|_| Error::malformed("bridge worker"))?,
                16.try_into()
                    .map_err(|_| Error::malformed("bridge queue"))?,
            )
            .map_err(domain)?,
        );
        let store = BridgeStore::new(
            rtk_store::EndpointStore::open(directory.join("bridge.db")).map_err(domain)?,
            pool,
        );
        stores.insert(directory, store.clone());
        Ok(store)
    }

    fn platform(platform: &str) -> Result<Platform> {
        serde_json::from_value(Value::String(platform.into()))
            .map_err(|_| Error::malformed("bridge platform"))
    }
    fn view(
        space: SpaceId,
        attachment: rtk_sdk::BridgeAttachment,
        state: BridgeState,
    ) -> Result<BridgeView> {
        Ok(BridgeView {
            registration: attachment.registration,
            space,
            principal: attachment.bridge,
            platform: platform(&attachment.platform)?,
            mode: attachment.mode,
            operator: attachment.operator,
            infrastructure: attachment.infrastructure,
            state,
            held: None,
            withdrawn: None,
        })
    }
    /// The consent candidate a visible attachment is to the authors of its space.
    pub(crate) fn candidate(view: &BridgeView) -> rtk_sdk::BridgeCandidate {
        let platform = super::super::notify::enabled::platform(view.platform);
        rtk_sdk::BridgeCandidate::new(
            view.registration,
            platform.name().to_owned(),
            &view.operator,
        )
    }
    /// Every live attachment this endpoint can see, optionally in one space.
    pub(crate) async fn visible(
        runtime: &EndpointRuntime,
        only: Option<SpaceId>,
    ) -> Result<Vec<BridgeView>> {
        let client = runtime.sequencer().await?;
        let endpoint = runtime.endpoint();
        let spaces = match only {
            Some(space) => vec![space],
            None => endpoint.spaces().await.map_err(domain)?,
        };
        let mut views = Vec::new();
        for space in spaces {
            if endpoint.space_info(space).await.map_err(domain)?.state
                != rtk_sdk::SpaceState::Active
            {
                continue;
            }
            for attachment in principal::attachments(endpoint, &client, space)
                .await
                .map_err(domain)?
            {
                let heard = endpoint
                    .heard_bridge_this_stay(space, attachment.bridge)
                    .await;
                let state = if heard.map_err(domain)? {
                    BridgeState::Joined
                } else {
                    BridgeState::Admitting
                };
                views.push(view(space, attachment, state)?);
            }
        }
        Ok(views)
    }

    pub(super) async fn diagnostic(
        context: &DispatchContext,
        id: RegistrationId,
    ) -> Result<(BridgeView, bool)> {
        let runtime = context.endpoint()?;
        if let Some(view) = listed(context, &runtime, None)
            .await?
            .into_iter()
            .find(|view| view.registration == id && view.withdrawn.is_none())
        {
            return Ok((view, false));
        }
        let record = records(context)
            .await?
            .into_iter()
            .find(|record| record.owner == runtime.principal() && record.id() == id)
            .filter(|record| record.removed)
            .ok_or_else(|| Error::refused(Outcome::NotFound, "bridge attachment"))?;
        Ok((record.view(context, runtime.endpoint(), false).await?, true))
    }

    pub(super) async fn preflight(
        context: &DispatchContext,
        input: &rtk_api::dto::BridgeAttachRequest,
    ) -> Result<Preview> {
        let platform = super::super::notify::enabled::platform(input.platform);
        if !super::super::notify::bridge_milestone_present(platform) {
            return Err(Error::refused(
                Outcome::CapabilityAbsent,
                "bridge milestone not present in this build (PRD §25 E3)",
            ));
        }
        let runtime = context.endpoint()?;
        let endpoint = runtime.endpoint();
        let mode = mode(&runtime, input).await?;
        let identity = endpoint.identity().await.map_err(domain)?;
        let held = match input.approval {
            // The plan the approval was asked for, which the space's approvers decide.
            Some(proposal) => plan_for(context, proposal).await?,
            None => None,
        };
        let registration = held.as_ref().map(|plan| plan.registration);
        let plan = held.unwrap_or_else(|| {
            planned(
                RegistrationId::from_bytes([0; 16]),
                (input, mode),
                platform,
                &identity,
            )
        });
        let direct = !matches!(
            endpoint.space_info(input.space).await.map_err(domain)?.kind,
            rtk_sdk::SpaceKind::Group
        );
        let candidate = rtk_sdk::BridgeCandidate::new(
            plan.registration,
            platform.name().into(),
            &input.operator,
        );
        let own_consent = endpoint
            .preview_bridge_consent(input.space, candidate, registration.is_some())
            .await
            .map_err(domain)?;
        Ok(Preview {
            registration,
            mode,
            own_consent,
            authorization: rtk_delivery::BridgeAuthorization {
                attachment: if input.approval.is_some() && registration.is_none() {
                    Err(Outcome::NotFound)
                } else if !matches_plan(&plan, (input, mode), platform) {
                    Err(Outcome::PolicyDenied)
                } else {
                    attach::check(endpoint, &plan, None)
                        .await
                        .map_err(|error| error.0)
                },
                // The space's own approval, judged as the commit point would judge it.
                approval: match input.approval {
                    Some(_) => attach::approval(endpoint, &plan)
                        .await
                        .map(drop)
                        .map_err(|error| error.0),
                    None => Err(Outcome::CeremonyRequired),
                },
                // Without an operator it is declared as the host's (PRD §17.6), as the mirror reads it.
                operator_declared: true,
                direct_space: direct,
                secret: false,
                per_principal_burn: false,
                consent: Ok(()),
                burn: Ok(()),
                authority: Ok(()),
                network: Ok(()),
                relay_header_protection: true,
            },
        })
    }

    /// The mode a request asks for, or the one it gets where it names none: relay-sealed for mail to
    /// somebody whose OpenPGP or S/MIME key is bound, and mirror for everything else (PRD §17.6). A
    /// binding that cannot be read now is not taken for none: their mail would go out in the clear.
    async fn mode(
        runtime: &EndpointRuntime,
        input: &rtk_api::dto::BridgeAttachRequest,
    ) -> Result<rtk_proto::BridgeMode> {
        use rtk_proto::BridgeMode;
        if let Some(mode) = input.mode {
            return Ok(mode);
        }
        if input.platform != rtk_api::dto::Platform::Email {
            return Ok(BridgeMode::Mirror);
        }
        if input.relay_certificate.is_some() {
            return Ok(BridgeMode::RelaySealed);
        }
        let kt = runtime.kt_reader().await.ok();
        let bound = runtime
            .endpoint()
            .mail_encryption_binding(runtime.principal(), kt.as_ref())
            .await;
        match bound {
            Ok(_) => Err(Error::refused(
                Outcome::PolicyDenied,
                "your key for mail is bound, so what reaches you by mail is encrypted to it: give its certificate as `relay_certificate`. To have mail providers read everything instead, say `\"mode\": \"mirror\"`",
            )),
            Err(error) if rtk_types::HasOutcome::outcome(&error) == Outcome::NotFound => {
                Ok(BridgeMode::Mirror)
            }
            Err(error) => Err(Error::refused(
                rtk_types::HasOutcome::outcome(&error),
                "whether you have a bound key for mail cannot be read now. Say which `mode` you want",
            )),
        }
    }

    fn matches_plan(
        held: &AttachPlan,
        (input, mode): (&rtk_api::dto::BridgeAttachRequest, rtk_proto::BridgeMode),
        platform: rtk_bridges::Platform,
    ) -> bool {
        held.space == input.space
            && held.bridge == input.principal
            && held.platform == platform
            && held.mode == mode
            && held.operator == input.operator
            && held.infrastructure == input.infrastructure
            && held.stance == input.stance
    }

    /// The attachment a request asks for, with the platform's own reach and lifetime.
    fn planned(
        registration: RegistrationId,
        (input, mode): (&rtk_api::dto::BridgeAttachRequest, rtk_proto::BridgeMode),
        platform: rtk_bridges::Platform,
        identity: &rtk_sdk::Identity,
    ) -> AttachPlan {
        AttachPlan {
            registration,
            space: input.space,
            bridge: input.principal,
            platform,
            mode,
            operator: input.operator.clone(),
            infrastructure: input.infrastructure.clone(),
            stance: input.stance,
            reach_bound: attach::DEFAULT_REACH,
            expires: rtk_env::SystemClock
                .now()
                .saturating_add(rtk_types::DurationMs::from_days(30))
                .min(identity.credential.statement.expiry),
            relay_certificate: input.relay_certificate.clone(),
        }
    }

    /// The attachment awaiting the approvers' decision under `proposal`: it is the plan the
    /// approval was asked for, kept until the attachment is made.
    async fn plan_for(
        context: &DispatchContext,
        proposal: rtk_types::ProposalId,
    ) -> Result<Option<AttachPlan>> {
        attach::kept(&store(context)?, proposal)
            .await
            .map_err(domain)
    }

    /// Attachments change one at a time: two calls must not both consume one approval, and the
    /// worker that admits and announces them rewrites the same index. Whoever waits for a detached
    /// bridge to leave holds it no more: the next detach has to reach the journal meanwhile.
    pub(crate) static CHANGES: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    pub(super) async fn dispatch(
        operation: OperationId,
        request: Request,
        context: Arc<DispatchContext>,
    ) -> Result<Value> {
        let changes = CHANGES.lock().await;
        let runtime = context.endpoint()?;
        match request {
            Request::BridgeAttach(input) => attach(operation, input, &context, &runtime).await,
            Request::BridgeDetach(input) => {
                detach(operation, input.registration, &context, &runtime, changes).await
            }
            Request::BridgeList(page) => list(operation, page, &context, &runtime).await,
            Request::BridgeUnlink(input) => unlink(operation, input, &runtime).await,
            Request::BridgeLink(input) => link(operation, input, &runtime).await,
            Request::BridgeProposals(page) => proposals(operation, page, &context, &runtime).await,
            Request::BridgeConfirm(input) => confirm(operation, input, &context, &runtime).await,
            _ => Err(Error::malformed("bridge operation mismatch")),
        }
    }

    async fn attach(
        operation: OperationId,
        input: rtk_api::dto::BridgeAttachRequest,
        context: &DispatchContext,
        runtime: &EndpointRuntime,
    ) -> Result<Value> {
        let platform = super::super::notify::enabled::platform(input.platform);
        // PRD §25 E3: a platform's ingest/mirror stays unavailable until its notify-egress
        // milestone and its own conformance evidence are recorded.
        if !super::super::notify::bridge_milestone_present(platform) {
            return crate::api::reported(
                operation,
                Outcome::CapabilityAbsent,
                None,
                Some("bridge milestone not present in this build (PRD §25 E3)"),
            );
        }
        let mode = mode(runtime, &input).await?;
        if mode == rtk_proto::BridgeMode::Notify {
            // Notify is the recipient's own registration, never an attachment.
            return Err(Error::refused(
                Outcome::PolicyDenied,
                "notify is not a bridge attachment",
            ));
        }
        if mode == rtk_proto::BridgeMode::RelaySealed
            && !rtk_bridges::registration::relay_sealed_built(platform)
        {
            // Only mail has a key binding to seal to (PRD §4.11, §17.6). Matrix's encrypted
            // variant waits for its review (§22.3, §25 E3).
            return crate::api::reported(
                operation,
                Outcome::CapabilityAbsent,
                None,
                Some(if platform == rtk_bridges::Platform::Matrix {
                    rtk_custodian::adapter::platform::MATRIX_REVIEW_REQUIRED
                } else {
                    "this platform has no relay-sealed bridge in this build (PRD §22.3, §25 E3)"
                }),
            );
        }
        let me = runtime.principal();
        let endpoint = runtime.endpoint();
        let store = store(context)?.for_endpoint(endpoint);
        let now = rtk_env::SystemClock.now();
        let identity = endpoint.identity().await.map_err(domain)?;
        let unaware = endpoint
            .members_without_platform(input.space, platform.name())
            .await
            .map_err(domain)?;
        if !unaware.is_empty() {
            let names: Vec<_> = unaware.iter().map(ToString::to_string).collect();
            return crate::api::reported(
                operation,
                Outcome::UnsupportedForRecipient,
                None,
                Some(&format!(
                    "These members run a version that does not know this platform, and the space would stop for them: {}. Have them update first, or take them out.",
                    names.join(", ")
                )),
            );
        }
        // One's own approval of what one attaches never counts, nor an agent's (PRD §17.6).
        let approvable = endpoint
            .people_can_approve(input.space, vec![me, input.principal])
            .await
            .map_err(domain)?;
        let unapprovable = || {
            crate::api::reported(
                operation,
                Outcome::PolicyDenied,
                None,
                Some(super::NO_PERSON_APPROVES),
            )
        };
        let Some(proposal) = input.approval else {
            if !approvable {
                return unapprovable();
            }
            // The approval is the space's (PRD §6.9): a standing-scope approval that names the
            // platform and states what it keeps, decided in a ceremony on an enrolled device
            // before anything is attached. This asks for it.
            let mut registration = [0u8; 16];
            rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut registration);
            let plan = planned(
                RegistrationId::from_bytes(registration),
                (&input, mode),
                platform,
                &identity,
            );
            // No ceremony is offered for an attachment the guards would refuse.
            attach::check(endpoint, &plan, runtime.kt_reader().await.ok().as_ref())
                .await
                .map_err(domain)?;
            let attachment = plan.attachment(me, endpoint.device()).map_err(domain)?;
            let request = endpoint
                .bridge_attach_request(plan.space, &attachment)
                .await
                .map_err(domain)?;
            // The space's other approvers see the ask; this endpoint's own human decides first.
            let client = runtime.sequencer().await?;
            let ask = endpoint
                .request_approval(request.clone())
                .await
                .map_err(domain)?;
            client
                .wait_accepted(ask, Duration::from_secs(30))
                .await
                .map_err(domain)?;
            let proposal = match endpoint
                .approve(
                    request,
                    rtk_proto::ApprovalDecision::Approve,
                    now.saturating_add(rtk_types::DurationMs::from_mins(10)),
                )
                .await
            {
                Err(rtk_sdk::SdkError::CeremonyRequired(proposal)) => proposal,
                Err(error) => return Err(domain(error)),
                // The registry makes this a human decision, so nothing else can come back.
                Ok(_) => {
                    return Err(Error::refused(
                        Outcome::PolicyDenied,
                        "an attachment is approved in a ceremony",
                    ));
                }
            };
            attach::keep(&store, proposal, &plan)
                .await
                .map_err(domain)?;
            let mut words = match mode {
                rtk_proto::BridgeMode::RelaySealed => format!(
                    "{} Visible to mail providers: {}.",
                    rtk_sdk::RELAY_LABEL,
                    rtk_sdk::UNPROTECTED_FIELDS
                ),
                _ => rtk_sdk::MIRROR_APPROVAL.to_owned(),
            };
            words.push_str(" The space's approvers are asked: each finds it in `rtk approval list` and decides it on a device of their own. Then repeat this request with `approval` set to this proposal.");
            if by_itself(endpoint, plan.space, plan.bridge)
                .await
                .map_err(domain)?
            {
                words.push_str(" The agent is a member of the space already, so it stays one when this attachment ends: take it out then with `rtk space remove` if it should go.");
            }
            return crate::api::reported(
                operation,
                Outcome::CeremonyRequired,
                Some(proposal),
                Some(&words),
            );
        };
        let Some(held) = plan_for(context, proposal).await? else {
            return Err(Error::refused(Outcome::NotFound, "attachment approval"));
        };
        if !matches_plan(&held, (&input, mode), platform) {
            return Err(Error::refused(
                Outcome::PolicyDenied,
                "the request is not the one approved",
            ));
        }
        let client = runtime.sequencer().await?;
        let registration = match attach::begin(
            endpoint,
            &client,
            store.clone(),
            &super::super::notify::milestones()?,
            &held,
            runtime.kt_reader().await.ok().as_ref(),
            now,
        )
        .await
        {
            Ok(registration) => registration,
            // To repeat this would not help before somebody else may approve.
            Err(rtk_bridges::Error(
                Outcome::CeremonyRequired | Outcome::SeparationRequired | Outcome::PolicyDenied,
            )) if !approvable => return unapprovable(),
            // The space's approvers have not all decided, or not on a separated channel: the
            // same proposal stays open for them.
            Err(error)
                if matches!(
                    error.0,
                    Outcome::CeremonyRequired | Outcome::SeparationRequired
                ) =>
            {
                return crate::api::reported(
                    operation,
                    error.0,
                    Some(proposal),
                    Some(
                        "the space's approvers have not all decided yet: each finds it in `rtk approval list`. Repeat this then.",
                    ),
                );
            }
            Err(error) => return Err(domain(error)),
        };
        // From here on the worker brings the attachment as far as it gets, also when this daemon stops.
        // The approval is spent by the attachment it was asked for, and a request repeated until then
        // finds that attachment made.
        let attachment = held.attachment(me, endpoint.device()).map_err(domain)?;
        let mut records = records(context).await?;
        if !records
            .iter()
            .any(|record| record.id() == held.registration)
        {
            records.push(Record {
                owner: me,
                space: held.space,
                attachment,
                removed: false,
                withdrawn: None,
                admitted: false,
                announced: false,
                announcing: None,
                ending: None,
                stood: false,
            });
            save(context, &records).await?;
        }
        let kt = runtime.kt_reader().await.ok();
        match attach::invite(endpoint, &client, kt.as_ref(), &registration).await {
            Err(error) if rtk_bridges::bridge::transient(&error.0) => {
                note!(
                    Warn,
                    Step::Bridge,
                    "a bridge is not invited yet; the worker tries again",
                    space = held.space,
                    registration = held.registration,
                    outcome = error.0
                );
            }
            invited => invited.map_err(domain)?,
        }
        attach::forget(&store, proposal).await.map_err(domain)?;
        context
            .changes
            .send_modify(|value| *value = value.wrapping_add(1));
        let made = records
            .into_iter()
            .find(|record| record.id() == held.registration)
            .ok_or_else(|| Error::refused(Outcome::NotFound, "bridge attachment"))?;
        let stands = stands(endpoint, &made).await.map_err(domain)?;
        crate::api::completed(operation, made.view(context, endpoint, stands).await?)
    }

    /// Whether `agent` is in `space` as far as this device knows for no attachment, so that the end of
    /// one does not take it out.
    async fn by_itself(
        endpoint: &rtk_sdk::Endpoint,
        space: SpaceId,
        agent: PrincipalId,
    ) -> rtk_sdk::Result<bool> {
        let info = endpoint.space_info(space).await?;
        let held = endpoint.bridge_attachments(space).await?;
        Ok(info.members.contains(&agent)
            && held.iter().all(|row| row.attachment.bridge != agent)
            && !endpoint.is_departing(space, agent).await?)
    }

    async fn detach(
        operation: OperationId,
        id: RegistrationId,
        context: &DispatchContext,
        runtime: &EndpointRuntime,
        changes: tokio::sync::MutexGuard<'static, ()>,
    ) -> Result<Value> {
        let mut records = records(context).await?;
        let client = runtime.sequencer().await?;
        let Some(record) = records
            .iter_mut()
            .find(|record| record.id() == id && record.owner == runtime.principal())
        else {
            return detach_as_administrator(operation, id, context, runtime, &client, changes)
                .await;
        };
        let (space, bridge) = (record.space, record.attachment.bridge);
        let registration = Registration::open(store(context)?, id)
            .await
            .map_err(domain)?;
        // Journal-first: once this returns the authority journal records the removal and the
        // bridge applies it before its next post (PRD §19).
        let head = attach::detach(runtime.endpoint(), &client, &registration)
            .await
            .map_err(domain)?;
        record.removed = true;
        record.withdrawn = None;
        save(context, &records).await?;
        // The space is told that the bridge speaks for the platform no more, and so has to leave.
        // Should this fail or the daemon stop here, the worker says it.
        if let Some(record) = records.iter_mut().find(|record| record.id() == id) {
            match end_in_space(runtime.endpoint(), record).await {
                Ok(true) => {
                    client.flush();
                    save(context, &records).await?;
                }
                Ok(false) => {}
                Err(error) => {
                    note!(
                        Warn,
                        Step::Bridge,
                        "the end of a bridge attachment is not said yet; the worker says it",
                        space,
                        outcome = rtk_types::HasOutcome::outcome(&error)
                    );
                }
            }
        }
        let before = attach::found_inside(&registration).await.map_err(domain)?;
        drop(changes);
        let still_member = take_out(runtime.endpoint(), &client, space, bridge, before).await;
        context
            .changes
            .send_modify(|value| *value = value.wrapping_add(1));
        crate::api::completed(
            operation,
            BridgeDetached {
                generation: head.generation,
                seq: rtk_types::Seq(head.position),
                still_member,
            },
        )
    }

    /// Detach what another member attached. The journal decides whether this principal may; the
    /// space is told by this daemon, and by the attacher's own should that fail.
    async fn detach_as_administrator(
        operation: OperationId,
        id: RegistrationId,
        context: &DispatchContext,
        runtime: &EndpointRuntime,
        client: &rtk_sdk::BrokerClient,
        changes: tokio::sync::MutexGuard<'static, ()>,
    ) -> Result<Value> {
        let endpoint = runtime.endpoint();
        let mut found = None;
        for space in endpoint.spaces().await.map_err(domain)? {
            let held = endpoint.bridge_attachments(space).await.map_err(domain)?;
            if let Some(row) = held.iter().find(|row| row.attachment.registration == id) {
                found = Some((space, row.attachment.bridge));
                break;
            }
        }
        let (space, bridge) =
            found.ok_or_else(|| Error::refused(Outcome::NotFound, "bridge attachment"))?;
        let head = attach::detach_as_administrator(endpoint, client, space, id)
            .await
            .map_err(domain)?;
        endpoint
            .announce_detached(space, id)
            .await
            .map_err(domain)?;
        client.flush();
        drop(changes);
        let still_member = take_out(endpoint, client, space, bridge, false).await;
        context
            .changes
            .send_modify(|value| *value = value.wrapping_add(1));
        crate::api::completed(
            operation,
            BridgeDetached {
                generation: head.generation,
                seq: rtk_types::Seq(head.position),
                still_member,
            },
        )
    }

    /// Remove the devices of `bridge` that are in `space` for an attachment that ended, where this
    /// principal administers it. Returns whether there were any.
    pub(crate) async fn remove_ended(
        endpoint: &rtk_sdk::Endpoint,
        client: &rtk_sdk::BrokerClient,
        space: SpaceId,
        bridge: PrincipalId,
    ) -> rtk_sdk::Result<bool> {
        let ended = endpoint.departures(space).await?;
        let ended = ended.iter().filter(|departure| {
            departure.principal == bridge
                && departure.reason == rtk_sdk::DepartureReason::AttachmentEnded
        });
        let mut any = false;
        for departure in ended {
            if let Some(commit) = endpoint
                .queue_bridge_removal(space, departure.device)
                .await?
            {
                any = true;
                endpoint.commit_native_change(client, commit).await?;
            }
        }
        Ok(any)
    }
    /// Take `bridge`, whose attachment to `space` was just ended, out of the space, as far as that
    /// goes within [`TAKING_OUT`]: it asks to leave by itself, and this device removes it where it
    /// may. Returns what is true of it if it is still a member. `before` says that it was one
    /// before this attachment. The attachment is over either way.
    async fn take_out(
        endpoint: &rtk_sdk::Endpoint,
        client: &rtk_sdk::BrokerClient,
        space: SpaceId,
        bridge: PrincipalId,
        before: bool,
    ) -> Option<String> {
        let words = match taken_out(endpoint, client, space, bridge, before).await {
            Ok(Out::Yes) => return None,
            Ok(Out::Attached) => {
                "The bridge is still a member and can read the space, because it is attached there a second time, or because the space has not yet taken note that this attachment ended. `rtk bridge list` shows which.".to_owned()
            }
            Ok(Out::Waits) => {
                format!("The bridge carries nothing any more, but it is still a member and can read the space. It should leave once its service is online or a space administrator processes the departure. If it does not, any administrator takes it out with `rtk space remove {space} {bridge}`.")
            }
            Ok(Out::Stays) => {
                format!("The bridge carries nothing any more. It was a member before this attachment, so it stays a member and can read the space. If it should go, any administrator takes it out with `rtk space remove {space} {bridge}`.")
            }
            Ok(Out::Unknown) => {
                format!("The bridge carries nothing any more, but it is still a member and can read the space. This device does not know whether this attachment let it in. If it did, the bridge should leave once its service is online. If it does not leave and should go, any administrator takes it out with `rtk space remove {space} {bridge}`.")
            }
            Err(error) => {
                note!(Warn, Step::Bridge, "whether a detached bridge is out is not known", space, bridge, outcome = rtk_types::HasOutcome::outcome(&error));
                "The bridge carries nothing any more. This device cannot tell whether it is still a member that can read the space: `rtk space get` lists who has to leave.".to_owned()
            }
        };
        Some(words)
    }
    /// Whether a bridge is out of a space.
    enum Out {
        Yes,
        /// An attachment still stands for it.
        Attached,
        Waits,
        /// It was in the space before this attachment, and none that ended is known to have let it in.
        Stays,
        /// This device does not know that the attachment let it in: it was a member before, or came
        /// in without a recorded binding. It was given time to leave by itself.
        Unknown,
    }
    async fn taken_out(
        endpoint: &rtk_sdk::Endpoint,
        client: &rtk_sdk::BrokerClient,
        space: SpaceId,
        bridge: PrincipalId,
        before: bool,
    ) -> rtk_sdk::Result<Out> {
        let deadline = tokio::time::Instant::now() + TAKING_OUT;
        let (mut may_remove, mut known) = (true, true);
        loop {
            let info = endpoint.space_info(space).await?;
            if !info.members.contains(&bridge) {
                return Ok(Out::Yes);
            }
            let held = endpoint.bridge_attachments(space).await?;
            let stands = held.iter().any(|row| row.attachment.bridge == bridge);
            if !stands && may_remove {
                let removal = remove_ended(endpoint, client, space, bridge);
                match tokio::time::timeout_at(deadline, removal).await {
                    Ok(Ok(true)) => continue,
                    Ok(Ok(false)) if before => return Ok(Out::Stays),
                    Ok(Ok(false)) => known = false,
                    Ok(Err(error)) => {
                        known = true;
                        may_remove =
                            rtk_types::HasOutcome::outcome(&error) != Outcome::PolicyDenied;
                    }
                    Err(_) => {}
                }
            }
            if tokio::time::Instant::now() >= deadline {
                return Ok(match (stands, known) {
                    (true, _) => Out::Attached,
                    (false, true) => Out::Waits,
                    (false, false) => Out::Unknown,
                });
            }
            tokio::time::sleep(POLL).await;
        }
    }

    async fn list(
        operation: OperationId,
        page: PageRequest,
        context: &DispatchContext,
        runtime: &EndpointRuntime,
    ) -> Result<Value> {
        super::super::thread::offset(&page)?;
        let items = listed(context, runtime, page.space).await?;
        crate::api::completed(operation, super::super::thread::page(items, &page)?)
    }
    /// What stands in the spaces of this principal, and of what they attached themselves also what
    /// does not stand yet, or did not last, with the reason.
    async fn listed(
        context: &DispatchContext,
        runtime: &EndpointRuntime,
        only: Option<SpaceId>,
    ) -> Result<Vec<BridgeView>> {
        let mut items = visible(runtime, only).await?;
        for record in records(context).await? {
            if record.owner != runtime.principal()
                || only.is_some_and(|space| record.space != space)
            {
                continue;
            }
            let id = record.id();
            let shown = items.iter().position(|view| view.registration == id);
            let begins = !record.removed && !record.announced;
            if shown.is_none() && record.withdrawn.is_none() && !begins {
                continue;
            }
            let own = record
                .view(context, runtime.endpoint(), shown.is_some())
                .await?;
            match shown {
                Some(at) => items[at] = own,
                None => items.push(own),
            }
        }
        for item in &mut items {
            if item.platform == Platform::Matrix
                && item.mode == rtk_proto::BridgeMode::RelaySealed
                && item.state == BridgeState::Joined
            {
                let records = rtk_bridges::dialogue::read_all(
                    runtime.endpoint(),
                    item.space,
                    rtk_types::Seq(0),
                )
                .await
                .map_err(domain)?;
                let held =
                    records
                        .into_iter()
                        .rev()
                        .find_map(|(record, dialogue)| match dialogue {
                            Some(rtk_bridges::dialogue::Dialogue::MatrixHold {
                                registration,
                                held,
                            }) if registration == item.registration
                                && record.sender == item.principal =>
                            {
                                Some(held)
                            }
                            _ => None,
                        });
                if held == Some(true) {
                    item.held = Some("Posts are waiting because a Matrix room member or device is missing a verified key or its key changed. Ask the bridge operator to verify device fingerprints independently and update the pins, or remove the unverified device or member. The bridge retries automatically.".into());
                }
            }
        }
        Ok(items)
    }

    /// The attachment `registration` names, among those this endpoint can see.
    async fn find(runtime: &EndpointRuntime, registration: RegistrationId) -> Result<BridgeView> {
        visible(runtime, None)
            .await?
            .into_iter()
            .find(|view| view.registration == registration)
            .ok_or_else(|| Error::refused(Outcome::NotFound, "bridge attachment"))
    }

    fn account(view: &BridgeView, text: &str) -> Result<Account> {
        // The user is the last part: a forge's workspace is itself `owner/repository`.
        // A Matrix user ID begins with `@` and may itself have a `/` in it.
        let split = match view.platform {
            Platform::Matrix => text.find("/@").map(|at| (&text[..at], &text[at + 1..])),
            _ => text.rsplit_once('/'),
        };
        let (workspace, user) =
            split.ok_or_else(|| Error::malformed("platform account (workspace/user)"))?;
        Ok(Account {
            platform: super::super::notify::enabled::platform(view.platform),
            workspace: workspace.into(),
            user: user.into(),
        })
    }

    async fn unlink(
        operation: OperationId,
        input: rtk_api::dto::BridgeUnlinkRequest,
        runtime: &EndpointRuntime,
    ) -> Result<Value> {
        let attachment = find(runtime, input.registration).await?;
        let account = account(&attachment, &input.platform_account)?;
        let endpoint = runtime.endpoint();
        let client = runtime.sequencer().await?;
        let sent = principal::unlink(
            endpoint,
            &client,
            attachment.space,
            input.registration,
            account,
            input.principal,
        )
        .await
        .map_err(domain)?;
        let answer = wait(|| async {
            principal::link_result(endpoint, attachment.space, attachment.principal, sent)
                .await
                .map_err(domain)
        })
        .await?;
        match answer {
            Some(None) => crate::api::completed(operation, rtk_api::dto::Empty {}),
            Some(Some(outcome)) => crate::api::reported(
                operation,
                outcome,
                None,
                Some("the bridge refused to end that account link"),
            ),
            None => crate::api::reported(
                operation,
                Outcome::TargetUnavailable,
                None,
                Some("the bridge has not answered the unlink request yet"),
            ),
        }
    }

    async fn link(
        operation: OperationId,
        input: rtk_api::dto::BridgeLinkRequest,
        runtime: &EndpointRuntime,
    ) -> Result<Value> {
        // A link binds the platform account to the caller's own principal, never another's.
        if input.principal != runtime.principal() {
            return Err(Error::refused(
                Outcome::PolicyDenied,
                "a link binds the caller's own principal",
            ));
        }
        let attachment = find(runtime, input.registration).await?;
        let account = account(&attachment, &input.platform_account)?;
        if !account.platform.reaches_accounts() {
            return crate::api::reported(
                operation,
                Outcome::CapabilityAbsent,
                None,
                Some(
                    "this platform cannot carry a link code to one account in private (PRD §17.6)",
                ),
            );
        }
        let endpoint = runtime.endpoint();
        let client = runtime.sequencer().await?;
        let (space, bridge) = (attachment.space, attachment.principal);
        match (input.proposal, input.code, input.confirmation) {
            (None, None, None) => {
                // No code goes to the account for a link nobody could confirm.
                if let Some(refusal) = needs_device(operation, runtime).await? {
                    return Ok(refusal);
                }
                let request = principal::request_link(
                    endpoint,
                    &client,
                    space,
                    attachment.registration,
                    account,
                )
                .await
                .map_err(domain)?;
                let proposal = wait(|| async {
                    principal::challenge_answer(endpoint, space, bridge, request)
                        .await
                        .map_err(domain)
                })
                .await?;
                match proposal {
                    Some(Ok(proposal)) => {
                        crate::api::completed(operation, proposal_view(&proposal)?)
                    }
                    Some(Err(at)) => {
                        let seconds = at
                            .as_millis()
                            .saturating_sub(endpoint.now().as_millis())
                            .div_ceil(1000);
                        crate::api::reported(
                            operation,
                            Outcome::PolicyDenied,
                            None,
                            Some(&format!(
                                "Link code request limit reached (one per person and three per account in five minutes). Try again in {seconds} seconds."
                            )),
                        )
                    }
                    None => crate::api::reported(
                        operation,
                        Outcome::TargetUnavailable,
                        None,
                        Some("the bridge has not delivered the code"),
                    ),
                }
            }
            (Some(proposal), Some(code), Some(confirmation)) => {
                let confirmation = confirmation
                    .decode()
                    .map_err(|_| Error::malformed("ceremony confirmation"))?;
                let sent = principal::confirm_link(
                    endpoint,
                    &client,
                    space,
                    attachment.registration,
                    proposal,
                    code,
                    confirmation,
                )
                .await
                .map_err(domain)?;
                let verdict = wait(|| async {
                    principal::link_result(endpoint, space, bridge, sent)
                        .await
                        .map_err(domain)
                })
                .await?;
                match verdict {
                    Some(None) => {
                        let held = principal::proposal(endpoint, space, bridge, proposal)
                            .await
                            .map_err(domain)?
                            .ok_or_else(|| Error::refused(Outcome::NotFound, "link proposal"))?;
                        crate::api::completed(operation, proposal_view(&held)?)
                    }
                    Some(Some(outcome)) => crate::api::reported(
                        operation,
                        outcome.clone(),
                        Some(proposal),
                        Some(match outcome {
                            Outcome::SeparationRequired => NEEDS_DEVICE,
                            _ => "the bridge refused the confirmation",
                        }),
                    ),
                    None => crate::api::reported(
                        operation,
                        Outcome::TargetUnavailable,
                        Some(proposal),
                        Some("the bridge has not answered"),
                    ),
                }
            }
            // The two phases are all or nothing: a proposal, its code and its confirmation.
            _ => Err(Error::malformed("link confirmation")),
        }
    }

    fn proposal_view(proposal: &rtk_proto::Proposal) -> Result<ProposalView> {
        Ok(ProposalView {
            proposal: Rce::new(proposal).map_err(|_| Error::malformed("proposal"))?,
        })
    }

    /// Poll `step` until it yields or the dialogue deadline passes.
    async fn wait<T, F, Fut>(mut step: F) -> Result<Option<T>>
    where
        F: FnMut() -> Fut,
        Fut: std::future::Future<Output = Result<Option<T>>>,
    {
        let deadline = tokio::time::Instant::now() + DIALOGUE_WAIT;
        loop {
            if let Some(found) = step().await? {
                return Ok(Some(found));
            }
            if tokio::time::Instant::now() >= deadline {
                return Ok(None);
            }
            tokio::time::sleep(POLL).await;
        }
    }

    /// What is known of the copies that bridges made of `message`, which burned. The burn stands
    /// whatever is known, so a fault here only leaves it out.
    pub(crate) async fn copies(
        runtime: &EndpointRuntime,
        message: rtk_types::MessageRef,
    ) -> Vec<rtk_api::dto::BurnCopyView> {
        use rtk_api::dto::{BurnCopyState, BurnCopyView};
        use rtk_bridges::outbound::{CopyState, Delivery};
        let views = visible(runtime, Some(message.space))
            .await
            .unwrap_or_else(|error| {
                note!(
                    Warn,
                    Step::Bridge,
                    "the bridges of a burned message are not known",
                    message,
                    outcome = rtk_types::HasOutcome::outcome(&error)
                );
                Vec::new()
            });
        let mut copies = Vec::new();
        let history = runtime
            .endpoint()
            .bridges_at_send(message)
            .await
            .unwrap_or_default();
        for attachment in history {
            let live = views
                .iter()
                .any(|v| v.registration == attachment.registration);
            let Ok(view) = view(message.space, attachment, BridgeState::Ended) else {
                continue;
            };
            let platform = super::super::notify::enabled::platform(view.platform);
            let said = principal::burned_copy(
                runtime.endpoint(),
                view.principal,
                view.registration,
                message,
            )
            .await
            .ok()
            .flatten();
            let (state, statement) = match said {
                Some((at, state, files)) => (
                    match state {
                        CopyState::Requested => BurnCopyState::Requested,
                        CopyState::Trying => BurnCopyState::Unfinished,
                        CopyState::Refused => BurnCopyState::Refused,
                        CopyState::Kept | CopyState::Unconfirmed => BurnCopyState::Kept,
                    },
                    Delivery::deletion_notice(platform, at, state, files),
                ),
                None if !live => (
                    BurnCopyState::Unknown,
                    format!(
                        "The bridge to {} has ended or is unavailable. If it copied this message, it still requests deletion when it learns of the burn. The result is unknown.",
                        platform.display_name()
                    ),
                ),
                None => {
                    let mut statement = format!(
                        "if it was copied to {}, the bridge asks for its deletion there. Repeat the burn to read what became of it.",
                        platform.display_name()
                    );
                    if let Some(files) = rtk_policy::files_after_burn(platform.name()) {
                        statement.push(' ');
                        statement.push_str(files);
                    }
                    (BurnCopyState::Unknown, statement)
                }
            };
            copies.push(BurnCopyView {
                registration: view.registration,
                platform: view.platform,
                state,
                statement,
            });
        }
        copies
    }

    /// The refusal of a proposal this daemon does not hold while it cannot ask for a bridge's.
    const UNASKED: &str = "This daemon knows no such proposal, and it cannot reach the broker now to ask whether a bridge made it. Try again once it is connected.";

    /// A decision a bridge asks of this principal: the link of an account, or an operation. `None`
    /// is a definite no: while a broker that could know of one is out of reach, that is the refusal.
    pub(crate) async fn proposal(
        context: &DispatchContext,
        runtime: &EndpointRuntime,
        id: rtk_types::ProposalId,
    ) -> Result<Option<rtk_proto::Proposal>> {
        use rtk_sdk::ClientStatus::{Connecting, Disconnected};
        let found = match runtime.sequencer().await {
            Ok(_) => find_proposal(context, runtime, id).await,
            Err(_) => Ok(None),
        };
        let status = runtime.broker_status().await;
        if matches!(found, Ok(Some(_)))
            || !matches!(status, None | Some(Connecting | Disconnected(_)))
        {
            return found;
        }
        let config = crate::config::DaemonConfig::from_toml(&context.config.get()?.toml)?;
        let mut has_broker = status.is_some() || runtime.remote_broker(&config)?.is_some();
        let endpoint = runtime.endpoint();
        for space in endpoint.spaces().await.map_err(domain)? {
            if endpoint.space_info(space).await.map_err(domain)?.state
                == rtk_sdk::SpaceState::Active
                && !endpoint
                    .bridge_attachments(space)
                    .await
                    .map_err(domain)?
                    .is_empty()
            {
                // An embedded broker that is stopped leaves the bridges it served.
                has_broker = true;
            }
        }
        if has_broker {
            return Err(Error::refused(Outcome::TargetUnavailable, UNASKED));
        }
        Ok(None)
    }

    async fn find_proposal(
        context: &DispatchContext,
        runtime: &EndpointRuntime,
        id: rtk_types::ProposalId,
    ) -> Result<Option<rtk_proto::Proposal>> {
        if let Some((_, proposal, _)) = proposed(context, runtime, None)
            .await?
            .into_iter()
            .find(|(_, proposal, _)| proposal.id == id)
        {
            return Ok(Some(proposal));
        }
        for view in visible(runtime, None).await? {
            let held = principal::proposal(runtime.endpoint(), view.space, view.principal, id)
                .await
                .map_err(domain)?
                .filter(|proposal| proposal.principal == runtime.principal());
            if held.is_some() {
                return Ok(held);
            }
        }
        Ok(None)
    }

    /// Every operation a visible bridge proposed to this principal that nobody has confirmed.
    async fn proposed(
        context: &DispatchContext,
        runtime: &EndpointRuntime,
        only: Option<SpaceId>,
    ) -> Result<
        Vec<(
            BridgeView,
            rtk_proto::Proposal,
            rtk_bridges::identity::Operation,
        )>,
    > {
        let store = store(context)?;
        let mut found = Vec::new();
        for view in visible(runtime, only).await? {
            let held = principal::operation_proposals_for(
                runtime.endpoint(),
                &store,
                view.space,
                view.principal,
                Some(view.registration),
            )
            .await
            .map_err(domain)?;
            found.extend(
                held.into_iter()
                    .map(|(proposal, operation)| (view.clone(), proposal, operation)),
            );
        }
        Ok(found)
    }

    async fn proposals(
        operation: OperationId,
        page: PageRequest,
        context: &DispatchContext,
        runtime: &EndpointRuntime,
    ) -> Result<Value> {
        super::super::thread::offset(&page)?;
        let now = runtime.endpoint().now();
        let items = proposed(context, runtime, page.space)
            .await?
            .into_iter()
            .filter(|(_, proposal, _)| now < proposal.expiry)
            .map(|(view, proposal, _)| {
                Ok(BridgeProposalView {
                    id: proposal.id,
                    registration: view.registration,
                    space: view.space,
                    rendered: rtk_bridges::identity::render(&proposal).map_err(domain)?,
                    proposal: Rce::new(&proposal).map_err(|_| Error::malformed("proposal"))?,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        crate::api::completed(operation, super::super::thread::page(items, &page)?)
    }

    /// Confirm a typed operation from a platform: one this principal's own linked account sent, or
    /// one the space's policy routes to them as an approver. It runs under this principal's own
    /// authority, with the rights they hold now; the bridge's authority is never used (PRD §17.6).
    async fn confirm(
        operation: OperationId,
        input: rtk_api::dto::ConfirmRequest,
        context: &DispatchContext,
        runtime: &EndpointRuntime,
    ) -> Result<Value> {
        let endpoint = runtime.endpoint();
        let (view, proposal, asked) = proposed(context, runtime, None)
            .await?
            .into_iter()
            .find(|(_, proposal, _)| proposal.id == input.proposal)
            .ok_or_else(|| Error::refused(Outcome::NotFound, "bridge-proposed operation"))?;
        let Some(confirmation) = input.confirmation else {
            if let Some(refusal) = needs_device(operation, runtime).await? {
                return Ok(refusal);
            }
            return crate::api::reported(
                operation,
                Outcome::CeremonyRequired,
                Some(proposal.id),
                Some(
                    "give what `rtk --json proposal get` prints for this proposal to `rtkd device confirm` on your second device, and what that prints to `rtk bridge confirm --args`",
                ),
            );
        };
        let confirmation = confirmation
            .decode()
            .map_err(|_| Error::malformed("ceremony confirmation"))?;
        let info = endpoint.space_info(view.space).await.map_err(domain)?;
        // Asked for before the confirmation is spent: an operation this principal has no right to
        // is left to whoever has.
        let capability = endpoint
            .request_capability(
                view.space,
                asked.name.clone(),
                rtk_types::DurationMs::from_mins(30),
            )
            .await
            .map_err(domain)?;
        let client = runtime.sequencer().await?;
        let confirmed = match principal::confirm_operation(
            endpoint,
            &client,
            &store(context)?.for_endpoint(endpoint),
            view.space,
            view.principal,
            proposal.id,
            Some(&confirmation),
            rtk_env::SystemClock.now(),
        )
        .await
        {
            Err(rtk_bridges::Error(outcome @ Outcome::SeparationRequired)) => {
                return crate::api::reported(operation, outcome, None, Some(NEEDS_DEVICE));
            }
            confirmed => confirmed.map_err(domain)?,
        };
        let now = rtk_env::SystemClock.now();
        let (outbox, _) = confirmed
            .submit(
                endpoint,
                rtk_sdk::RequestSpec {
                    space: view.space,
                    thread: info.main_thread,
                    op: asked.name,
                    args: Vec::new(),
                    capability,
                    deadline: now.saturating_add(rtk_types::DurationMs::from_hours(1)),
                    parent: None,
                    audience: rtk_proto::Audience::ThreadSubscribers,
                    wake: rtk_types::WakeLevel::None,
                    wake_targets: Default::default(),
                },
            )
            .await
            .map_err(domain)?;
        let seq = client
            .wait_accepted(outbox, Duration::from_secs(30))
            .await
            .map_err(domain)?;
        crate::api::completed(
            operation,
            Committed {
                generation: info.policy_generation,
                seq,
            },
        )
    }
}
