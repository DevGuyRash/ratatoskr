//! Recipient-owned registration assembly (§17.6, §25 E3).
use super::*;

#[cfg(all(feature = "opaque", feature = "notify"))]
pub(crate) use enabled::saved_preferences;

/// Whether this build has `platform`, and its ingest and mirror stage its recorded evidence (PRD
/// §25 E3).
#[cfg(feature = "notify")]
pub(super) fn bridge_milestone_present(platform: rtk_bridges::Platform) -> bool {
    platform.compiled()
        && milestones()
            .is_ok_and(|records| records.has(platform, rtk_bridges::platform::Stage::IngestMirror))
}

pub(super) fn validate_destinations(input: &rtk_api::dto::NotifyAddRequest) -> Result<()> {
    if input.destinations.is_empty()
        || input.destinations.len() > 256
        || input
            .destinations
            .iter()
            .any(|destination| destination.space_alias.chars().count() > 32)
        || input
            .destinations
            .iter()
            .map(|destination| destination.space)
            .collect::<std::collections::BTreeSet<_>>()
            .len()
            != input.destinations.len()
    {
        return Err(Error::malformed("notify destinations"));
    }
    Ok(())
}

pub(super) fn notify_platform(platform: rtk_api::dto::Platform) -> Option<&'static str> {
    #[cfg(feature = "notify")]
    {
        let platform = enabled::platform(platform);
        if !platform.compiled() {
            return None;
        }
        milestones()
            .ok()?
            .has(platform, rtk_bridges::platform::Stage::NotifyEgress)
            .then_some(platform.name())
    }
    #[cfg(not(feature = "notify"))]
    {
        let _ = platform;
        None
    }
}

pub(super) async fn dispatch(
    operation: OperationId,
    request: Request,
    context: Arc<DispatchContext>,
) -> Result<Value> {
    #[cfg(not(feature = "notify"))]
    {
        let _ = (context, request);
        crate::api::reported(
            operation,
            Outcome::CapabilityAbsent,
            None,
            Some("notify feature disabled in this build (PRD §22.8)"),
        )
    }
    #[cfg(feature = "notify")]
    {
        enabled::dispatch(operation, request, context).await
    }
}

/// The caller's own contact list, whose names a notice may carry once its registration opted in to
/// `sender_alias` (PRD §17.6).
pub(super) async fn contacts(
    operation: OperationId,
    request: Request,
    context: Arc<DispatchContext>,
) -> Result<Value> {
    use rtk_api::dto::ContactView;
    let runtime = context.endpoint()?;
    let endpoint = runtime.endpoint();
    match request {
        Request::ContactSet(input) => {
            endpoint
                .set_contact_alias(input.principal, input.alias.clone())
                .await
                .map_err(domain)?;
            crate::api::completed(
                operation,
                ContactView {
                    principal: input.principal,
                    alias: input.alias,
                },
            )
        }
        Request::ContactList(page) => {
            super::thread::offset(&page)?;
            let items = endpoint
                .contact_aliases()
                .await
                .map_err(domain)?
                .into_iter()
                .map(|(principal, alias)| ContactView {
                    principal,
                    alias: Some(alias),
                })
                .collect();
            crate::api::completed(operation, super::thread::page(items, &page)?)
        }
        _ => Err(Error::malformed("contact operation mismatch")),
    }
}

pub(super) async fn diagnostic(
    context: &DispatchContext,
    id: rtk_types::RegistrationId,
) -> Result<(rtk_api::dto::NotifyView, bool)> {
    #[cfg(feature = "notify")]
    {
        enabled::diagnostic(context, id).await
    }
    #[cfg(not(feature = "notify"))]
    {
        let _ = (context, id);
        Err(Error::absent("notify feature disabled (PRD §22.8)"))
    }
}

/// What the recipient's own endpoint knows about delivery: activity held for the next notice,
/// a notice in flight, and the last refusal with its backoff. Operational state only; no
/// notice content or platform credential is part of it.
pub(super) async fn delivery(
    context: &DispatchContext,
    view: &rtk_api::dto::NotifyView,
) -> (serde_json::Value, Vec<rtk_types::Timestamp>) {
    #[cfg(feature = "notify")]
    {
        enabled::delivery(context, view).await
    }
    #[cfg(not(feature = "notify"))]
    {
        let _ = (context, view);
        (serde_json::Value::Null, Vec::new())
    }
}

#[cfg(feature = "notify")]
pub(crate) fn milestones() -> Result<rtk_bridges::platform::Milestones> {
    let records: Vec<rtk_bridges::platform::Milestone> =
        serde_json::from_str(include_str!("../../bridge-milestones.json"))
            .map_err(|_| Error::malformed("bridge milestone evidence"))?;
    let mut milestones = rtk_bridges::platform::Milestones::default();
    for record in records {
        milestones.record(record).map_err(domain)?;
    }
    Ok(milestones)
}

#[cfg(feature = "notify")]
pub(crate) mod enabled {
    use super::*;
    use rtk_api::dto::{NotifyAddRequest, NotifyView, PageRequest, Platform};
    use rtk_bridges::registration::{Config, Mode, Registration, RegistrationChecks};
    use rtk_bridges::store::BridgeStore;
    use rtk_env::Clock;
    use rtk_types::{Generation, PrincipalId, RegistrationId};
    use serde::{Deserialize, Serialize};

    #[derive(Clone, Serialize, Deserialize)]
    pub(crate) struct Record {
        pub(crate) owner: PrincipalId,
        pub(crate) view: NotifyView,
        pub(crate) removed: bool,
        /// Not every space has it yet. Kept from before the first space is told, so that whatever an
        /// interruption leaves declared can still be listed and removed (PRD §17.6, §19).
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        pub(crate) unfinished: bool,
        /// What each space is told, as long as `unfinished`.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        pub(crate) configs: Vec<Config>,
    }
    pub(crate) fn platform(platform: Platform) -> rtk_bridges::Platform {
        match platform {
            Platform::Email => rtk_bridges::Platform::Email,
            Platform::Slack => rtk_bridges::Platform::Slack,
            Platform::Github => rtk_bridges::Platform::Github,
            Platform::Discord => rtk_bridges::Platform::Discord,
            Platform::Sms => rtk_bridges::Platform::Sms,
            Platform::Teams => rtk_bridges::Platform::Teams,
            Platform::Voice => rtk_bridges::Platform::Voice,
            Platform::Matrix => rtk_bridges::Platform::Matrix,
            Platform::Telegram => rtk_bridges::Platform::Telegram,
        }
    }
    pub(crate) async fn records(state: &std::path::Path) -> Result<Vec<Record>> {
        match tokio::fs::read(state.join("notify/index.rce")).await {
            Ok(bytes) => rtk_codec::from_slice(&bytes).map_err(Error::unreadable("notify index")),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(error) => Err(error.into()),
        }
    }
    /// Local opt-ins only. Live removal and delivery status still require the sequencer.
    #[cfg(feature = "opaque")]
    pub(crate) async fn saved_preferences(
        state: &std::path::Path,
        bridge: crate::process::BridgePlatform,
        owner: PrincipalId,
        registration: RegistrationId,
    ) -> Result<crate::roles::AuthorityResponse> {
        use crate::process::BridgePlatform as B;
        let requested = match bridge {
            B::Email => Platform::Email,
            B::Slack => Platform::Slack,
            B::Github => Platform::Github,
            B::Discord => Platform::Discord,
            B::Sms => Platform::Sms,
            B::Teams => Platform::Teams,
            B::Voice => Platform::Voice,
            B::Matrix => Platform::Matrix,
            B::Telegram => Platform::Telegram,
        };
        let view = records(state)
            .await?
            .into_iter()
            .find(|record| {
                record.owner == owner
                    && !record.removed
                    && record.view.registration == registration
                    && record.view.platform == requested
            })
            .ok_or_else(|| Error::refused(Outcome::NotFound, "notify registration"))?
            .view;
        Ok(crate::roles::AuthorityResponse::NotificationPreferences {
            registration,
            mentions: view.mentions,
            replies: view.replies,
            sender_alias: view.sender_alias,
            cadence: view.cadence,
        })
    }

    pub(super) async fn delivery(
        context: &DispatchContext,
        view: &NotifyView,
    ) -> (serde_json::Value, Vec<rtk_types::Timestamp>) {
        let mut spaces = Vec::new();
        let mut delivered = Vec::new();
        for destination in &view.destinations {
            let status = async {
                let store = store(context, destination.space).ok()?;
                let registration = Registration::open(store.clone(), view.registration)
                    .await
                    .ok()?;
                let history = registration.delivered_notices().await.ok()?;
                delivered.extend_from_slice(&history);
                let retry = registration.retry().await.ok()?;
                Some(serde_json::json!({
                    "space": destination.space,
                    "delivered": history,
                    "possible_duplicates": store.possible_duplicates(view.registration).await.ok()?,
                    "pending": registration.pending().await.ok()?.len(),
                    "in_flight": registration.flight().await.ok()?.is_some(),
                    "failures": retry.failures,
                    "last_refusal": retry.last.map(|outcome| outcome.to_string()),
                    "retry_after": retry.until,
                }))
            }
            .await;
            spaces.push(status.unwrap_or(serde_json::Value::Null));
        }
        delivered.sort_unstable();
        (serde_json::Value::Array(spaces), delivered)
    }
    pub(super) async fn diagnostic(
        context: &DispatchContext,
        id: RegistrationId,
    ) -> Result<(NotifyView, bool)> {
        let runtime = context.endpoint()?;
        let record = records(&context.state_dir)
            .await?
            .into_iter()
            .find(|record| record.owner == runtime.principal() && record.view.registration == id)
            .ok_or_else(|| Error::refused(Outcome::NotFound, "notify registration"))?;
        let removed = is_removed(&runtime, &record).await?;
        Ok((record.view, removed))
    }

    async fn removed_in_space(
        client: &rtk_sdk::BrokerClient,
        space: rtk_types::SpaceId,
        registration: RegistrationId,
    ) -> Result<bool> {
        let status: rtk_broker::wire::NotifyStatus = client
            .request(
                &rtk_broker::wire::NotifyGet {
                    space,
                    registration,
                },
                std::time::Duration::from_secs(30),
            )
            .await
            .map_err(domain)?;
        Ok(status.removed)
    }

    async fn is_removed(runtime: &EndpointRuntime, record: &Record) -> Result<bool> {
        if record.removed {
            return Ok(true);
        }
        for destination in &record.view.destinations {
            let client = runtime.sequencer_for(destination.space).await?;
            if removed_in_space(&client, destination.space, record.view.registration).await? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    // Inventory IDs describe the disclosure, not a particular delivery schedule.
    async fn still_declared(
        records: &[Record],
        registration: &Registration,
        store: &BridgeStore,
        client: &rtk_sdk::BrokerClient,
        now: rtk_types::Timestamp,
    ) -> Result<bool> {
        let config = registration.config();
        let id = registration.destination().map_err(domain)?.id;
        for other in records.iter().filter(|entry| {
            !entry.removed
                && entry.owner == config.registrant
                && entry.view.registration != config.id
                && entry
                    .view
                    .destinations
                    .iter()
                    .any(|d| d.space == config.space)
        }) {
            let candidate = Registration::open(store.clone(), other.view.registration)
                .await
                .map_err(domain)?;
            if candidate.config().device == config.device
                && candidate.config().expires > now
                && candidate.destination().map_err(domain)?.id == id
                && !removed_in_space(client, config.space, other.view.registration).await?
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    async fn save(context: &DispatchContext, records: &[Record]) -> Result<()> {
        let directory = context.state_dir.join("notify");
        rtk_ipc::ensure_secure_socket_dir(&directory)?;
        let bytes = rtk_codec::to_vec(records).map_err(|_| Error::malformed("notify index"))?;
        use tokio::io::AsyncWriteExt;
        let temporary = directory.join("index.partial");
        let mut options = tokio::fs::OpenOptions::new();
        options.create(true).truncate(true).write(true);
        #[cfg(unix)]
        options.mode(0o600);
        let mut file = options.open(&temporary).await?;
        file.write_all(&bytes).await?;
        file.sync_all().await?;
        tokio::fs::rename(temporary, directory.join("index.rce")).await?;
        Ok(())
    }
    pub(crate) fn store(
        context: &DispatchContext,
        space: rtk_types::SpaceId,
    ) -> Result<BridgeStore> {
        let directory = context.state_dir.join("notify");
        rtk_ipc::ensure_secure_socket_dir(&directory)?;
        let pool = Arc::new(
            rtk_crypto::ComputePool::new(
                1.try_into()
                    .map_err(|_| Error::malformed("notify worker"))?,
                16.try_into()
                    .map_err(|_| Error::malformed("notify queue"))?,
            )
            .map_err(domain)?,
        );
        Ok(BridgeStore::new(
            rtk_store::EndpointStore::open(
                directory.join(format!("{}.db", space.to_bare_string())),
            )
            .map_err(domain)?,
            pool,
        ))
    }

    pub(super) async fn dispatch(
        operation: OperationId,
        request: Request,
        context: Arc<DispatchContext>,
    ) -> Result<Value> {
        static REGISTRATIONS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
        let _guard = REGISTRATIONS.lock().await;
        let runtime = context.endpoint()?;
        let endpoint = runtime.endpoint();
        let owner = endpoint
            .identity()
            .await
            .map_err(domain)?
            .credential
            .statement
            .principal_id;
        match request {
            Request::NotifyAdd(input) => {
                add(operation, input, &context, endpoint, owner, &runtime).await
            }
            Request::NotifyList(page) => list(operation, page, &context, owner, &runtime).await,
            Request::NotifyRemove(input) => {
                let mut records = records(&context.state_dir).await?;
                let index = records
                    .iter()
                    .position(|record| {
                        record.view.registration == input.registration && record.owner == owner
                    })
                    .ok_or_else(|| Error::refused(Outcome::NotFound, "notify registration"))?;
                let committed = withdraw(&context, endpoint, &runtime, &mut records, index).await?;
                let committed = committed
                    .ok_or_else(|| Error::refused(Outcome::NotFound, "notify registration"))?;
                crate::api::completed(
                    operation,
                    rtk_api::dto::Committed {
                        generation: committed.head.generation,
                        seq: rtk_types::Seq(committed.head.position),
                    },
                )
            }
            _ => Err(Error::malformed("notify operation mismatch")),
        }
    }
    /// End the registration at `index` in every space it was told to, and say so in the list.
    async fn withdraw(
        context: &DispatchContext,
        endpoint: &rtk_sdk::Endpoint,
        runtime: &EndpointRuntime,
        records: &mut [Record],
        index: usize,
    ) -> Result<Option<rtk_broker::wire::NotifyRemoved>> {
        let record = &records[index];
        let id = record.view.registration;
        let mut committed = None;
        for destination in &record.view.destinations {
            let client = runtime.sequencer_for(destination.space).await?;
            let space_store = store(context, destination.space)?;
            let registration = match Registration::open(space_store.clone(), id).await {
                Ok(registration) => registration,
                // Interrupted between telling this space and keeping it here.
                Err(error) if error.outcome() == Outcome::NotFound => {
                    let Some(config) = record
                        .configs
                        .iter()
                        .find(|config| config.space == destination.space)
                    else {
                        return Err(domain(error));
                    };
                    Registration::resume(config.clone(), space_store.clone())
                        .await
                        .map_err(domain)?
                }
                Err(error) => return Err(domain(error)),
            };
            let journal = rtk_bridges::registration::NotifyJournal::new(
                endpoint,
                &client,
                destination.space,
                id,
            );
            match registration.remove(&journal).await {
                Ok(_) => {}
                // The broker never heard of it, so this space was never told.
                Err(error) if record.unfinished && error.outcome() == Outcome::NotFound => {
                    continue;
                }
                Err(error) => return Err(domain(error)),
            }
            // The journal already received the committed head under the registration lock.
            committed = journal.into_removal().or(committed);
            if record.removed {
                continue;
            }
            let info = endpoint
                .space_info(destination.space)
                .await
                .map_err(domain)?;
            let ended = endpoint
                .send(rtk_sdk::Compose::new(
                    destination.space,
                    info.main_thread,
                    rtk_proto::Payload::Control(rtk_proto::ControlPayload::Domain {
                        name: rtk_sdk::NOTIFY_CONTROL.into(),
                        body: rtk_codec::to_vec(&id)
                            .map_err(|_| Error::malformed("notify removal"))?,
                    }),
                ))
                .await
                .map_err(domain)?;
            client
                .wait_accepted(ended, std::time::Duration::from_secs(30))
                .await
                .map_err(domain)?;
            if still_declared(
                records,
                &registration,
                &space_store,
                &client,
                endpoint.now(),
            )
            .await?
            {
                continue;
            }
            let outbox = endpoint
                .publish_notify_destination(
                    destination.space,
                    registration.destination().map_err(domain)?,
                    true,
                )
                .await
                .map_err(domain)?;
            client
                .wait_accepted(outbox, std::time::Duration::from_secs(30))
                .await
                .map_err(domain)?;
        }
        records[index].removed = true;
        records[index].unfinished = false;
        records[index].configs.clear();
        save(context, records).await?;
        context
            .changes
            .send_modify(|value| *value = value.wrapping_add(1));
        Ok(committed)
    }
    async fn add(
        operation: OperationId,
        input: NotifyAddRequest,
        context: &DispatchContext,
        endpoint: &rtk_sdk::Endpoint,
        owner: PrincipalId,
        runtime: &EndpointRuntime,
    ) -> Result<Value> {
        let platform = platform(input.platform);
        if !platform.compiled()
            || !milestones()?.has(platform, rtk_bridges::platform::Stage::NotifyEgress)
        {
            return crate::api::reported(
                operation,
                Outcome::CapabilityAbsent,
                None,
                Some("notify platform milestone absent (PRD §25 E3)"),
            );
        }
        super::validate_destinations(&input)?;
        for destination in &input.destinations {
            endpoint
                .check_notify_registration(destination.space, platform.name().into())
                .await
                .map_err(domain)?;
            // Nothing of this kind begins on an authority that may be out of date (PRD §5.1).
            endpoint
                .require_fresh_authority_in(destination.space)
                .await
                .map_err(domain)?;
            // The space is told of the registration by a message, which waits like any other until
            // this person has confirmed who joined (PRD §4.3). Asked before anything is recorded.
            let joined = endpoint
                .membership_changes(destination.space)
                .await
                .map_err(domain)?;
            if let Some(proposal) = joined.proposal {
                return crate::api::reported(
                    operation,
                    Outcome::CeremonyRequired,
                    Some(proposal.id),
                    Some("confirm who joined this space, then register again"),
                );
            }
        }
        let mut records = records(&context.state_dir).await?;
        if records
            .iter()
            .filter(|record| !record.removed && record.owner == owner)
            .count()
            >= 256
        {
            return Err(Error::refused(Outcome::Overloaded, "notify registrations"));
        }
        let credential = input.credential.ok_or_else(|| {
            Error::refused(
                Outcome::TargetUnavailable,
                "notify platform credential handle",
            )
        })?;
        let mut bytes = [0u8; 16];
        rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut bytes);
        let id = RegistrationId::from_bytes(bytes);
        let identity = endpoint.identity().await.map_err(domain)?;
        let mut configs = Vec::new();
        for destination in &input.destinations {
            configs.push(Config {
                id,
                generation: Generation(1),
                space: destination.space,
                registrant: owner,
                device: endpoint.device(),
                platform,
                mode: Mode::Notify {
                    opt_ins: rtk_bridges::notice::OptIns {
                        mention: input.mentions,
                        reply: input.replies,
                        sender_alias: input.sender_alias,
                    },
                    cadence: match input.cadence {
                        rtk_api::dto::DigestCadence::Immediate => {
                            rtk_bridges::registration::Cadence::Immediate
                        }
                        rtk_api::dto::DigestCadence::Hourly => {
                            rtk_bridges::registration::Cadence::Hourly
                        }
                        rtk_api::dto::DigestCadence::Daily => {
                            rtk_bridges::registration::Cadence::Daily
                        }
                    },
                    choice: match input.choice {
                        rtk_api::dto::DigestChoice::EveryMessage => {
                            rtk_bridges::registration::DigestChoice::EveryMessage
                        }
                        rtk_api::dto::DigestChoice::MentionsAndReplies => {
                            rtk_bridges::registration::DigestChoice::MentionsAndReplies
                        }
                        rtk_api::dto::DigestChoice::Summary => {
                            rtk_bridges::registration::DigestChoice::Summary
                        }
                    },
                },
                credential: Some(credential),
                destination_name: platform.display_name().into(),
                namespace: format!("notify-{id}"),
                target: input.target.clone(),
                placement: rtk_labels::inventory::Placement::EndpointLocal,
                expires: identity.credential.statement.expiry,
            });
        }
        let view = NotifyView {
            registration: id,
            platform: input.platform,
            destinations: input.destinations,
            mentions: input.mentions,
            replies: input.replies,
            sender_alias: input.sender_alias,
            cadence: input.cadence,
        };
        records.push(Record {
            owner,
            view: view.clone(),
            removed: false,
            unfinished: true,
            configs: configs.clone(),
        });
        let index = records.len() - 1;
        save(context, &records).await?;
        if let Err(error) = tell(context, endpoint, runtime, owner, configs).await {
            // Undone where it can be. Where not, it stays on the list and `remove` ends it.
            let undone = withdraw(context, endpoint, runtime, &mut records, index).await;
            rtk_env::log::note!(
                Warn,
                rtk_env::log::Step::Bridge,
                "a notify registration did not reach every space",
                registration = id,
                outcome = error.outcome(),
                undone = undone.is_ok()
            );
            return Err(error);
        }
        records[index].unfinished = false;
        records[index].configs.clear();
        save(context, &records).await?;
        context
            .changes
            .send_modify(|value| *value = value.wrapping_add(1));
        crate::api::completed(operation, view)
    }
    /// Declare the registration to each of its spaces.
    async fn tell(
        context: &DispatchContext,
        endpoint: &rtk_sdk::Endpoint,
        runtime: &EndpointRuntime,
        owner: PrincipalId,
        configs: Vec<Config>,
    ) -> Result<()> {
        for config in configs {
            let (space, id) = (config.space, config.id);
            let client = runtime.sequencer_for(space).await?;
            let info = endpoint.space_info(space).await.map_err(domain)?;
            let registration = Registration::create(
                config,
                RegistrationChecks {
                    caller: owner,
                    authority: Ok(()),
                    space_policy: Ok(()),
                    approval: Ok(()),
                    approved_text: None,
                    locked: !matches!(info.kind, rtk_sdk::SpaceKind::Group),
                    private_repository: false,
                },
                &milestones()?,
                store(context, space)?.for_endpoint(endpoint),
                &rtk_bridges::registration::NotifyJournal::new(endpoint, &client, space, id),
                rtk_env::SystemClock.now(),
            )
            .await
            .map_err(domain)?;
            // Notices are of what happens from now on, not of what the space said before.
            registration.set_cursor(info.cursor).await.map_err(domain)?;
        }
        Ok(())
    }
    async fn list(
        operation: OperationId,
        page: PageRequest,
        context: &DispatchContext,
        owner: PrincipalId,
        runtime: &EndpointRuntime,
    ) -> Result<Value> {
        super::super::thread::offset(&page)?;
        let mut items = Vec::new();
        for record in records(&context.state_dir)
            .await?
            .into_iter()
            .filter(|record| record.owner == owner && !record.removed)
        {
            if page.space.is_some_and(|space| {
                !record
                    .view
                    .destinations
                    .iter()
                    .any(|destination| destination.space == space)
            }) {
                continue;
            }
            if !is_removed(runtime, &record).await? {
                items.push(record.view);
            }
        }
        crate::api::completed(operation, super::super::thread::page(items, &page)?)
    }
}

#[cfg(all(test, feature = "notify"))]
mod tests {
    use super::enabled::Record;
    use rtk_api::dto::{DigestCadence, NotifyView, Platform};
    use rtk_types::{PrincipalId, RegistrationId};

    /// The index of a build that kept a registration only once every space had it.
    #[test]
    fn a_registration_kept_by_an_earlier_build_is_read() {
        #[derive(serde::Serialize)]
        struct Earlier {
            owner: PrincipalId,
            view: NotifyView,
            removed: bool,
        }
        let earlier = Earlier {
            owner: PrincipalId::from_bytes([7; 16]),
            view: NotifyView {
                registration: RegistrationId::from_bytes([8; 16]),
                platform: Platform::Email,
                destinations: Vec::new(),
                mentions: true,
                replies: false,
                sender_alias: false,
                cadence: DigestCadence::Immediate,
            },
            removed: false,
        };
        let bytes = rtk_codec::to_vec(&[&earlier]).unwrap();
        let read: Vec<Record> = rtk_codec::from_slice(&bytes).unwrap();
        assert!(!read[0].unfinished && read[0].configs.is_empty());
        assert_eq!(rtk_codec::to_vec(&read).unwrap(), bytes);
    }
}
