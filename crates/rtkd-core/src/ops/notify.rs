//! Recipient-owned registration assembly (§17.6, §25 E3).
use super::*;

#[cfg(all(feature = "opaque", feature = "notify"))]
pub(crate) use enabled::saved_preferences;

/// Whether `platform`'s ingest and mirror stage has its recorded evidence (PRD §25 E3).
#[cfg(feature = "notify")]
pub(super) fn bridge_milestone_present(platform: rtk_bridges::Platform) -> bool {
    milestones()
        .is_ok_and(|records| records.has(platform, rtk_bridges::platform::Stage::IngestMirror))
}

pub(super) fn notify_milestone_present(platform: rtk_api::dto::Platform) -> bool {
    #[cfg(feature = "notify")]
    {
        milestones().is_ok_and(|milestones| {
            milestones.has(
                enabled::platform(platform),
                rtk_bridges::platform::Stage::NotifyEgress,
            )
        })
    }
    #[cfg(not(feature = "notify"))]
    {
        let _ = platform;
        false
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
) -> serde_json::Value {
    #[cfg(feature = "notify")]
    {
        enabled::delivery(context, view).await
    }
    #[cfg(not(feature = "notify"))]
    {
        let _ = (context, view);
        serde_json::Value::Null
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
            Ok(bytes) => {
                rtk_codec::from_slice(&bytes).map_err(|_| Error::malformed("notify index"))
            }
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
    ) -> serde_json::Value {
        let mut spaces = Vec::new();
        for destination in &view.destinations {
            let status = async {
                let registration =
                    Registration::open(store(context, destination.space).ok()?, view.registration)
                        .await
                        .ok()?;
                let retry = registration.retry().await.ok()?;
                Some(serde_json::json!({
                    "space": destination.space,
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
        serde_json::Value::Array(spaces)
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
        let client = runtime.sequencer().await?;
        let removed = is_removed(&client, &record).await?;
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

    async fn is_removed(client: &rtk_sdk::BrokerClient, record: &Record) -> Result<bool> {
        if record.removed {
            return Ok(true);
        }
        for destination in &record.view.destinations {
            if removed_in_space(client, destination.space, record.view.registration).await? {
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
            rtk_store::EndpointStore::open(directory.join(format!("{space}.db")))
                .map_err(domain)?,
            pool,
        ))
    }

    struct Journal<'a> {
        endpoint: &'a rtk_sdk::Endpoint,
        client: &'a rtk_sdk::BrokerClient,
        space: rtk_types::SpaceId,
        registration: RegistrationId,
        removal: std::sync::OnceLock<rtk_broker::wire::NotifyRemoved>,
    }
    impl rtk_webhooks::registration::RegistrationJournal for Journal<'_> {
        async fn declare(
            &self,
            declaration: &rtk_proto::ControlPayload,
        ) -> rtk_webhooks::Result<()> {
            let convert = |error: rtk_sdk::SdkError| {
                rtk_webhooks::Error::new(error.outcome(), "notify publication")
            };
            let _: rtk_broker::wire::AuthorityAck = self
                .client
                .request(
                    &rtk_broker::wire::NotifyDeclare {
                        space: self.space,
                        registration: self.registration,
                    },
                    std::time::Duration::from_secs(30),
                )
                .await
                .map_err(convert)?;
            let publisher = rtk_bridges::registration::EndpointPublisher {
                endpoint: self.endpoint,
                client: self.client,
            };
            use rtk_broker::registration::DeclarationPublisher;
            publisher
                .publish(self.space, declaration)
                .await
                .map_err(|error| rtk_webhooks::Error::new(error.outcome(), "notify declaration"))?;
            let rtk_proto::ControlPayload::Domain { body, .. } = declaration else {
                return Err(rtk_webhooks::Error::new(
                    Outcome::Malformed,
                    "notify declaration",
                ));
            };
            let declaration: rtk_bridges::registration::Declaration = rtk_codec::from_slice(body)
                .map_err(|_| {
                rtk_webhooks::Error::new(Outcome::Malformed, "notify declaration")
            })?;
            let id = self
                .endpoint
                .publish_notify_destination(self.space, declaration.destination, false)
                .await
                .map_err(convert)?;
            self.client
                .wait_accepted(id, std::time::Duration::from_secs(30))
                .await
                .map_err(convert)?;
            Ok(())
        }
        async fn remove(&self, event: &rtk_proto::AuthorityEvent) -> rtk_webhooks::Result<()> {
            if event
                != &(rtk_proto::AuthorityEvent::RegistrationRemoved {
                    space: self.space,
                    registration: self.registration,
                    kind: rtk_proto::RegistrationKind::Notify,
                })
            {
                return Err(rtk_webhooks::Error::new(
                    Outcome::PolicyDenied,
                    "notify removal binding",
                ));
            }
            let committed = self
                .client
                .request(
                    &rtk_broker::wire::NotifyRemove {
                        space: self.space,
                        registration: self.registration,
                    },
                    std::time::Duration::from_secs(30),
                )
                .await
                .map_err(|error| {
                    rtk_webhooks::Error::new(error.outcome(), "notify removal journal")
                })?;
            self.removal.set(committed).map_err(|_| {
                rtk_webhooks::Error::new(Outcome::CasConflict, "duplicate notify acknowledgement")
            })
        }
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
                let record = &records[index];
                let client = runtime.sequencer().await?;
                let mut committed = None;
                for destination in &record.view.destinations {
                    let space_store = store(&context, destination.space)?;
                    let registration = Registration::open(space_store.clone(), input.registration)
                        .await
                        .map_err(domain)?;
                    let journal = Journal {
                        endpoint,
                        client: &client,
                        space: destination.space,
                        registration: input.registration,
                        removal: Default::default(),
                    };
                    registration.remove(&journal).await.map_err(domain)?;
                    // The journal already received the committed head under the registration lock.
                    committed = journal.removal.into_inner();
                    if record.removed {
                        continue;
                    }
                    if still_declared(
                        &records,
                        &registration,
                        &space_store,
                        &client,
                        endpoint.now(),
                    )
                    .await?
                    {
                        continue;
                    }
                    let id = endpoint
                        .publish_notify_destination(
                            destination.space,
                            registration.destination().map_err(domain)?,
                            true,
                        )
                        .await
                        .map_err(domain)?;
                    client
                        .wait_accepted(id, std::time::Duration::from_secs(30))
                        .await
                        .map_err(domain)?;
                }
                let committed = committed.ok_or_else(|| Error::malformed("notify destinations"))?;
                records[index].removed = true;
                save(&context, &records).await?;
                context
                    .changes
                    .send_modify(|value| *value = value.wrapping_add(1));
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
    async fn add(
        operation: OperationId,
        input: NotifyAddRequest,
        context: &DispatchContext,
        endpoint: &rtk_sdk::Endpoint,
        owner: PrincipalId,
        runtime: &EndpointRuntime,
    ) -> Result<Value> {
        let platform = platform(input.platform);
        if !milestones()?.has(platform, rtk_bridges::platform::Stage::NotifyEgress) {
            return crate::api::reported(
                operation,
                Outcome::CapabilityAbsent,
                None,
                Some("notify platform milestone absent (PRD §25 E3)"),
            );
        }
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
        for destination in &input.destinations {
            endpoint
                .check_notify_registration(destination.space, platform.name().into())
                .await
                .map_err(domain)?;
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
        let client = runtime.sequencer().await?;
        let identity = endpoint.identity().await.map_err(domain)?;
        for destination in &input.destinations {
            let info = endpoint
                .space_info(destination.space)
                .await
                .map_err(domain)?;
            let config = Config {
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
            };
            Registration::create(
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
                store(context, destination.space)?,
                &Journal {
                    endpoint,
                    client: &client,
                    space: destination.space,
                    registration: id,
                    removal: Default::default(),
                },
                rtk_env::SystemClock.now(),
            )
            .await
            .map_err(domain)?;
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
        });
        save(context, &records).await?;
        context
            .changes
            .send_modify(|value| *value = value.wrapping_add(1));
        crate::api::completed(operation, view)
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
            let client = runtime.sequencer().await?;
            if !is_removed(&client, &record).await? {
                items.push(record.view);
            }
        }
        crate::api::completed(operation, super::super::thread::page(items, &page)?)
    }
}
