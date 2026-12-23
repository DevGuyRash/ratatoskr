//! The bridge role (PRD §17.5, §17.6): the daemon assembly enrolled as a service whose device
//! keys a named operator holds, serving one platform's mirror and relay-sealed attachments.
//!
//! A bridge is a member endpoint in its own process, so it needs everything a daemon has: an
//! endpoint, a broker session, and a custodian for its platform credential. What the role adds
//! is one bounded task. Each round it answers admission handoffs for the spaces its operator
//! names, adopts announced attachments, mirrors each attachment outbound, takes inbound events
//! from the platform and answers its members. The platform credential is a custodian handle;
//! every call is a bound use authorized from the credential's creator policy, so the bridge
//! never holds the token. A fault in one step is logged and never stops another attachment, the
//! next round or the daemon.
use crate::{
    Error, Result,
    notify_worker::{SecretUse, profile},
    ops::DispatchContext,
    process::BridgePlatform,
    secret_state,
};
use rtk_bridges::{
    bridge::{Bridge, Provision},
    registration::Local,
    service::Service,
    store::BridgeStore,
    transport::{AuthenticatedFiles, CustodianInbound, CustodianPlatform, Gate},
};
use rtk_env::Clock;
use rtk_types::{DurationMs, HasOutcome, Outcome, SecretHandleId, SpaceId};
use rtk_webhooks::workers::{WorkerLimits, Workers};
use serde::Deserialize;
use std::{path::Path, sync::Arc, time::Duration};
use tokio_util::sync::CancellationToken;

/// How often a round runs. A bridge answers an invitation or a post within this long.
const TICK: Duration = Duration::from_secs(5);

/// The operator's provisioning of this bridge. It holds handles and names, never a credential.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BridgeConfig {
    /// Who holds this bridge's device keys: the party every member is told operates it.
    pub operator: String,
    /// The spaces this operator serves. A bridge that is not yet a member can see nothing of a
    /// space, so the operator names the ones whose invitations it answers.
    pub spaces: Vec<SpaceId>,
    /// The platform workspace, repository or mailbox account the bridge serves.
    pub workspace: String,
    /// The conversation on the platform that attachments of this bridge mirror.
    pub target: String,
    /// The custodian handle of the platform credential. A bridge that has none yet runs, so that
    /// its operator can create one through its local API, and takes the handle the operator then
    /// configures under the platform's name in the daemon configuration's `credentials`.
    #[serde(default)]
    pub credential: Option<SecretHandleId>,
    /// GitHub only: the operator attests the repository is private.
    #[serde(default)]
    pub private_repository: bool,
}
impl BridgeConfig {
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)?;
        if text.len() > 64 * 1024 {
            return Err(Error::malformed("bridge configuration size"));
        }
        let config: Self =
            toml::from_str(&text).map_err(|_| Error::malformed("bridge configuration"))?;
        config.operator_party()?;
        if config.spaces.len() > 64 || config.workspace.is_empty() || config.target.is_empty() {
            return Err(Error::malformed("bridge configuration"));
        }
        Ok(config)
    }
    pub fn operator_party(&self) -> Result<rtk_types::OperatingParty> {
        self.operator
            .parse()
            .map_err(|_| Error::malformed("bridge operator"))
    }
}

/// A bridge process: which platform it serves, and how it was provisioned.
#[derive(Clone, Debug)]
pub struct Role {
    pub platform: BridgePlatform,
    pub config: BridgeConfig,
}
impl Role {
    pub fn enroll_as(&self) -> Result<crate::endpoint::EnrollAs> {
        Ok(crate::endpoint::EnrollAs::Bridge(
            self.config.operator_party()?,
        ))
    }
    /// The credential's handle: the provisioned one, or the one configured since.
    fn credential(&self, context: &DispatchContext) -> Result<SecretHandleId> {
        if let Some(handle) = self.config.credential {
            return Ok(handle);
        }
        let config = crate::config::DaemonConfig::from_toml(&context.config.get()?.toml)?;
        config
            .credentials()
            .get(self.platform.as_str())
            .copied()
            .ok_or_else(|| Error::refused(Outcome::TargetUnavailable, "bridge credential handle"))
    }
    /// The platform this process serves, or the exact refusal for one this build cannot.
    pub fn platform(&self) -> Result<rtk_bridges::Platform> {
        Ok(match self.platform {
            BridgePlatform::Email => rtk_bridges::Platform::Email,
            BridgePlatform::Slack => rtk_bridges::Platform::Slack,
            BridgePlatform::Github => rtk_bridges::Platform::Github,
            BridgePlatform::Discord => rtk_bridges::Platform::Discord,
            BridgePlatform::Sms => rtk_bridges::Platform::Sms,
            BridgePlatform::Teams => rtk_bridges::Platform::Teams,
            // Voice needs rtk-calls media, which this build does not have (PRD §17.6).
            BridgePlatform::Voice => {
                return Err(Error::refused(
                    Outcome::CapabilityAbsent,
                    "voice bridge needs call media",
                ));
            }
        })
    }
}

pub struct BridgeServiceWorker {
    stop: CancellationToken,
    task: tokio::task::JoinHandle<()>,
}
impl BridgeServiceWorker {
    /// Start serving `role` through `gate`, the custodian that holds the platform credential.
    /// A platform this build cannot serve is refused here, before anything starts.
    pub fn start<G: Gate + 'static>(
        context: Arc<DispatchContext>,
        gate: G,
        role: Role,
    ) -> Result<Self> {
        role.platform()?;
        let stop = CancellationToken::new();
        let task = tokio::spawn(run(context, Arc::new(gate), role, stop.clone()));
        Ok(Self { stop, task })
    }
    pub async fn shutdown(self) {
        self.stop.cancel();
        let _ = self.task.await;
    }
}

async fn run<G: Gate + 'static>(
    context: Arc<DispatchContext>,
    gate: Arc<G>,
    role: Role,
    stop: CancellationToken,
) {
    let uses = Arc::new(SecretUse::new(context.clone(), gate));
    let workers = match Workers::new(WorkerLimits {
        total: 16,
        per_sink: 1,
        per_registrant: 4,
        max_sinks: 256,
        requests_per_minute: 60,
        breaker_failures: 3,
        breaker_cooldown: DurationMs::from_mins(1),
    }) {
        Ok(workers) => workers,
        Err(error) => {
            tracing::error!(outcome = %error.outcome(), "bridge worker limits");
            return;
        }
    };
    let mut ticker = tokio::time::interval(TICK);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            biased;
            _ = stop.cancelled() => return,
            _ = ticker.tick() => {}
        }
        if let Err(error) = round(&context, &uses, &workers, &role).await {
            // No endpoint, broker or credential yet is the normal state of a starting bridge.
            tracing::debug!(outcome = %error.outcome(), "bridge round skipped");
        }
    }
}

/// The store every attachment of this bridge lives in, one per state directory.
fn store(context: &DispatchContext) -> Result<BridgeStore> {
    static STORES: std::sync::OnceLock<
        std::sync::Mutex<std::collections::BTreeMap<std::path::PathBuf, BridgeStore>>,
    > = std::sync::OnceLock::new();
    let directory = context.state_dir.join("bridge-role");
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
        .map_err(|error| Error::refused(error.outcome(), "bridge pool"))?,
    );
    let store = BridgeStore::new(
        rtk_store::EndpointStore::open(directory.join("bridge.db"))
            .map_err(|error| Error::refused(error.outcome(), "bridge store"))?,
        pool,
    );
    stores.insert(directory, store.clone());
    Ok(store)
}

/// The bridge's own ledger space, where its post requests and attempts are journaled. It is a
/// general space only the bridge belongs to, made once.
async fn carrier(
    context: &DispatchContext,
    runtime: &crate::endpoint::EndpointRuntime,
) -> Result<SpaceId> {
    let path = context.state_dir.join("bridge-role/carrier");
    if let Ok(bytes) = std::fs::read_to_string(&path)
        && let Ok(space) = bytes.trim().parse::<SpaceId>()
        && runtime.endpoint().space_info(space).await.is_ok()
    {
        return Ok(space);
    }
    let space = runtime
        .endpoint()
        .create_space(
            runtime.release_template(rtk_policy::SpaceTemplate::Team)?,
            rtk_sdk::SpaceKind::Group,
        )
        .await
        .map_err(|error| Error::refused(error.outcome(), "bridge ledger space"))?;
    runtime.publish_space(space).await?;
    std::fs::write(&path, space.to_string())?;
    Ok(space)
}

async fn round<G: Gate + 'static>(
    context: &Arc<DispatchContext>,
    uses: &Arc<SecretUse<G>>,
    workers: &Workers,
    role: &Role,
) -> Result<()> {
    let platform = role.platform()?;
    let runtime = context.endpoint()?;
    let client = runtime.sequencer().await?;
    let handle = role.credential(context)?;
    let record = secret_state::load(&context.state_dir, handle)?;
    let (profile, origin) = profile(&record, "send")?;
    let transport = Arc::new(CustodianPlatform::with_gate(
        uses.gate.clone(),
        origin,
        profile,
        uses.clone(),
    ));
    let store = store(context)?;
    let clock: Arc<dyn Clock> = Arc::new(rtk_env::SystemClock);
    let bridge = Arc::new(
        Bridge::new(
            runtime.endpoint().clone(),
            client,
            store.clone(),
            carrier(context, &runtime).await?,
            Provision {
                platform,
                local: Local {
                    credential: handle,
                    namespace: role.config.workspace.clone(),
                    target: role.config.target.clone(),
                },
                private_repository: role.config.private_repository,
            },
            transport.clone(),
            workers.clone(),
            clock.clone(),
            runtime.bridge_signer()?,
            crate::ops::notify::milestones()?,
        )
        .with_kt(runtime.kt_source().await),
    );
    let service = Service {
        bridge,
        source: CustodianInbound {
            transport: transport.clone(),
            credential: handle,
            store,
            clock,
        },
        files: AuthenticatedFiles {
            transport: &transport,
            credential: handle,
        },
        spaces: role.config.spaces.clone(),
        pair_template: runtime.release_template(rtk_policy::SpaceTemplate::Team)?,
    };
    let report = service.round().await;
    for (space, handoff) in &report.handoffs {
        if let Err(error) = handoff {
            tracing::warn!(%space, outcome = %error.0, "bridge handoff failed");
        }
    }
    if let Err(error) = &report.adopted {
        tracing::warn!(outcome = %error.0, "bridge adoption failed");
    }
    for attachment in &report.attachments {
        if let Err(error) = &attachment.mirror {
            tracing::warn!(registration = %attachment.registration, outcome = %error.0, "mirror pass failed");
        }
        match &attachment.inbound {
            Err(error) => {
                tracing::warn!(registration = %attachment.registration, outcome = %error.0, "inbound pass failed");
            }
            Ok(inbound) if inbound.deferred.is_some() => {
                tracing::info!(registration = %attachment.registration, outcome = ?inbound.deferred, "inbound pass deferred");
            }
            Ok(_) => {}
        }
        if let Err(error) = &attachment.dialogue {
            tracing::warn!(registration = %attachment.registration, outcome = %error.0, "dialogue pass failed");
        }
        if let Err(error) = &attachment.starts {
            tracing::warn!(registration = %attachment.registration, outcome = %error.0, "start pass failed");
        }
    }
    Ok(())
}
