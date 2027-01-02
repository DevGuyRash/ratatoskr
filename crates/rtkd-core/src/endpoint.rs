//! Persistent endpoint assembly for the daemon surface.
//!
//! The SDK remains the owner of identity, MLS, storage and outbox decisions. This module only
//! supplies the daemon's durable inputs, performs the local first-device enrollment ceremony for
//! `rtk up`, and translates the small set of reference surface operations into SDK calls.
//! Interrupted first attachment resumes under PRD §4.2 and preserves §4.6 startup comparisons.
#![cfg(any(unix, windows))]

use crate::{Error, Result};
use rtk_crypto::{ComputePool, FileKeyStore, KeyClass, KeyStore, OsRng, SigningKey};
use rtk_env::{
    Clock,
    log::{Step, note},
};
use rtk_identity::{
    EnrollmentMode, EnrollmentTicket, IdentityAuthorityKeyCertificate, OrgRoot, TicketIssuer,
};
use rtk_mls::ApprovedProfiles;
use rtk_policy::{OperationRegistry, SpaceTemplate};
use rtk_proto::{PrincipalCredential, PrincipalKind, Signed};
use rtk_sdk::{Endpoint, EndpointConfig, Identity, SpaceInfo, SpaceKind, TrustAnchors};
use rtk_store::EndpointStore;
use rtk_types::{
    ClientClass, DeviceId, DurationMs, HasOutcome, KeyCustody, OrgId, Outcome, PrincipalId,
    Timestamp,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    future::Future,
    net::IpAddr,
    num::NonZeroUsize,
    path::{Path, PathBuf},
    pin::Pin,
    sync::Arc,
};
use tokio::sync::Mutex;

pub(crate) const ROOT_KEY: &str = "daemon-org-root";
pub(crate) const AUTHORITY_KEY: &str = "daemon-identity-authority";
const RELEASE_KEY: &str = "daemon-release-signer";
const ORG_FILE: &str = "daemon.org";

/// The authority is shared between requests. Its operator's private key stays in the key store.
type AuthorityInUse = Option<Arc<crate::identity_authority::LocalAuthority>>;

/// One persistent SDK endpoint owned by the `run` process.
#[derive(Clone)]
pub struct EndpointRuntime {
    endpoint: Endpoint,
    principal: PrincipalId,
    enrollment: Option<Arc<RemoteBrokerProvision>>,
    /// What this device asks to be when it enrolls.
    enrolls_as: EnrollAs,
    // The live adapter view also supplies the signed member declaration (§17.1).
    pub(crate) handover: Arc<std::sync::Mutex<Option<crate::device_handover::Pages>>>,
    pub(crate) adapters: Arc<std::sync::Mutex<Option<Arc<crate::agent::Adapters>>>>,
    /// What this daemon saw of its agents' confinement, where it starts them itself (§12.6).
    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        windows
    ))]
    confinement: Arc<std::sync::OnceLock<Arc<crate::custody::ConfinedPeer>>>,
    device: DeviceId,
    release: SigningKey,
    /// The installation provisions addresses and pins for all its agents.
    /// Every endpoint still chooses its own spaces and authenticates itself.
    route_dir: PathBuf,
    state_dir: PathBuf,
    root: rtk_crypto::VerifyingKey,
    /// What this endpoint pins, which the agents of its installation pin too.
    trust: Option<TrustAnchors>,
    /// The partner orgs the administrator installed, which its agents trust too (§18.1).
    partners: crate::partners::Listed,
    /// The org's root and authority key, where they replaced those it was founded with (§18.6).
    replaced: Option<Arc<crate::org_root::Reissue>>,
    broker: Arc<Mutex<Option<BrokerSession>>>,
    /// A verified appointment or a dedicated pair, each on its own route.
    pub(crate) successors:
        Arc<Mutex<std::collections::BTreeMap<rtk_types::SpaceId, Arc<rtk_sdk::BrokerClient>>>>,
    monitor: Arc<Mutex<Option<crate::monitoring::Monitor>>>,
    /// The source of [`kt_reader`](Self::kt_reader), and the route it was made for.
    kt_reader: Arc<Mutex<Option<(RemoteRoute, rtk_sdk::KtSource)>>>,
    keystore: Option<Arc<FileKeyStore>>,
    /// The operator-provisioned WASM extensions of this endpoint, if any (PRD §16).
    extensions: Option<Arc<crate::extension::Extensions>>,
    #[cfg(feature = "calls")]
    calls: Arc<tokio::sync::OnceCell<crate::calls::CallDriver>>,
    /// The operations of those extensions, which provisioning them allows.
    provisioned_operations: BTreeSet<String>,
    policy_keys: Arc<Mutex<Option<Arc<FileKeyStore>>>>,
    /// Held while a bridge's own space is made or read ([`Self::own_space`]).
    own_space: Arc<Mutex<()>>,
    #[cfg(all(any(unix, windows), feature = "notify"))]
    pub(crate) webhook_workers: rtk_webhooks::workers::Workers,
    #[cfg(all(any(unix, windows), feature = "notify"))]
    pub(crate) webhook_admission: Arc<tokio::sync::Mutex<()>>,
    /// The custodian that stands apart from this endpoint, in a system install or on another
    /// machine, whose key and conformance the
    /// identity maintenance publishes (§4.1, §25 F2).
    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        windows,
        feature = "remote-custodian"
    ))]
    custodian: Arc<std::sync::OnceLock<crate::custody::Separated>>,
    /// Whether this runtime belongs to an installed service (§17.5): its own, or that of an agent
    /// the service made. Whoever calls it has a credential the operator's agents hold too.
    installed: bool,
    pub(crate) identity_authority: Arc<Mutex<AuthorityInUse>>,
    /// Held while a device is removed from this principal.
    pub(crate) removals: Arc<Mutex<()>>,
    /// Serialize choosing and recording a direct proposal, never waiting for an answer.
    pub(crate) direct_opens: Arc<Mutex<()>>,
}

/// Public, non-secret identity material used to provision a pinned standalone broker.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicBootstrap {
    /// The endpoint's signed certificate and principal credential.
    pub identity: Identity,
    /// The org root and authority certificate that validate the identity.
    pub anchor: rtk_sdk::local_broker::TrustAnchor,
}

pub use rtk_sdk::provision::RemoteBrokerProvision;

/// How long after a failed read of the authority feeds the next one is tried.
const AUTHORITY_RETRY: std::time::Duration = std::time::Duration::from_secs(10);
/// How often an attached device asks its broker for changes of the org's root.
const ORG_ROOT_INTERVAL: std::time::Duration = std::time::Duration::from_secs(60);
/// How long after asking the partner orgs' servers they are asked again at the earliest.
const PARTNER_RETRY: std::time::Duration = std::time::Duration::from_secs(5);
/// How often spaces to publish are looked for, and the first pause after a failure.
const PUBLICATION_RETRY: std::time::Duration = std::time::Duration::from_secs(2);
/// The longest pause between two tries to publish a space, also one the broker refuses for good.
const PUBLICATION_PAUSE: std::time::Duration = std::time::Duration::from_mins(10);
/// How often it reads the logs of the partner orgs it shares a space with.
const PARTNER_LOG_INTERVAL: std::time::Duration = std::time::Duration::from_secs(60);
/// How often it looks for messages that time alone made due.
const REQUEST_INTERVAL: std::time::Duration = std::time::Duration::from_secs(60);

/// The attached standalone broker, and how this session reaches it.
#[derive(Clone)]
struct RemoteRoute {
    discovery: Option<Arc<Discovery>>,
    endpoint: String,
    /// The authority of its certificate. Empty: the public web roots.
    ca: Vec<u8>,
    /// Where it answers: the operator's addresses, or the one found on the LAN (§5.1). Empty: the
    /// public addresses its name resolves to.
    addresses: Vec<IpAddr>,
    behind_proxy: bool,
    identity: Option<Arc<rtk_net::tls::TlsIdentity>>,
}
struct Discovery {
    lan: crate::lan::Lan,
    destination: rtk_net::Destination,
    fallback: Vec<IpAddr>,
    current: tokio::sync::watch::Sender<Vec<IpAddr>>,
}

impl RemoteRoute {
    fn snapshot(mut self) -> Self {
        if let Some(discovery) = &self.discovery {
            self.addresses = discovery.current.borrow().clone();
        }
        self
    }

    /// Whether a network made for this route serves `other`.
    fn same(&self, other: &Self) -> bool {
        let identity = |route: &Self| route.identity.as_ref().map(Arc::as_ptr);
        self.endpoint == other.endpoint
            && self.ca == other.ca
            && self.addresses == other.addresses
            && identity(self) == identity(other)
    }

    /// The broker's HTTPS origin.
    fn origin(&self) -> Result<String> {
        Ok(rtk_net::Destination::parse(&self.endpoint)
            .map_err(domain)?
            .origin()
            .as_str()
            .replacen("wss://", "https://", 1))
    }

    /// A network that reaches the broker at `origin` over its pinned trust, and no other.
    fn network(self, origin: &rtk_net::Destination) -> Result<rtk_net::Network> {
        pinned_network(origin, self.ca, self.addresses, self.identity.as_deref())
    }
}

/// How the provisioned broker is reached now: at the operator's addresses, or where it is found on
/// the LAN (§5.1).
async fn provisioned_route(
    provision: RemoteBrokerProvision,
    lan: Option<&crate::lan::Lan>,
) -> Result<RemoteRoute> {
    let destination = rtk_net::Destination::parse(&provision.endpoint).map_err(domain)?;
    let mut route = RemoteRoute {
        discovery: None,
        endpoint: provision.endpoint,
        ca: provision.ca,
        addresses: provision.addresses,
        behind_proxy: provision.behind_proxy,
        identity: lan.and_then(crate::lan::Lan::identity),
    };
    // One found on the LAN is known by the operator's own authority alone.
    if let Some(lan) = lan
        && lan.discovers()
        && !route.ca.is_empty()
    {
        let fallback = route.addresses.clone();
        match lan.find(&destination, &route.ca).await {
            Ok(Some(addresses)) => route.addresses = addresses,
            Ok(None) => {}
            Err(error) => {
                rtk_env::log::note!(
                    Warn,
                    rtk_env::log::Step::Discovery,
                    "LAN discovery failed; using the provisioned addresses",
                    outcome = error.outcome()
                );
            }
        }
        route.discovery = Some(Arc::new(Discovery {
            lan: lan.clone(),
            destination,
            fallback,
            current: tokio::sync::watch::Sender::new(route.addresses.clone()),
        }));
    }
    Ok(route)
}

/// The broker of this installation: its directory and the loopback port it listens on.
#[derive(Clone)]
struct LocalBroker {
    directory: PathBuf,
    port: u16,
}
impl LocalBroker {
    fn origin(&self) -> String {
        format!("https://127.0.0.1:{}", self.port)
    }
}

/// The session and child have the same owner. A failed startup, cancelled `up`, or the last
/// endpoint handle going away closes the driver and reaps the separate broker process.
struct BrokerSession {
    client: Arc<rtk_sdk::BrokerClient>,
    child: Option<std::process::Child>,
    local: Option<LocalBroker>,
    remote: Option<RemoteRoute>,
    /// The action-time checks of links and the screening of drop-box deposits (§13.8), which
    /// run for as long as the session does.
    links: tokio_util::task::AbortOnDropHandle<()>,
    checkpoints: tokio_util::task::AbortOnDropHandle<()>,
    /// Follows the servers and the logs of partner orgs (§18.1). One that is slow or away holds up
    /// its own spaces and nothing else.
    partners: tokio_util::task::AbortOnDropHandle<()>,
    /// Publishes the spaces whose first publication failed.
    publications: tokio_util::task::AbortOnDropHandle<()>,
}
// Link invalidation, copy burns and attachment deletion follow the space (§8.5,
// §13.8, §18.4). Only the home session refreshes device and org authority.
fn maintenance(
    endpoint: &Endpoint,
    client: &Arc<rtk_sdk::BrokerClient>,
    home: bool,
) -> tokio_util::task::AbortOnDropHandle<()> {
    let mut changes = endpoint.changes();
    let worker = Arc::downgrade(client);
    let follow = endpoint.clone();
    let mut roots: Option<tokio::time::Instant> = None;
    let mut requests: Option<tokio::time::Instant> = None;
    let mut authority: Option<tokio::time::Instant> = None;
    tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(2));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            let periodic = tokio::select! {
                _ = tick.tick() => true,
                result = changes.changed() => {
                    if result.is_err() { break; }
                    false
                }
            };
            let Some(client) = worker.upgrade() else {
                break;
            };
            if let Err(error) = client.enforce_links().await {
                rtk_env::log::note!(
                    Debug,
                    rtk_env::log::Step::Session,
                    "link enforcement deferred",
                    outcome = error.outcome()
                );
            }
            if let Err(error) = client.drive_deposits().await {
                rtk_env::log::note!(
                    Debug,
                    rtk_env::log::Step::Session,
                    "drop box duties deferred",
                    outcome = error.outcome()
                );
            }
            if client.connected(std::time::Duration::ZERO).await.is_ok()
                && let Err(error) = client.burn_copies().await
            {
                rtk_env::log::note!(
                    Debug,
                    rtk_env::log::Step::Session,
                    "copies of burned messages stay for now",
                    outcome = error.outcome()
                );
            }
            if periodic
                && home
                && let Err(error) = follow.settle_due_cleanup().await
            {
                note!(
                    Debug,
                    Step::Session,
                    "cleanup deadline check deferred",
                    outcome = error.outcome()
                );
            }
            if periodic && !home && client.connected(std::time::Duration::ZERO).await.is_ok() {
                crate::identity::maintain_memberships(&follow, &client).await;
            }
            if requests.is_none_or(|settled| settled.elapsed() >= REQUEST_INTERVAL) {
                requests = Some(tokio::time::Instant::now());
                if let Err(error) = follow.settle_due_burns().await {
                    rtk_env::log::note!(
                        Debug,
                        rtk_env::log::Step::Session,
                        "messages whose time came stay for now",
                        outcome = error.outcome()
                    );
                }
            }
            // Whatever starts an effect or lets somebody in needs current authority (§5.1). One
            // that was read at the start would be too old after five quiet minutes.
            if authority.is_none_or(|read| read.elapsed() >= AUTHORITY_RETRY)
                && client.connected(std::time::Duration::ZERO).await.is_ok()
                && (!home || follow.authority_due().await.unwrap_or(false))
            {
                authority = Some(tokio::time::Instant::now());
                if let Err(error) = client.refresh_authority().await {
                    rtk_env::log::note!(
                        Debug,
                        rtk_env::log::Step::Session,
                        "current authority was not read",
                        outcome = error.outcome()
                    );
                }
            }
            // A device that shares no space with whoever changed the org's root learns of it
            // here (§18.6).
            if home
                && roots.is_none_or(|read| read.elapsed() >= ORG_ROOT_INTERVAL)
                && client.connected(std::time::Duration::ZERO).await.is_ok()
            {
                roots = Some(tokio::time::Instant::now());
                if let Err(error) = follow.sync_org_roots(&client).await {
                    rtk_env::log::note!(
                        Debug,
                        rtk_env::log::Step::Session,
                        "the org's root was not read",
                        outcome = error.outcome()
                    );
                }
            }
        }
    }))
}

/// Give what this device has seen of its peers to the server that sequences each space, and take
/// what they have seen of it (§4.6). The server of one space is asked over its own connection.
fn exchange_checkpoints(
    client: &Arc<rtk_sdk::BrokerClient>,
) -> tokio_util::task::AbortOnDropHandle<()> {
    let relay = Arc::downgrade(client);
    tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
            let Some(client) = relay.upgrade() else { break };
            if client.connected(std::time::Duration::ZERO).await.is_ok()
                && let Err(error) = client.refresh_device_checkpoints().await
            {
                note!(
                    Debug,
                    Step::Session,
                    "device checkpoint exchange deferred",
                    outcome = error.outcome()
                );
            }
        }
    }))
}

impl BrokerSession {
    fn new(
        endpoint: &Endpoint,
        client: Arc<rtk_sdk::BrokerClient>,
        child: Option<std::process::Child>,
        local: Option<LocalBroker>,
        remote: Option<RemoteRoute>,
        listed: crate::partners::Listed,
    ) -> Self {
        let links = maintenance(endpoint, &client, true);
        let checkpoints = exchange_checkpoints(&client);
        let partners = tokio::spawn(with_partners(
            endpoint.clone(),
            Arc::downgrade(&client),
            listed,
        ));
        let publications = tokio::spawn(publish_waiting(endpoint.clone(), Arc::downgrade(&client)));
        Self {
            links,
            checkpoints,
            partners: tokio_util::task::AbortOnDropHandle::new(partners),
            publications: tokio_util::task::AbortOnDropHandle::new(publications),
            client,
            child,
            local,
            remote,
        }
    }

    async fn shutdown(mut self) {
        use std::time::Duration;
        // Release every session user before stopping the SDK driver.
        end(&mut self.links).await;
        end(&mut self.checkpoints).await;
        end(&mut self.partners).await;
        end(&mut self.publications).await;
        let Some(child) = &mut self.child else {
            // Remote and agent sessions, including socketless HTTPS.
            let _ = self.client.stop().await;
            return;
        };
        // Let the broker fence sessions and commit their ownership releases (§4.4).
        // Sending session.close alone cannot tell us that the release finished.
        // Keep Drop's kill and reap for cancellation or a stuck child, within the
        // five seconds an owning CLI gives the whole daemon to stop.
        let started =
            rtk_env::log::Span::begin(rtk_env::log::Step::Broker, Some(Duration::from_secs(3)));
        let graceful = async {
            let _ = self.client.stop().await;
            drop(child.stdin.take());
            while child.try_wait()?.is_none() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            std::io::Result::Ok(())
        };
        if !matches!(
            tokio::time::timeout(Duration::from_secs(3), graceful).await,
            Ok(Ok(()))
        ) {
            started.finish(Some(&Outcome::Failed));
        } else {
            started.finish(None);
        }
    }
}

/// Follow the servers of the partner orgs whose spaces this endpoint is in, as soon as something of
/// one is due, and read the logs of the orgs it shares spaces with, until `client` is gone.
///
/// Partners whose list was dated ahead of the clock at the start count as soon as that is over.
async fn with_partners(
    endpoint: Endpoint,
    client: std::sync::Weak<rtk_sdk::BrokerClient>,
    listed: crate::partners::Listed,
) {
    let refused = matches!(
        endpoint.partners().await,
        Ok(Err(Outcome::PolicyInputStale))
    );
    let dated = async {
        if refused && matches!(listed, crate::partners::Listed::Now(_)) {
            let list = crate::partners::once_dated(|| listed.list(), || endpoint.now()).await;
            if let Err(error) = crate::partners::trust(&endpoint, list).await {
                rtk_env::log::note!(
                    Warn,
                    rtk_env::log::Step::Discovery,
                    "the list of partner organizations was not judged again",
                    outcome = error.outcome()
                );
            }
        }
        std::future::pending::<()>().await;
    };
    let servers = async {
        let mut changes = endpoint.changes();
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(2));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut asked: Option<tokio::time::Instant> = None;
        loop {
            tokio::select! {
                _ = tick.tick() => {}
                result = changes.changed() => if result.is_err() { break; }
            }
            let Some(client) = client.upgrade() else {
                break;
            };
            // The home server relays the questions.
            if asked.is_none_or(|asked| asked.elapsed() >= PARTNER_RETRY)
                && client.connected(std::time::Duration::ZERO).await.is_ok()
                && endpoint.partners_due().await.unwrap_or(false)
            {
                if let Err(error) = client.follow_partners().await {
                    rtk_env::log::note!(
                        Debug,
                        rtk_env::log::Step::Discovery,
                        "the partners' servers were not followed",
                        outcome = error.outcome()
                    );
                }
                asked = Some(tokio::time::Instant::now());
            }
        }
    };
    let lists = async {
        let mut tick = tokio::time::interval(PARTNER_LOG_INTERVAL);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tick.tick().await;
            if let Err(error) = endpoint.refresh_partner_lists().await {
                rtk_env::log::note!(
                    Warn,
                    rtk_env::log::Step::Discovery,
                    "could not read the installed partners for admission checks",
                    outcome = error.outcome()
                );
            }
        }
    };
    let logs = async {
        let mut tick = tokio::time::interval(PARTNER_LOG_INTERVAL);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tick.tick().await;
            if let Err(error) = endpoint.refresh_partner_logs().await {
                rtk_env::log::note!(
                    Debug,
                    rtk_env::log::Step::Discovery,
                    "the partners' logs were not read",
                    outcome = error.outcome()
                );
            }
        }
    };
    tokio::select! {
        () = servers => {}
        () = logs => {}
        () = lists => {}
        () = dated => {}
    }
}

/// Publish `space` to its broker and register what that changed of this device.
async fn publish(
    endpoint: &Endpoint,
    client: &rtk_sdk::BrokerClient,
    space: rtk_types::SpaceId,
) -> Result<()> {
    endpoint
        .publish_space(client, space)
        .await
        .map_err(|error| assembly(error, "new space publication"))?;
    client.register_endpoint_state().await.map_err(domain)
}

/// Publish the spaces the broker does not know yet, each again after a growing pause, until `client`
/// is gone. The person sees those that failed in `rtk daemon status`. Files that were sent while the
/// broker could not be reached are uploaded on the way (§5.1).
async fn publish_waiting(endpoint: Endpoint, client: std::sync::Weak<rtk_sdk::BrokerClient>) {
    let mut tick = tokio::time::interval(PUBLICATION_RETRY);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut later = BTreeMap::new();
    loop {
        tick.tick().await;
        let Some(client) = client.upgrade() else {
            break;
        };
        // The comparison at the start comes before anything is registered (§4.6).
        if endpoint.startup_state() == rtk_sdk::StartupState::Synchronizing
            || client.connected(std::time::Duration::ZERO).await.is_err()
        {
            continue;
        }
        if let Err(error) = client.upload_unsent_files().await {
            rtk_env::log::note!(
                Debug,
                rtk_env::log::Step::Outbox,
                "files of queued messages stay on this device",
                outcome = error.outcome()
            );
        }
        let waiting = match endpoint.unpublished_spaces().await {
            Ok(waiting) => waiting,
            Err(error) => {
                rtk_env::log::note!(
                    Warn,
                    rtk_env::log::Step::Outbox,
                    "which spaces are still not published could not be read",
                    outcome = rtk_types::HasOutcome::outcome(&error)
                );
                continue;
            }
        };
        later.retain(|space, _| {
            waiting
                .iter()
                .any(|unpublished| unpublished.space == *space)
        });
        for rtk_sdk::UnpublishedSpace { space, .. } in waiting {
            // One seen for the first time may just be on its way.
            let (due, pause) = later.entry(space).or_insert_with(|| {
                (
                    tokio::time::Instant::now() + PUBLICATION_RETRY,
                    PUBLICATION_RETRY,
                )
            });
            if tokio::time::Instant::now() < *due {
                continue;
            }
            if let Err(error) = publish(&endpoint, &client, space).await {
                *pause = pause.saturating_mul(2).min(PUBLICATION_PAUSE);
                *due = tokio::time::Instant::now() + *pause;
                rtk_env::log::note!(
                    Warn,
                    rtk_env::log::Step::Outbox,
                    "a space is still not published",
                    space,
                    wait = *pause,
                    outcome = error.outcome()
                );
                continue;
            }
            // A fork's attachments and queued files wait for the space.
            if let Err(error) = endpoint
                .complete_held_files(space, rtk_proto::MAX_BUNDLE_LEN as u64, client.as_ref())
                .await
            {
                rtk_env::log::note!(
                    Warn,
                    rtk_env::log::Step::Outbox,
                    "attachments of queued messages stay held",
                    space,
                    outcome = error.outcome()
                );
            }
        }
    }
}

/// Stop `task` and wait until it let go of what it held. One that ended already is left alone.
pub(crate) async fn end(task: &mut tokio_util::task::AbortOnDropHandle<()>) {
    task.abort();
    if !task.is_finished() {
        let _ = task.await;
    }
}

impl Drop for BrokerSession {
    fn drop(&mut self) {
        if let Some(child) = &mut self.child {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// Who the endpoint is when it first enrolls.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EnrollAs {
    /// A local agent whose keys it holds itself.
    Agent,
    /// The person who founds the installation (PRD §4.2, "One command, locally"). They are the
    /// org's identity authority here, so there is nobody else to authenticate to; a person who
    /// joins somebody else's org enrolls with a ticket and a passkey instead.
    Person,
    /// A bridge: a service whose device keys a named operator holds (PRD §17.6, §4.1), so it can
    /// never be a member of a direct or note-to-self space.
    Bridge(rtk_types::OperatingParty),
}
impl EnrollAs {
    fn kind(&self) -> PrincipalKind {
        match self {
            Self::Agent => PrincipalKind::Agent,
            Self::Person => PrincipalKind::Human,
            Self::Bridge(_) => PrincipalKind::Service,
        }
    }
    fn key_custody(&self) -> KeyCustody {
        match self {
            Self::Agent | Self::Person => KeyCustody::PrincipalHeld,
            Self::Bridge(operator) => KeyCustody::OperatedBy(operator.clone()),
        }
    }
    /// Whether an identity another organization made for this device is the one it asked for: a
    /// bridge takes only one that tells every member who operates it (§17.6).
    pub(crate) fn accepts(&self, kind: PrincipalKind, custody: &KeyCustody) -> bool {
        kind == self.kind() && (!matches!(self, Self::Bridge(_)) || *custody == self.key_custody())
    }
    /// Who a daemon is whose state already belongs to `identity`, when it is started as `asked`, or
    /// only opened. What a daemon may do follows from this (a bridge's secrets have bound uses alone,
    /// §17.5), so the command that starts it does not decide it.
    fn standing(asked: Option<&Self>, identity: &Identity) -> Result<Self> {
        let kind = identity.credential.statement.kind;
        let custody = &identity.certificate.statement.key_custody;
        // Every service is one an operator holds the keys of.
        let bridge = kind == PrincipalKind::Service;
        match asked {
            Some(Self::Agent | Self::Person) if bridge => Err(Error::denied(
                "this state directory belongs to a bridge: start its installed service, or `head -c 32 /dev/urandom | rtkd bridge PLATFORM --state-dir DIRECTORY --config FILE --token-stdin`",
            )),
            Some(Self::Bridge(_)) if !bridge => Err(Error::denied(
                "this state directory belongs to an endpoint that is no bridge: start it with `rtk daemon run`, and give the bridge a new state directory",
            )),
            Some(Self::Person) if kind != PrincipalKind::Human => Err(Error::denied(
                "this installation already belongs to an agent: a person starts with a new state directory",
            )),
            Some(asked) => match (asked, custody) {
                // Everybody in its spaces is told the certified name (§17.6).
                (Self::Bridge(named), KeyCustody::OperatedBy(certified)) if named != certified => {
                    Err(Error::Explained {
                        outcome: Outcome::PolicyDenied,
                        reason: format!(
                            "this bridge is certified as operated by `{certified}`, and its configuration names the operator `{named}`: name `{certified}` there, or give the bridge of `{named}` a new state directory"
                        ),
                    })
                }
                _ => Ok(asked.clone()),
            },
            None => Ok(match custody {
                KeyCustody::OperatedBy(operator) if bridge => Self::Bridge(operator.clone()),
                _ => Self::Agent,
            }),
        }
    }
}

/// For the log: which step of starting the own broker the system refused. The answer names neither.
macro_rules! failed {
    ($step:literal) => {
        |error: std::io::Error| {
            rtk_env::log::note!(
                Warn,
                rtk_env::log::Step::Broker,
                $step,
                os_error = error.raw_os_error().unwrap_or_default(),
                development_detail = error.to_string()
            );
            Error::from(error)
        }
    };
}

impl EndpointRuntime {
    /// Retire a stopped endpoint locally before reconnecting (§4.6).
    pub fn suspect_device(state_dir: &Path) -> Result<()> {
        let path = state_dir.join("endpoint.db");
        if !path.try_exists()? || !state_dir.join("endpoint/keys.rce").try_exists()? {
            return Err(Error::refused(Outcome::NotFound, RECORDS));
        }
        Self::check_layout(state_dir)?;
        let keys = open_keystore(state_dir)?;
        Endpoint::suspect_device(
            EndpointStore::open(path).map_err(opening(RECORDS))?,
            keys.as_ref(),
        )
        .map_err(domain)
    }

    /// Refuse an incompatible installation before any of its services start.
    pub fn check_layout(state_dir: &Path) -> Result<()> {
        let path = state_dir.join("endpoint.db");
        if path.try_exists()? {
            Endpoint::check_layout(&path).map_err(|error| assembly(error, RECORDS))?;
        }
        Ok(())
    }

    /// Open the endpoint in `state_dir` as whoever it belongs to, or create a local agent's.
    pub async fn open(state_dir: &Path) -> Result<Self> {
        Self::open_or_enroll(state_dir, None, Arc::new(rtk_env::SystemClock)).await
    }

    /// As [`Self::open_at`], by the clock of this machine.
    pub async fn open_as(state_dir: &Path, who: &EnrollAs) -> Result<Self> {
        Self::open_at(state_dir, who, Arc::new(rtk_env::SystemClock)).await
    }

    /// As [`Self::open`], enrolling as `who` on first use. An identity that already exists
    /// is never changed by a later call, except that what certifies it is renewed when that is
    /// due; one that `who` cannot be is refused. `clock` tells the time to everything this endpoint
    /// decides.
    pub async fn open_at(state_dir: &Path, who: &EnrollAs, clock: Arc<dyn Clock>) -> Result<Self> {
        Self::open_or_enroll(state_dir, Some(who), clock).await
    }

    async fn open_or_enroll(
        state_dir: &Path,
        asked: Option<&EnrollAs>,
        clock: Arc<dyn Clock>,
    ) -> Result<Self> {
        #[cfg(any(unix, windows))]
        crate::server::require_original(state_dir)?;
        Self::open_any(state_dir, asked, clock).await
    }

    /// Open the operator's state of a server that is about to go on from a copy (PRD §19), which
    /// every other way in refuses.
    #[cfg(any(unix, windows))]
    pub(crate) async fn open_copy(state_dir: &Path) -> Result<Self> {
        Self::open_any(state_dir, None, Arc::new(rtk_env::SystemClock)).await
    }

    async fn open_any(
        state_dir: &Path,
        asked: Option<&EnrollAs>,
        clock: Arc<dyn Clock>,
    ) -> Result<Self> {
        Self::check_layout(state_dir)?;
        let monitoring = crate::monitoring::load(state_dir)?;
        #[cfg(windows)]
        rtk_ipc::ensure_secure_socket_dir(state_dir)?;
        #[cfg(unix)]
        std::fs::create_dir_all(state_dir)?;
        let keystore = open_keystore(state_dir)?;
        let online = crate::founded_root::online(state_dir)?;
        let (root, replaced) = if let Some(online) = &online {
            let anchor = online.settle(state_dir, &keystore)?;
            let mut pin = online
                .pin
                .clone()
                .filter(|pin| {
                    pin.authority()
                        .is_ok_and(|old| old.key == online.configuration.statement.authority.key)
                })
                .unwrap_or_else(|| crate::org_root::anchor_pin(&anchor));
            pin.anchor = anchor.clone();
            pin.rotations = crate::founded_root::rotations(state_dir)?;
            (anchor.root, Some(pin))
        } else {
            let replaced =
                crate::founded_root::FoundedRoot::settle(&keystore, state_dir)?.map(|r| r.0);
            let root = match keystore.signing_key(ROOT_KEY).map_err(domain)? {
                Some(root) => root,
                None if state_dir.join("endpoint-bootstrap.rce").try_exists()? => {
                    return Err(Error::refused(
                        Outcome::TargetUnavailable,
                        crate::founded_root::NEED_ROOT,
                    ));
                }
                None => signing_key(keystore.as_ref(), ROOT_KEY, KeyClass::OrgRoot)?,
            };
            (root.verifying_key(), replaced)
        };
        let authority = signing_key(
            keystore.as_ref(),
            AUTHORITY_KEY,
            KeyClass::IdentityAuthority,
        )?;
        let release = signing_key(keystore.as_ref(), RELEASE_KEY, KeyClass::ReleaseSigner)?;
        let org = load_org(&state_dir.join(ORG_FILE))?;
        let now = clock.now();
        let broker = state_dir.join("broker");
        let local_trust = TrustAnchors {
            kt: match &monitoring {
                Some(config) => config.kt.clone(),
                None => rtk_sdk::local_broker::kt_trust(&broker)
                    .map_err(|error| assembly(error, BROKER_KEYS))?,
            },
            org_roots: vec![match &replaced {
                Some(replaced) => replaced.anchor.org_root().map_err(domain)?,
                None => OrgRoot::new(org, root),
            }],
            broker: rtk_sdk::local_broker::key(&broker)
                .map_err(|error| assembly(error, BROKER_KEYS))?,
            // The deployment names them (`trust.release_signers`). A key made here vouches for nothing.
            release_signers: Vec::new(),
        };
        let remote = load_remote_provision(state_dir)?;
        let pins = state_dir.join("kt-trust.rce");
        let log_pins = if remote.is_some() && pins.try_exists()? {
            let kt = crate::read_trust_bundle(&pins)
                .map_err(|o| Error::refused(o, "enrollment KT pins"))?;
            if monitoring.as_ref().is_some_and(|config| config.kt != kt) {
                return Err(Error::refused(
                    Outcome::PolicyDenied,
                    "conflicting remote KT pins",
                ));
            }
            Some(kt)
        } else {
            None
        };
        let provision_root = remote
            .as_ref()
            .map(|provision| provision.anchor.org_root())
            .transpose()
            .map_err(domain)?;
        let trust = remote.as_ref().map_or_else(
            || local_trust.clone(),
            |provision| TrustAnchors {
                kt: log_pins.as_ref().unwrap_or(&local_trust.kt).clone(),
                org_roots: provision_root.clone().into_iter().collect(),
                broker: provision.broker,
                release_signers: local_trust.release_signers.clone(),
            },
        );
        // Extension operations are registered with the rights, effect class and approval
        // requirement of their signed manifests before the registry is fixed (PRD §6.4, §16.4).
        let catalog = crate::extension::Catalog::load(state_dir)?;
        let mut operations = builtin_operations()?;
        if let Some(catalog) = &catalog {
            catalog.register_operations(&mut operations)?;
        }
        let endpoint =
            open_endpoint(state_dir, &keystore, trust.clone(), operations, clock).await?;
        crate::server::upkeep::settle_keys(state_dir, &endpoint).await?;
        let who = match endpoint.identity().await {
            Ok(identity) => EnrollAs::standing(asked, &identity)?,
            // Nobody yet. Any other fault leaves open whose state this is.
            Err(error) if error.outcome() == Outcome::NotAdmitted => {
                asked.cloned().unwrap_or(EnrollAs::Agent)
            }
            Err(error) => return Err(Error::refused(error.outcome(), "endpoint identity")),
        };
        // A root somebody replaced: the credentials signed again come with it.
        let reissued = match (&replaced, &remote) {
            (Some(replaced), _) => Some(replaced.clone()),
            (None, Some(provision)) => crate::org_root::pinned(state_dir, provision.anchor.root)?,
            (None, None) => None,
        };
        if let Some(reissued) = &reissued
            && let Ok(held) = endpoint.identity().await
        {
            let who_principal = held.credential.statement.principal_id;
            match crate::founded_root::take_on(&endpoint, reissued).await {
                Ok(()) => crate::org_root::taken_on(state_dir)?,
                Err(error)
                    if error.outcome() == Outcome::NotAdmitted
                        && !reissued.credentials.iter().any(|credential| {
                            credential.statement.principal_id == who_principal
                        }) =>
                {
                    rtk_env::log::note!(
                        Warn,
                        rtk_env::log::Step::Enrollment,
                        "the org's replaced root names no credential for this device",
                        outcome = error.outcome()
                    );
                }
                Err(error) => return Err(error),
            }
        }
        let partners = crate::partners::Listed::at_start(state_dir, endpoint.now());
        crate::partners::trust(&endpoint, partners.list()).await?;
        // A device brings controller keys to its first enrollment. Afterwards it makes none: those
        // its principal's set names may be on another device (§12.9).
        if endpoint.identity().await.is_err() {
            for name in crate::second_device::CONTROLLER_KEYS {
                signing_key(keystore.as_ref(), name, KeyClass::Controller)?;
            }
        }
        // A device provisioned for a remote org holds that org's public trust, not its keys: it
        // waits to be enrolled there (a ticket, a link, a recovery) instead of enrolling itself.
        let own_org = remote
            .as_ref()
            .is_none_or(|provision| provision.anchor.root == root);
        if own_org && endpoint.identity().await.is_err() {
            let root_key = keystore
                .signing_key(ROOT_KEY)
                .map_err(domain)?
                .ok_or_else(|| Error::denied(crate::founded_root::NEED_ROOT))?;
            let authority_certificate = IdentityAuthorityKeyCertificate::sign(
                org,
                authority.verifying_key(),
                Timestamp::from_millis(
                    now.as_millis()
                        .saturating_sub(DurationMs::from_hours(1).as_millis()),
                ),
                now.saturating_add(rtk_identity::CREDENTIAL_LIFETIME),
                &root_key,
            )
            .map_err(domain)?;

            let (principal, nonce) = crate::identity::new_principal(org)?;
            let (mut ticket, token) = EnrollmentTicket::issue_default(
                TicketIssuer::Org(org),
                org,
                Some(principal),
                EnrollmentMode::AgentTicket,
                now,
                &mut OsRng,
            )
            .map_err(first_identity)?;
            let proof = endpoint
                .enrollment_proof(&ticket, &token)
                .map_err(first_identity)?;
            let claim = ticket.redeem(&token, &proof, now).map_err(first_identity)?;
            let certificate = ticket
                .certificate_template(
                    &claim,
                    principal,
                    ClientClass::Native,
                    who.key_custody(),
                    now,
                    Some(endpoint.device()),
                )
                .map_err(first_identity)?;
            let certificate = endpoint
                .certify_device(certificate)
                .await
                .map_err(first_identity)?;
            let controllers = crate::second_device::CONTROLLER_KEYS
                .iter()
                .map(|name| {
                    signing_key(keystore.as_ref(), name, KeyClass::Controller)
                        .map(|key| rtk_proto::KeyMaterial::Ed25519(key.verifying_key()))
                })
                .collect::<Result<Vec<_>>>()?;
            let credential = Signed::sign(
                PrincipalCredential {
                    agent_of: None,
                    may_add_agents: false,
                    recovery_receipts: Vec::new(),
                    external_roles: Vec::new(),
                    enrollment_passkey: None,
                    reissued: false,
                    home_nonce: Some(nonce),
                    principal_id: principal,
                    kind: who.kind(),
                    org,
                    handle: None,
                    controller_set: Some(
                        rtk_proto::ControllerSet::new(1, controllers, 1, 2)
                            .map_err(first_identity)?,
                    ),
                    objection_windows: Default::default(),
                    issued_at: Timestamp::from_millis(
                        now.as_millis()
                            .saturating_sub(DurationMs::from_secs(1).as_millis()),
                    ),
                    expiry: now.saturating_add(rtk_identity::CREDENTIAL_LIFETIME),
                },
                &authority,
            )
            .map_err(first_identity)?;
            endpoint
                .install_identity(Identity {
                    certificate: certificate.clone(),
                    certificate_signer: endpoint.device_key(),
                    credential,
                    authority: authority_certificate,
                })
                .await
                .map_err(first_identity)?;
        }
        let bootstrap_root = remote
            .as_ref()
            .map_or(root, |provision| provision.anchor.root);
        let mut runtime = Self::from_endpoint(
            endpoint,
            release,
            bootstrap_root,
            state_dir.to_owned(),
            None,
        )
        .await?;
        runtime.keystore = Some(keystore);
        runtime.enrolls_as = who;
        runtime.trust = Some(trust);
        runtime.partners = partners;
        runtime.replaced = replaced.map(Arc::new);
        // What cannot be renewed leaves the daemon able to open and say so.
        if let Err(error) = crate::renewal::renew_own(&runtime).await {
            if online.is_some()
                && runtime
                    .endpoint
                    .identity()
                    .await
                    .is_ok_and(|id| id.authority.key != authority.verifying_key())
            {
                return Err(error);
            }
            rtk_env::log::note!(
                Warn,
                rtk_env::log::Step::Session,
                "this installation's own credential was not renewed",
                outcome = error.outcome()
            );
        }
        if let Some(catalog) = catalog
            && let Some(program) = extension_host()
        {
            // Provisioning a module is the operator's decision that this endpoint executes
            // its operations and accepts the grants of its capabilities.
            runtime.provisioned_operations = catalog.dispatchable_operations();
            runtime
                .endpoint
                .allow_operations(runtime.provisioned_operations.clone())
                .await
                .map_err(domain)?;
            runtime.extensions = Some(Arc::new(crate::extension::Extensions::new(
                catalog,
                program,
                state_dir.to_owned(),
            )?));
        }
        if let Ok(identity) = runtime.endpoint.identity().await {
            runtime.save_bootstrap(identity)?;
        }
        // Only a daemon with another org's broker and log pinned enrolls there.
        if log_pins.is_some() && !own_org {
            runtime.enrollment = remote.map(Arc::new);
        }
        if let Some(config) = monitoring {
            *runtime.monitor.lock().await = Some(crate::monitoring::Monitor::start(
                runtime.endpoint.clone(),
                config,
                state_dir,
            )?);
        }
        Ok(runtime)
    }

    /// Assemble the local API around an authenticated SDK endpoint. This is also the
    /// persistent daemon's construction path; domain drivers do not become test APIs.
    pub async fn from_endpoint(
        endpoint: Endpoint,
        release: SigningKey,
        root: rtk_crypto::VerifyingKey,
        state_dir: PathBuf,
        client: Option<Arc<rtk_sdk::BrokerClient>>,
    ) -> Result<Self> {
        // The provisional ID binds a headless request to this device across restarts.
        // It represents no admitted principal until the SDK installs the certificate.
        let principal = match endpoint.identity().await {
            Ok(identity) => identity.certificate.statement.principal,
            Err(_) => PrincipalId::from_bytes(
                rtk_crypto::sha256(
                    &[b"rtkd.unenrolled".as_slice(), endpoint.device().as_bytes()].concat(),
                )[..16]
                    .try_into()
                    .map_err(|_| Error::malformed("principal id"))?,
            ),
        };
        // Separate provisioning is an operator action at both ends, never a
        // transport address supplied by a platform account or an invitation.
        let pair_path = state_dir.join("pair-service.rce");
        if pair_path.try_exists()? {
            let pin: rtk_sdk::pair_service::PairService =
                rtk_codec::from_slice(&std::fs::read(pair_path)?)
                    .map_err(Error::unreadable("pair service provisioning"))?;
            let home = load_remote_provision(&state_dir)?.ok_or_else(|| {
                Error::absent("A dedicated pair needs an independently provisioned home server.")
            })?;
            endpoint.provision_pair(home, pin).await.map_err(domain)?;
        }
        // A client of a standalone broker reaches it as its provisioning says.
        let remote = load_remote_provision(&state_dir)?.map(|provision| RemoteRoute {
            discovery: None,
            endpoint: provision.endpoint,
            ca: provision.ca,
            addresses: provision.addresses,
            behind_proxy: provision.behind_proxy,
            identity: None,
        });
        let session = client.map(|client| {
            let listed = crate::partners::Listed::AtStart(None);
            BrokerSession::new(&endpoint, client, None, None, remote, listed)
        });
        Ok(Self {
            principal,
            enrollment: None,
            enrolls_as: EnrollAs::Agent,
            adapters: Default::default(),
            #[cfg(any(
                target_os = "linux",
                target_os = "macos",
                target_os = "freebsd",
                windows
            ))]
            confinement: Default::default(),
            handover: Default::default(),
            device: endpoint.device(),
            endpoint,
            release,
            route_dir: state_dir.clone(),
            state_dir,
            root,
            trust: None,
            partners: crate::partners::Listed::AtStart(None),
            replaced: None,
            broker: Arc::new(Mutex::new(session)),
            successors: Default::default(),
            keystore: None,
            extensions: None,
            #[cfg(feature = "calls")]
            calls: Default::default(),
            provisioned_operations: BTreeSet::new(),
            policy_keys: Default::default(),
            own_space: Default::default(),
            #[cfg(all(any(unix, windows), feature = "notify"))]
            webhook_workers: crate::webhooks::worker_pool()?,
            #[cfg(all(any(unix, windows), feature = "notify"))]
            webhook_admission: Default::default(),
            #[cfg(any(
                target_os = "linux",
                target_os = "macos",
                target_os = "freebsd",
                windows,
                feature = "remote-custodian"
            ))]
            custodian: Default::default(),
            installed: false,
            monitor: Default::default(),
            kt_reader: Default::default(),
            identity_authority: Default::default(),
            removals: Default::default(),
            direct_opens: Default::default(),
        })
    }

    /// What a device needs to belong to this principal beside its keys: the attached broker's
    /// public address and trust, and the org's anchor. A second device that only confirms
    /// decisions keeps it as its trust and connects to nothing.
    pub(crate) async fn broker_provision(&self) -> Result<RemoteBrokerProvision> {
        if let Some(provision) = load_remote_provision(&self.state_dir)? {
            return Ok(provision);
        }
        let (origin, route) = self.broker_route().await?;
        Ok(RemoteBrokerProvision {
            server_rotations: Vec::new(),
            endpoint: format!("{}/v1/ws", origin.replacen("https://", "wss://", 1)),
            ca: route.ca,
            // The installation's, which its further agents have no copy of.
            broker: self.agent_trust()?.broker,
            anchor: self.broker_anchor().await?,
            addresses: route.addresses,
            behind_proxy: route.behind_proxy,
        })
    }

    /// Publish `custodian` as this device's from now on.
    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        windows,
        feature = "remote-custodian"
    ))]
    pub fn with_custodian(self, custodian: crate::custody::Separated) -> Self {
        #[cfg(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "freebsd",
            windows
        ))]
        let installed = matches!(custodian, crate::custody::Separated::Service(_));
        #[cfg(not(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "freebsd",
            windows
        )))]
        let installed = false;
        // Before it connects, so that it says nothing of its class until somebody has looked.
        #[cfg(target_os = "linux")]
        if let crate::custody::Separated::Confined(peer) = &custodian {
            self.watch_confinement(peer.clone());
        }
        // A runtime has one custodian for its life.
        let _ = self.custodian.set(custodian);
        Self {
            installed: self.installed || installed,
            ..self
        }
    }
    /// The custodian of the system install this daemon belongs to, if it does.
    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        windows
    ))]
    pub(crate) fn installed_custodian(&self) -> Option<&Arc<crate::custody::ServicePeer>> {
        match self.custodian.get() {
            Some(crate::custody::Separated::Service(peer)) => Some(peer),
            _ => None,
        }
    }
    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        windows,
        feature = "remote-custodian"
    ))]
    pub(crate) fn separated_custodian(&self) -> Option<&crate::custody::Separated> {
        self.custodian.get()
    }
    /// Whether this is a runtime of an installed service, where nobody's own word is worth more than
    /// their agents' and what a person decides needs root or their own device.
    pub(crate) fn is_installed(&self) -> bool {
        self.installed
    }
    /// The remote broker this daemon attaches to, if any: the one its configuration names, or
    /// the one an installed service's administrator provisioned for it.
    pub fn remote_broker(&self, config: &crate::config::DaemonConfig) -> Result<Option<String>> {
        if let Some(configured) = config.broker_endpoint() {
            return Ok(Some(configured.to_owned()));
        }
        #[cfg(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "freebsd",
            windows
        ))]
        if self.installed_custodian().is_some() {
            return Ok(load_remote_provision(&self.state_dir)?.map(|provision| provision.endpoint));
        }
        Ok(None)
    }

    /// The remote broker of this installation for a further agent of it, whether `config` names it
    /// or not: the one the present session goes to, or, before there is a session after a start,
    /// the one this installation is provisioned for.
    pub(crate) async fn installed_remote(
        &self,
        config: &crate::config::DaemonConfig,
    ) -> Result<Option<String>> {
        let session = self.broker.lock().await;
        let attached = session.is_some();
        let route = session.as_ref().and_then(|session| session.remote.as_ref());
        if let Some(route) = route {
            return Ok(Some(route.endpoint.clone()));
        }
        drop(session);
        match self.remote_broker(config)? {
            None if !attached => {
                Ok(load_remote_provision(&self.state_dir)?.map(|provision| provision.endpoint))
            }
            configured => Ok(configured),
        }
    }

    /// Attach an installed service to the remote broker its administrator provisioned, at every
    /// start and without a session behind it, trying again until it can or `stop` is cancelled;
    /// the broker client then keeps the session. The custodian's class waits for this
    /// principal's KT entry, so the identity is maintained at once.
    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        windows
    ))]
    pub async fn attach_provisioned(&self, stop: tokio_util::sync::CancellationToken) {
        let mut wait = std::time::Duration::from_secs(1);
        loop {
            let attached = match load_remote_provision(&self.state_dir) {
                Ok(Some(remote)) => self.start_remote_broker(&remote.endpoint).await,
                // An embedded broker was resumed, or waits for the operator's `rtk up`.
                Ok(None) => {
                    if let Err(error) = crate::identity::maintain(self).await {
                        rtk_env::log::note!(
                            Warn,
                            rtk_env::log::Step::Attach,
                            "the identity is not published yet; the next maintenance round does it",
                            outcome = rtk_types::HasOutcome::outcome(&error)
                        );
                    }
                    return;
                }
                Err(error) => Err(error),
            };
            match attached {
                Ok(()) => match crate::identity::maintain(self).await {
                    Ok(_) => return,
                    Err(error) => {
                        rtk_env::log::note!(
                            Warn,
                            rtk_env::log::Step::Attach,
                            "identity publication; trying again",
                            wait,
                            outcome = error.outcome(),
                            development_detail = rtk_env::log::causes(&error)
                        );
                    }
                },
                Err(error) => {
                    rtk_env::log::note!(
                        Warn,
                        rtk_env::log::Step::Attach,
                        "broker attachment; trying again",
                        wait,
                        outcome = error.outcome(),
                        development_detail = rtk_env::log::causes(&error)
                    );
                }
            }
            tokio::select! {
                () = stop.cancelled() => return,
                () = tokio::time::sleep(wait) => {}
            }
            wait = (wait * 2).min(std::time::Duration::from_secs(60));
        }
    }

    /// This runtime with the key store its bridge signer is kept in. A runtime assembled around
    /// an existing endpoint has none until it is given one.
    pub fn with_key_store(mut self, keystore: Arc<FileKeyStore>) -> Self {
        self.keystore = Some(keystore);
        self
    }

    /// The key a bridge signs its inbound handoffs with. It is made once and kept in the key
    /// store, because the endpoint binds an attachment's route to it and cannot rebind it.
    pub fn bridge_signer(&self) -> Result<Arc<SigningKey>> {
        let store = self
            .keystore
            .as_ref()
            .ok_or_else(|| Error::refused(Outcome::TargetUnavailable, "endpoint key store"))?;
        Ok(Arc::new(signing_key(
            store.as_ref(),
            "bridge-ingest-signer",
            KeyClass::Device,
        )?))
    }

    /// PRD §§4.4 and 7.11. Like the endpoint keys, the separate policy store
    /// is unlocked once per installation and shared only by that runtime.
    pub(crate) async fn policy_keys(&self, create: bool) -> Result<Arc<FileKeyStore>> {
        let mut keys = self.policy_keys.clone().lock_owned().await;
        if let Some(store) = keys.as_ref() {
            return Ok(store.clone());
        }
        let dir = self.state_dir.join("secret-authority");
        // Keep the guard through publication even when the initiating API
        // call times out. The blocking open holds an exclusive file lock.
        tokio::task::spawn_blocking(move || {
            let store = crate::secret_state::open_keys(&dir, create)?;
            *keys = Some(store.clone());
            Ok(store)
        })
        .await
        .map_err(|_| Error::refused(Outcome::Failed, "policy key store task"))?
    }

    pub fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }
    /// Where this daemon reads key-transparency lookups of other principals: the provisioned
    /// monitoring network and broker, when monitoring is configured (§7.6).
    pub async fn kt_source(&self) -> Option<rtk_sdk::KtSource> {
        self.monitor
            .lock()
            .await
            .as_ref()
            .map(crate::monitoring::Monitor::kt_source)
    }

    /// Where this daemon reads the KT entries of principals it never met: the provisioned
    /// monitoring source, or else the attached broker's public surface. What either answers is
    /// verified against the pinned log and witnesses.
    pub(crate) async fn kt_reader(&self) -> Result<rtk_sdk::KtSource> {
        if let Some(source) = self.kt_source().await {
            return Ok(source);
        }
        let (broker, route) = self.broker_route().await?;
        // It is asked for every few seconds, and a network brings a resolver and a TLS client.
        let mut held = self.kt_reader.lock().await;
        if let Some((made_for, source)) = &*held
            && made_for.same(&route)
        {
            return Ok(source.clone());
        }
        let source = rtk_sdk::KtSource {
            network: self.link_network(&broker).await?,
            broker,
        };
        *held = Some((route, source.clone()));
        Ok(source)
    }

    /// The revoked identifiers among those a received secret descends from (§4.7).
    pub(crate) async fn revoked_among(
        &self,
        sources: Vec<(PrincipalId, Option<DeviceId>)>,
    ) -> Result<Vec<Vec<u8>>> {
        if sources.is_empty() {
            return Ok(Vec::new());
        }
        self.endpoint
            .revoked_among(sources, self.log_if_there().await.as_ref())
            .await
            .map_err(|error| Error::refused(error.outcome(), "the secret's sources"))
    }

    /// The reader of the log for what can go on without it, which then knows less.
    pub(crate) async fn log_if_there(&self) -> Option<rtk_sdk::KtSource> {
        self.kt_reader()
            .await
            .inspect_err(|error| {
                rtk_env::log::note!(
                    Warn,
                    rtk_env::log::Step::Discovery,
                    "a check goes on without the log",
                    outcome = error.outcome()
                );
            })
            .ok()
    }

    pub(crate) fn provisioned_operations(&self) -> BTreeSet<String> {
        self.provisioned_operations.clone()
    }

    /// Contribute each local controller in the current set to the same successor statement.
    pub(crate) fn sign_successor(
        &self,
        set: &rtk_proto::ControllerSet,
        proof: &mut rtk_identity::SignedSuccessorAttestation,
    ) -> Result<()> {
        let keys = self
            .keystore
            .as_ref()
            .ok_or_else(|| Error::denied("controller required"))?;
        let principal = self.principal();
        let class = if principal == proof.statement.from_principal {
            rtk_identity::SUCCESSOR_FROM
        } else {
            rtk_identity::SUCCESSOR_TO
        };
        let mut signed = false;
        for name in crate::second_device::CONTROLLER_KEYS {
            let Some(key) = keys.signing_key(name).map_err(domain)? else {
                continue;
            };
            let material = rtk_proto::KeyMaterial::Ed25519(key.verifying_key());
            if set.keys().contains(&material) {
                let signature = key.sign(class, &proof.statement).map_err(domain)?;
                proof
                    .contribute(
                        principal,
                        &material,
                        rtk_proto::ControllerSignature::Ed25519(signature),
                        None,
                    )
                    .map_err(domain)?;
                signed = true;
                if set.use_threshold() == 1 {
                    break;
                }
            }
        }
        if !signed {
            return Err(Error::denied("use prepare for an external controller"));
        }
        Ok(())
    }

    /// The controller key this installation holds in `set`, when one key may use it.
    pub(crate) fn controller_for(
        &self,
        set: &rtk_proto::ControllerSet,
    ) -> Result<Option<SigningKey>> {
        let Some(keys) = self.keystore.as_ref().filter(|_| set.use_threshold() == 1) else {
            return Ok(None);
        };
        let key = keys
            .signing_key(crate::second_device::CONTROLLER_KEYS[0])
            .map_err(domain)?;
        Ok(key.filter(|key| {
            set.keys()
                .contains(&rtk_proto::KeyMaterial::Ed25519(key.verifying_key()))
        }))
    }

    /// The extension service, when the operator provisioned modules for this endpoint.
    pub fn extensions(&self) -> Result<&Arc<crate::extension::Extensions>> {
        self.extensions.as_ref().ok_or_else(|| {
            Error::refused(
                rtk_types::Outcome::TargetUnavailable,
                "no extension modules are provisioned",
            )
        })
    }
    /// The call driver, started with the daemon ([`resume_calls`]) or by the first call operation,
    /// with the deployment's call provisioning. It runs until
    /// [`stop_monitoring`](Self::stop_monitoring), or until the last handle of this endpoint goes,
    /// which stops its processes without a word to anybody.
    ///
    /// [`resume_calls`]: crate::ops::DispatchContext::resume_calls
    #[cfg(feature = "calls")]
    pub async fn calls(
        &self,
        config: crate::config::CallConfig,
    ) -> Result<&crate::calls::CallDriver> {
        self.calls
            .get_or_try_init(|| async {
                // The driver lives in this endpoint's cell: its own handle must not hold the cell.
                let runtime = Self {
                    calls: Default::default(),
                    ..self.clone()
                };
                crate::calls::CallDriver::start(runtime, config)
            })
            .await
    }
    pub async fn stop_monitoring(&self) {
        if let Some(extensions) = &self.extensions {
            let client = self.sequencer().await.ok();
            extensions.shutdown(&self.endpoint, client.as_deref()).await;
        }
        #[cfg(feature = "calls")]
        if let Some(calls) = self.calls.get() {
            calls.shutdown().await;
        }
        if let Some(monitor) = self.monitor.lock().await.take() {
            monitor.shutdown().await;
        }
    }

    /// Take the broker session a host program opened with its own connector, so that operations
    /// reach the broker through it. One that is attached already stays.
    pub async fn attach_client(&self, client: Arc<rtk_sdk::BrokerClient>) -> Result<()> {
        let mut slot = self.broker.lock().await;
        if slot.is_some() {
            return Err(Error::refused(
                rtk_types::Outcome::CasConflict,
                "a broker session is attached",
            ));
        }
        let listed = crate::partners::Listed::AtStart(None);
        *slot = Some(BrokerSession::new(
            &self.endpoint,
            client,
            None,
            None,
            None,
            listed,
        ));
        Ok(())
    }

    /// Stop background work and retire the session when the daemon exits.
    pub async fn shutdown(&self) {
        self.stop_monitoring().await;
        let session = self.broker.lock().await.take();
        if let Some(session) = session {
            session.shutdown().await;
        }
    }

    /// This runtime holding `keys`, the daemon's identity keys, for an embedding that opened its
    /// SDK endpoint itself.
    pub fn with_identity_keys(mut self, keys: Arc<FileKeyStore>) -> Self {
        self.keystore = Some(keys);
        self
    }
    pub(super) fn identity_keys(&self) -> Result<Arc<FileKeyStore>> {
        self.keystore.clone().ok_or_else(|| {
            Error::refused(
                Outcome::TargetUnavailable,
                "daemon identity keys unavailable",
            )
        })
    }
    pub(crate) fn enrolls_as(&self) -> &EnrollAs {
        &self.enrolls_as
    }
    /// Only for requesting a public sign-in handover. An operator or one of
    /// its agents can use the installation's route without enrolling itself.
    pub(crate) fn sign_in_route(&self) -> Result<Self> {
        let mut runtime = self.clone();
        if runtime.enrollment.is_none() {
            let provision = load_remote_provision(&self.route_dir)?
                .ok_or_else(|| Error::absent("organization sign-in needs a server connection"))?;
            if !self.endpoint.is_home_server(&provision.broker)
                || provision.anchor.root != self.root
            {
                return Err(Error::denied(
                    "sign-in server does not match installation trust",
                ));
            }
            runtime.enrollment = Some(Arc::new(provision));
        }
        Ok(runtime)
    }

    pub(crate) fn enrollment(&self) -> Result<&RemoteBrokerProvision> {
        self.enrollment.as_deref().ok_or_else(|| {
            Error::refused(
                Outcome::PolicyInputStale,
                "remote broker and KT pins required",
            )
        })
    }
    pub fn principal(&self) -> PrincipalId {
        self.principal
    }
    pub(crate) fn state_directory(&self) -> &Path {
        &self.state_dir
    }
    /// Judge this device's class from now on by what `peer` sees of the agents of this account.
    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        windows
    ))]
    pub(crate) fn watch_confinement(&self, peer: Arc<crate::custody::ConfinedPeer>) {
        let _ = self.confinement.set(peer);
    }
    /// The classes this device publishes of itself (§12.6). None while this daemon has not looked at
    /// its agents yet, or starts none itself: what was published before stands until then.
    pub(crate) async fn device_classes(&self) -> Option<rtk_identity::DeviceClasses> {
        let mut classes = crate::platform::device_classes(self.device);
        if !matches!(self.enrolls_as, EnrollAs::Agent) {
            return Some(classes);
        }
        let adapters = self
            .adapters
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let view = adapters
            .as_ref()
            .map(|adapters| adapters.view(self.principal));
        classes.wake_tier = view
            .as_ref()
            .map_or(rtk_types::WakeTier::E, |v| v.wake_tier);
        #[cfg(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "freebsd",
            windows
        ))]
        if let Some(peer) = self.confinement.get()
            && peer.confines(self.principal).await?
        {
            view?;
            classes.enforcement = rtk_types::EnforcementClass::X2;
            classes.unmediated_paths.clear();
            return Some(classes);
        }
        #[cfg(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "freebsd",
            windows
        ))]
        if let Some(adapters) = adapters
            && adapters.confines(self).await
        {
            classes.enforcement = rtk_types::EnforcementClass::X2;
            classes.unmediated_paths.clear();
            return Some(classes);
        }
        // Confinement of a single invocation never certifies this whole device.
        if view.is_none_or(|v| v.enforcement == rtk_types::EnforcementClass::X0) {
            classes.enforcement = rtk_types::EnforcementClass::X0;
        }
        Some(classes)
    }
    pub fn device(&self) -> DeviceId {
        self.device
    }

    /// Publish a newly created local space when this daemon already has a broker session.
    /// Offline creation remains local; `up` publishes those spaces on the next attachment, and the
    /// session goes on trying where that fails.
    pub async fn publish_space(&self, space: rtk_types::SpaceId) -> Result<()> {
        let session = self.broker.lock().await;
        if let Some(session) = session.as_ref() {
            publish(&self.endpoint, &session.client, space).await?;
        }
        Ok(())
    }

    pub(crate) fn save_bootstrap(&self, identity: Identity) -> Result<()> {
        let bootstrap = PublicBootstrap {
            anchor: self.anchor(&identity),
            identity,
        };
        self.save_public(
            "endpoint-bootstrap.rce",
            &rtk_codec::to_vec(&bootstrap).map_err(|_| Error::malformed("endpoint bootstrap"))?,
        )
    }

    pub(crate) fn remember_ticket(&self, reference: &str) -> Result<()> {
        self.save_public("device-code-ticket", reference.as_bytes())
    }

    pub(crate) fn save_public(&self, file: &str, contents: &[u8]) -> Result<()> {
        use std::io::Write;
        let mut pending = tempfile::NamedTempFile::new_in(&self.state_dir)?;
        pending.write_all(contents)?;
        pending.as_file().sync_all()?;
        pending
            .persist(self.state_dir.join(file))
            .map_err(|e| e.error)?;
        Ok(())
    }

    /// Public local enrollment trust for a broker role; no endpoint key material is shared.
    pub async fn broker_anchor(&self) -> Result<rtk_sdk::local_broker::TrustAnchor> {
        let identity = self.endpoint.identity().await.map_err(domain)?;
        Ok(self.anchor(&identity))
    }

    fn anchor(&self, identity: &Identity) -> rtk_sdk::local_broker::TrustAnchor {
        if let Some(replaced) = &self.replaced {
            let mut anchor = replaced.anchor.clone();
            anchor
                .authorities
                .retain(|old| old.key != identity.authority.key);
            anchor.authorities.insert(0, identity.authority.clone());
            return anchor;
        }
        rtk_sdk::local_broker::TrustAnchor {
            org: identity.credential.statement.org,
            root: self.root,
            authorities: vec![identity.authority.clone()],
            namespace: None,
            probationary: false,
            generation: 0,
            signers: None,
        }
    }

    /// Public HTTPS origin of the attached sequencer, for its static locator pages.
    pub async fn embedded_broker_origin(&self) -> Result<Option<String>> {
        let mut broker = self.broker.lock().await;
        if let Some(session) = broker.as_mut()
            && let Some(local) = &session.local
            && match session.child.as_mut() {
                Some(child) => child.try_wait()?.is_none(),
                None => true,
            }
        {
            return Ok(Some(local.origin()));
        }
        broker
            .as_ref()
            .and_then(|session| session.remote.as_ref())
            .map(RemoteRoute::origin)
            .transpose()
    }

    /// The HTTPS origin of the attached broker, and how its session reaches it.
    async fn broker_route(&self) -> Result<(String, RemoteRoute)> {
        let mut broker = self.broker.lock().await;
        let session = broker.as_mut().ok_or_else(|| {
            Error::refused(Outcome::TargetUnavailable, "sequencer is not running")
        })?;
        if let Some(child) = session.child.as_mut()
            && child.try_wait()?.is_some()
        {
            return Err(Error::refused(
                Outcome::TargetUnavailable,
                "sequencer exited",
            ));
        }
        if let Some(local) = &session.local {
            return Ok((
                local.origin(),
                RemoteRoute {
                    discovery: None,
                    endpoint: local.origin(),
                    ca: tokio::fs::read(local.directory.join("tls.der")).await?,
                    addresses: vec![std::net::Ipv4Addr::LOCALHOST.into()],
                    behind_proxy: false,
                    identity: None,
                },
            ));
        }
        let route = session
            .remote
            .clone()
            .ok_or_else(|| Error::refused(Outcome::TargetUnavailable, "remote broker trust"))?;
        Ok((route.origin()?, route.snapshot()))
    }

    /// Keep what this principal decided about derivatives of their messages in force: others count
    /// it for an hour (§3.9, §12.9). One that could not be renewed is tried again at the next pass.
    pub async fn renew_derivative_consent(&self) {
        let Ok(client) = self.sequencer().await else {
            return;
        };
        match self.endpoint.renew_derivative_consent(&client).await {
            Ok(true) => client.flush(),
            Ok(false) => {}
            Err(error) => {
                rtk_env::log::note!(
                    Warn,
                    rtk_env::log::Step::Session,
                    "derivative consent not renewed",
                    outcome = error.outcome()
                );
            }
        }
    }

    /// The HTTPS origin of the attached broker.
    pub(crate) async fn broker_origin(&self) -> Result<String> {
        Ok(self.broker_route().await?.0)
    }

    /// A network that reaches the attached broker's origin, over its pinned trust, and no other.
    pub(crate) async fn broker_network(&self) -> Result<rtk_net::Network> {
        let (origin, route) = self.broker_route().await?;
        route.network(&rtk_net::Destination::parse(&origin).map_err(domain)?)
    }

    /// A network that reaches a link's origin (§13.4): the origin of this device's own broker over
    /// its pinned certificate, any other `https` origin over the public roots. It reaches that
    /// origin and no other.
    pub(crate) async fn link_network(&self, origin: &str) -> Result<rtk_net::Network> {
        let destination = rtk_net::Destination::parse(origin).map_err(domain)?;
        if destination.protocol() != rtk_net::Protocol::Https {
            return Err(Error::malformed("link origin"));
        }
        let serves = |broker: &str| {
            rtk_net::Destination::parse(broker)
                .is_ok_and(|broker| broker.origin() == destination.origin())
        };
        let own = match self.broker_route().await {
            Ok((origin, route)) => serves(&origin).then_some(route),
            // A device that is still to be enrolled has no session. Its operator's files say how its
            // broker is reached, and the link that enrolls it is there (§4.2, §13.5).
            Err(_) => match load_remote_provision(&self.state_dir)? {
                Some(provision)
                    if serves(&provision.endpoint.replacen("wss://", "https://", 1)) =>
                {
                    let lan = crate::lan::Lan::load(&self.state_dir)?;
                    Some(provisioned_route(provision, lan.as_ref()).await?)
                }
                _ => None,
            },
        };
        if let Some(route) = own {
            return route.network(&destination);
        }
        let mut policy = rtk_net::NetworkPolicy::default();
        policy.allowed_origins.insert(destination.origin().clone());
        policy
            .allowed_ports
            .insert((rtk_net::Protocol::Https, destination.port()));
        let tls = rtk_net::tls::ClientTls::new(
            rtk_net::tls::TrustRoots::Public,
            None,
            None,
            self.endpoint.clock(),
        )
        .map_err(domain)?;
        Ok(rtk_net::Network::new(
            policy,
            Arc::new(rtk_net::SystemDns::new().map_err(domain)?),
            tls,
        ))
    }

    /// A ballot is useful only where this daemon can reach the new server
    /// after losing the old one. The address and TLS roots stay provisioned.
    pub(crate) fn require_succession_route(&self) -> Result<()> {
        if load_remote_provision(&self.route_dir)?.is_none() {
            return Err(Error::absent(
                "An embedded broker cannot be replaced here. Ask the operator to provision a standalone server and its TLS route before naming a successor.",
            ));
        }
        Ok(())
    }

    /// The home authority can be restored separately from the retired
    /// sequencer (§§5.1, 18.4). This one request never enables subscription
    /// or transmission for the old space, or adopts a new identity root.
    pub(crate) async fn refresh_opening_home(
        &self,
        destination: rtk_types::SpaceId,
        candidate: Option<PrincipalId>,
    ) -> Result<()> {
        let missing = || {
            Error::refused(
                Outcome::PolicyInputStale,
                "The organizer needs current home authority. Ask the operator to restore the original home service and supply succession-home.rce, then repeat this step with the same agreements.",
            )
        };
        let refused = |e: rtk_sdk::SdkError| match e {
            rtk_sdk::SdkError::RecoveryStep { outcome, reason } => Error::refused(outcome, reason),
            e if matches!(
                e.outcome(),
                Outcome::PolicyDenied | Outcome::NotAdmitted | Outcome::SignatureInvalid
            ) =>
            {
                Error::refused(
                    e.outcome(),
                    "Home could not confirm the organizer's authority. Ask the operator to verify the original directory, device and revocation journals.",
                )
            }
            _ => missing(),
        };
        if self
            .endpoint
            .opens_beside_home(destination)
            .await
            .map_err(domain)?
        {
            // Only the partner's server was lost.
            let directory = self.kt_source().await.ok_or_else(missing)?;
            return self
                .sequencer()
                .await?
                .check_opening_home(destination, &directory, candidate)
                .await
                .map_err(refused);
        }
        let original = load_remote_provision(&self.route_dir)?.ok_or_else(missing)?;
        let bytes =
            std::fs::read(self.route_dir.join("succession-home.rce")).map_err(|_| missing())?;
        let home = decode_remote_provision(&bytes)?;
        if home.broker != original.broker || home.anchor != original.anchor {
            return Err(Error::denied(
                "Ask the operator for the home service with the original broker and organization keys. The replacement cannot act as home.",
            ));
        }
        let route = provisioned_route(home, None).await?;
        let connector = routed_connector(&route)?;
        let directory = match self.kt_source().await {
            Some(source) => source,
            None => {
                let broker = route.origin()?;
                let network =
                    route.network(&rtk_net::Destination::parse(&broker).map_err(domain)?)?;
                rtk_sdk::KtSource { broker, network }
            }
        };
        let client = rtk_sdk::BrokerClient::start_bootstrap(self.endpoint.clone(), connector);
        let check = async {
            client.connected(std::time::Duration::from_secs(5)).await?;
            client
                .check_opening_home(destination, &directory, candidate)
                .await
        }
        .await;
        let _ = client.stop().await;
        check.map_err(refused)
    }

    async fn successor_route(&self, space: rtk_types::SpaceId) -> Result<RemoteRoute> {
        let provision = match self.endpoint.pair_service(space).await.map_err(domain)? {
            Some(pin) => pin.service,
            None => load_remote_provision(&self.route_dir)?.ok_or_else(|| {
                Error::absent("The operator must supply the original remote server provision.")
            })?,
        };
        let lan = crate::lan::Lan::load(&self.route_dir)?;
        provisioned_route(provision, lan.as_ref()).await
    }

    pub(crate) async fn successor_network(
        &self,
        space: rtk_types::SpaceId,
    ) -> Result<(String, rtk_net::Network)> {
        let route = self.successor_route(space).await?;
        let origin = route.origin()?;
        let network = route.network(&rtk_net::Destination::parse(&origin).map_err(domain)?)?;
        Ok((origin, network))
    }

    /// Only file reads, counted views and burns may follow a retirement.
    pub(crate) async fn retention_client(
        &self,
        space: rtk_types::SpaceId,
    ) -> Result<Arc<rtk_sdk::BrokerClient>> {
        // The group that took over may have moved on in the same way since.
        let holder = self.endpoint.archive_holder(space).await.map_err(domain)?;
        self.sequencer_for(holder.unwrap_or(space)).await
    }

    /// The transport for this conversation. A scoped session cannot answer
    /// home requests or make another space use a replacement key.
    pub(crate) async fn sequencer_for(
        &self,
        space: rtk_types::SpaceId,
    ) -> Result<Arc<rtk_sdk::BrokerClient>> {
        if self
            .endpoint
            .uses_space_session(space)
            .await
            .map_err(domain)?
        {
            if self
                .endpoint
                .retired_destination(space)
                .await
                .map_err(domain)?
                .is_some()
            {
                return Err(Error::refused(
                    Outcome::Fenced,
                    "The old space is closed. Use the agreed new space for messages. Ask the original executor to settle old work with rtk space recover.",
                ));
            }
            let clients = self.successors.lock().await;
            return clients.get(&space).cloned().ok_or_else(|| {
                Error::refused(Outcome::TargetUnavailable,"The replacement has not connected yet. Ask the operator to start it at the original address.")
            });
        }
        self.sequencer().await
    }

    pub(crate) async fn appointed_clients(&self) -> Vec<Arc<rtk_sdk::BrokerClient>> {
        self.successors.lock().await.values().cloned().collect()
    }

    /// Follow a confirmed vote independently of a home connection. A closed
    /// daemon recovers the same work from its database at startup (§18.4).
    pub async fn follow_successors(&self, stop: tokio_util::sync::CancellationToken) {
        let mut changes = self.endpoint.changes();
        let mut workers = Vec::new();
        loop {
            if let Ok(spaces) = self.endpoint.succession_routes().await {
                for space in spaces {
                    if self.successors.lock().await.contains_key(&space) {
                        continue;
                    }
                    let connect = async {
                        let route = self.successor_route(space).await?;
                        let connector = routed_connector(&route)?;
                        let client = rtk_sdk::BrokerClient::start_successor(
                            self.endpoint.clone(),
                            connector,
                            space,
                        );
                        let client = Arc::new(client);
                        workers.push(maintenance(&self.endpoint, &client, false));
                        workers.push(exchange_checkpoints(&client));
                        self.successors.lock().await.insert(space, client);
                        Ok::<(), Error>(())
                    };
                    if let Err(error) = connect.await {
                        rtk_env::log::note!(
                            Warn,
                            rtk_env::log::Step::Session,
                            "could not open the appointed route",
                            space,
                            outcome = error.outcome()
                        );
                    }
                }
            }
            tokio::select! {
                () = stop.cancelled() => break,
                _ = changes.changed() => {},
                () = tokio::time::sleep(std::time::Duration::from_secs(30)) => {},
            }
        }
        // A maintenance task can still hold the client across an await.
        // Release those references before retiring the live sessions.
        for worker in workers {
            worker.abort();
            let _ = worker.await;
        }
        let clients = std::mem::take(&mut *self.successors.lock().await);
        for client in clients.into_values() {
            match Arc::try_unwrap(client) {
                Ok(owned) => owned.close().await,
                Err(shared) => {
                    let _ = shared.stop().await;
                }
            }
        }
    }

    /// The live authenticated sequencer for domain dispatch and the EffectRunner. Callers
    /// still use the SDK's authorization and journal protocol for every operation.
    pub async fn sequencer(&self) -> Result<Arc<rtk_sdk::BrokerClient>> {
        let mut broker = self.broker.lock().await;
        let session = broker.as_mut().ok_or_else(|| {
            Error::refused(
                rtk_types::Outcome::TargetUnavailable,
                "sequencer is not running",
            )
        })?;
        if let Some(child) = session.child.as_mut()
            && child.try_wait()?.is_some()
        {
            return Err(Error::refused(
                rtk_types::Outcome::TargetUnavailable,
                "sequencer exited",
            ));
        }
        Ok(session.client.clone())
    }

    /// The attached broker session's client status, or `None` while no session is attached.
    /// A client that stopped at something it could not handle reports
    /// [`rtk_sdk::ClientStatus::DeliveryHeld`] (a delivery it could not apply),
    /// [`rtk_sdk::ClientStatus::SendHeld`] (a queued message it could not prepare, or record the
    /// refusal of) or [`rtk_sdk::ClientStatus::SessionHeld`] (a step of its session it could not
    /// take) here until the daemon attaches a new one.
    pub async fn broker_status(&self) -> Option<rtk_sdk::ClientStatus> {
        let broker = self.broker.lock().await;
        let status = broker.as_ref()?.client.status();
        let current = status.borrow().clone();
        Some(current)
    }

    /// Stop only the broker child and session this endpoint started.
    pub async fn stop_embedded_broker(&self) -> Result<()> {
        let mut slot = self.broker.lock().await;
        if slot.as_ref().is_some_and(|session| session.child.is_some())
            && let Some(session) = slot.take()
        {
            session.shutdown().await;
        }
        Ok(())
    }

    /// Reconnect a CLI-owned session to the local installation selected by an earlier up.
    pub async fn resume_embedded_broker(&self) -> Result<bool> {
        if self.state_dir.join("remote-broker.rce").try_exists()?
            || !self
                .endpoint
                .member_embedded_sequencer()
                .await
                .map_err(domain)?
        {
            return Ok(false);
        }
        let broker = self.state_dir.join("broker");
        let journals: &[&str] = if rtk_sdk::local_broker::independent_journals(&broker) {
            &[]
        } else {
            &["authority.db", "evidence.db"]
        };
        if !["primary.db", "enrollment.rce", "tls.der"]
            .iter()
            .chain(journals)
            .all(|name| broker.join(name).is_file())
        {
            return Ok(false);
        }
        self.start_embedded_broker().await?;
        Ok(true)
    }

    /// Start the normal broker role as a separate child and establish its authenticated SDK
    /// session before reporting readiness. A requested remote broker needs provisioned trust;
    /// merely naming a URL cannot replace the endpoint's pinned authority.
    pub async fn start_embedded_broker(&self) -> Result<()> {
        let mut slot = self.broker.lock().await;
        if let Some(session) = slot.as_mut() {
            let running = match session.child.as_mut() {
                Some(child) => child.try_wait()?.is_none(),
                None => false,
            };
            if running {
                return session
                    .client
                    .connected(std::time::Duration::from_secs(10))
                    .await
                    .map_err(domain);
            }
            if let Some(session) = slot.take() {
                let _ = session.client.stop().await;
            }
        }
        let identity = self.endpoint.identity().await.map_err(domain)?;
        let directory = self.state_dir.join("broker");
        rtk_ipc::ensure_secure_socket_dir(&directory)?;
        // Link and locator URLs carry the broker's origin, so it keeps its port across restarts.
        let saved = directory.join("port");
        let previous = std::fs::read_to_string(&saved)
            .ok()
            .and_then(|text| text.trim().parse::<u16>().ok())
            .filter(|port| *port != 0);
        let bind = |port| rtk_ipc::listen((std::net::Ipv4Addr::LOCALHOST, port).into());
        let listener = match bind(previous.unwrap_or_default()).await {
            Err(_) if previous.is_some() => {
                rtk_env::log::note!(
                    Warn,
                    rtk_env::log::Step::Broker,
                    "previous broker port unavailable, existing URLs may stop resolving"
                );
                bind(0).await
            }
            result => result,
        }
        .map_err(failed!(
            "could not listen on a loopback address for the own broker"
        ))?;
        let port = listener.address.port();
        std::fs::write(&saved, port.to_string())
            .map_err(failed!("could not write the own broker's port file"))?;
        rtk_sdk::local_broker::prepare(&directory, self.anchor(&identity), port)
            .map_err(|error| assembly(error, "embedded broker provisioning"))?;
        rtk_sdk::local_broker::provision_endpoint(&directory, &self.endpoint)
            .await
            .map_err(|error| assembly(error, "embedded broker identity"))?;
        // For another program of this machine: an administrator gives it to an installed bridge,
        // which then joins this organization (§17.6). The broker serves without it too.
        let kept = crate::server::local_connection(&self.state_dir).and_then(|connection| {
            let text = connection.to_toml().map_err(domain)?;
            crate::connection::replace(&directory, "connection.toml", text.as_bytes())
        });
        if let Err(error) = kept {
            rtk_env::log::failure(rtk_env::log::Step::Broker, &error.outcome());
        }
        let connector = rtk_sdk::local_broker::connector(&directory, port, self.endpoint.clock())
            .map_err(|error| assembly(error, "embedded broker connector"))?;
        drop(listener);
        let mut command = std::process::Command::new(crate::process::program()?);
        command.arg("broker");
        #[cfg(target_os = "linux")]
        command
            .arg("--parent-pid")
            .arg(std::process::id().to_string());
        command
            .arg("--parent-stdin")
            .stdin(std::process::Stdio::piped());
        command
            .env_clear()
            .envs(crate::process::child_environment())
            .envs(rtk_env::log::child_env());
        if rtk_env::JsonLinesSink::requested() {
            command.env(rtk_env::JsonLinesSink::DECISION_TRACE, "1");
        }
        let child = command
            .arg("--config")
            .arg(directory.join("broker.toml"))
            .stdout(rtk_crypto::private_fs::nowhere())
            .stderr(std::process::Stdio::inherit())
            .spawn()
            .map_err(failed!("could not start the own broker's process"))?;
        let mut session = BrokerSession::new(
            &self.endpoint,
            Arc::new(rtk_sdk::BrokerClient::start_bootstrap(
                self.endpoint.clone(),
                connector,
            )),
            Some(child),
            Some(LocalBroker { directory, port }),
            None,
            self.partners.clone(),
        );
        let started = std::time::Instant::now();
        while let Err(error) = session
            .client
            .connected(std::time::Duration::from_secs(15))
            .await
        {
            // On a slow computer the process may still be on its way to its first answer.
            let on_its_way = match &*session.client.status().borrow() {
                rtk_sdk::ClientStatus::Connecting | rtk_sdk::ClientStatus::Disconnected(None) => {
                    true
                }
                rtk_sdk::ClientStatus::Disconnected(Some(outcome)) => matches!(
                    outcome,
                    rtk_types::Outcome::TargetUnavailable | rtk_types::Outcome::TimedOut
                ),
                _ => false,
            };
            let alive = match session.child.as_mut() {
                Some(child) => child.try_wait()?.is_none(),
                None => false,
            };
            if !(on_its_way && alive) || started.elapsed() >= crate::supervisor::START_PATIENCE {
                // Why it was refused is asked of the broker too, which takes this lock.
                drop(session);
                drop(slot);
                return Err(crate::renewal::session_refusal(
                    self,
                    error,
                    "embedded broker session",
                )
                .await);
            }
        }
        if session
            .child
            .as_mut()
            .expect("embedded broker child")
            .try_wait()?
            .is_some()
        {
            return Err(Error::refused(
                rtk_types::Outcome::TargetUnavailable,
                "embedded broker exited",
            ));
        }
        self.endpoint
            .record_member_embedded_sequencer(true)
            .await
            .map_err(domain)?;
        self.observe_local_log(session.local.as_ref()).await?;
        self.prepare_broker_spaces(&session.client).await?;
        refresh_listing(&session.client).await;
        session.client.flush();
        *slot = Some(session);
        drop(slot);
        if let Err(error) = self.refresh_broker_operator_labels().await {
            rtk_env::log::note!(
                Warn,
                rtk_env::log::Step::Session,
                "initial operator statement read failed",
                outcome = error.outcome()
            );
        }
        Ok(())
    }

    /// Keep reading the installation's own key transparency, which the freshness of authority,
    /// admission and introductions rest on (§7.6). An operator's own monitoring stands.
    async fn observe_local_log(&self, broker: Option<&LocalBroker>) -> Result<()> {
        let Some(broker) = broker else { return Ok(()) };
        if self.state_dir.join("monitoring.rce").try_exists()? {
            return Ok(());
        }
        let mut monitor = self.monitor.lock().await;
        if let Some(previous) = monitor.take() {
            previous.shutdown().await;
        }
        let config = crate::monitoring::MonitoringConfiguration {
            kt: rtk_sdk::local_broker::kt_trust(&broker.directory).map_err(domain)?,
            broker: broker.origin(),
            release: None,
            ca: vec![tokio::fs::read(broker.directory.join("tls.der")).await?],
            internal_destinations: vec![crate::monitoring::MonitoringDestination {
                origin: broker.origin(),
                addresses: vec![std::net::Ipv4Addr::LOCALHOST.into()],
            }],
        };
        let started =
            crate::monitoring::Monitor::start(self.endpoint.clone(), config, &self.state_dir)?;
        started.observed().await;
        *monitor = Some(started);
        Ok(())
    }

    /// Keep reading the log that `installation`, this machine's state directory, was given with its
    /// remote broker, and its witnesses directly (§7.6): without that nothing the log says is ever
    /// fresh here, and nobody would notice an entry about this principal that it did not make.
    async fn observe_remote_log(&self, installation: &Path) -> Result<()> {
        if self.state_dir.join("monitoring.rce").try_exists()? {
            return Ok(());
        }
        let Some(connection) = crate::connection::pinned(installation)? else {
            return Ok(());
        };
        let mut monitor = self.monitor.lock().await;
        if monitor.is_some() {
            return Ok(());
        }
        let destination = |origin: &str| rtk_net::Destination::parse(origin).map_err(domain);
        let mut private: Vec<Vec<u8>> = Vec::new();
        let mut public = connection.broker.ca.is_empty();
        private.extend((!public).then(|| connection.broker.ca.clone()));
        let mut destinations = vec![(
            destination(&connection.broker.origin())?,
            connection.broker.addresses.clone(),
        )];
        if !connection.kt.witnesses.is_member_operated() {
            for witness in &connection.kt.witnesses.witnesses {
                let origin = rtk_sdk::provision::witness_origin(witness).map_err(domain)?;
                let route = connection.witness_routes.get(&origin).cloned();
                let route = route.unwrap_or_default();
                if route.ca.is_empty() {
                    public = true;
                } else if !private.contains(&route.ca) {
                    private.push(route.ca);
                }
                destinations.push((destination(&origin)?, route.addresses));
            }
        }
        let roots = private.into_iter().map(Into::into).collect::<Vec<_>>();
        let roots = match (public, roots.is_empty()) {
            (true, true) => rtk_net::tls::TrustRoots::Public,
            (true, false) => rtk_net::tls::TrustRoots::PublicAnd(roots),
            (false, _) => rtk_net::tls::TrustRoots::Private(roots),
        };
        // A private line uses the log key and independent witnesses pinned at
        // attachment. The key made here only fills the place of the release signers: it signs nothing.
        let release = if connection.kt.witnesses.is_member_operated() {
            None
        } else {
            Some((
                rtk_kt::ReleaseTrust {
                    signers: rtk_kt::ReleaseSignerSet::new(vec![self.release.verifying_key()], 1)
                        .map_err(domain)?,
                    origin: rtk_broker::OperatorRelease::private_origin(&connection.broker.broker),
                    witnesses: connection.kt.witnesses.clone(),
                    log_key: connection.kt.log_key.clone(),
                    max_staleness: self
                        .endpoint
                        .security_bounds()
                        .await
                        .map_err(domain)?
                        .kt_max_staleness(),
                },
                format!("{}/v1/operator-statement", connection.broker.origin()),
            ))
        };
        let started = crate::monitoring::Monitor::start_with(
            self.endpoint.clone(),
            crate::monitoring::MonitoringConfiguration {
                broker: connection.broker.origin(),
                kt: connection.kt,
                release,
                ca: Vec::new(),
                internal_destinations: Vec::new(),
            },
            None,
            provisioned_network(&destinations, roots, None)?,
        );
        // An unreachable witness must not keep the session from opening.
        let (limit, began) = (
            std::time::Duration::from_secs(10),
            std::time::Instant::now(),
        );
        let observed = tokio::time::timeout(limit, started.observed()).await;
        rtk_env::log::note!(
            Wait,
            rtk_env::log::Step::Discovery,
            "first look at the witnesses of the log",
            limit = limit,
            elapsed = began.elapsed(),
            timed_out = observed.is_err()
        );
        *monitor = Some(started);
        Ok(())
    }

    /// Make another agent of `owner`'s installation in `state_dir` (§4.9), or go on where making it
    /// stopped: its own device, controllers and spaces, enrolled in the org the installation
    /// founded, or in the org whose authority gave the `ticket`.
    pub async fn open_agent(
        state_dir: &Path,
        owner: &Self,
        ticket: Option<rtk_sdk::TicketHandoff>,
    ) -> Result<Self> {
        #[cfg(windows)]
        rtk_ipc::ensure_secure_socket_dir(state_dir)?;
        #[cfg(unix)]
        std::fs::create_dir_all(state_dir)?;
        Self::check_layout(state_dir)?;
        let keystore = open_keystore(state_dir)?;
        for name in crate::second_device::CONTROLLER_KEYS {
            signing_key(keystore.as_ref(), name, KeyClass::Controller)?;
        }
        let endpoint = owner.agent_endpoint(state_dir, &keystore).await?;
        match endpoint.identity().await {
            Ok(_) => owner.take_on_replaced(&endpoint).await?,
            // Only an endpoint that says it has none gets one.
            Err(error) if error.outcome() == Outcome::NotAdmitted => {
                crate::identity::enroll_agent(owner, &endpoint, &keystore, ticket).await?;
            }
            Err(error) => return Err(domain(error)),
        }
        owner.agent_runtime(state_dir, keystore, endpoint).await
    }

    /// Open the agent that lives in `state_dir`. This makes nothing: where its keys, its state or
    /// its identity are gone it is `not-found`, and never enrolled as somebody new.
    pub async fn reopen_agent(state_dir: &Path, owner: &Self) -> Result<Self> {
        let gone = || Error::refused(Outcome::NotFound, "agent identity is missing");
        for file in ["endpoint/keys.rce", "endpoint.db"] {
            if !state_dir.join(file).try_exists()? {
                return Err(gone());
            }
        }
        let keystore = open_keystore(state_dir)?;
        let endpoint = owner.agent_endpoint(state_dir, &keystore).await?;
        if let Err(error) = endpoint.identity().await {
            return Err(match error.outcome() {
                Outcome::NotAdmitted | Outcome::NotFound => gone(),
                _ => domain(error),
            });
        }
        owner.take_on_replaced(&endpoint).await?;
        owner.agent_runtime(state_dir, keystore, endpoint).await
    }

    /// Bring an agent over to the org root that replaced the one it was enrolled under.
    async fn take_on_replaced(&self, agent: &Endpoint) -> Result<()> {
        match &self.replaced {
            Some(replaced) => crate::founded_root::take_on(agent, replaced).await,
            None => Ok(()),
        }
    }

    fn agent_trust(&self) -> Result<TrustAnchors> {
        let mut trust = self.trust.clone().ok_or_else(|| {
            Error::refused(Outcome::TargetUnavailable, "installation trust anchors")
        })?;
        // The server may have replaced its keys since this daemon started.
        if self.endpoint.is_home_server(&trust.broker) {
            let present = self.endpoint.present_trust();
            trust.broker = present.broker;
            trust.kt = present.kt;
        }
        Ok(trust)
    }

    async fn agent_endpoint(
        &self,
        state_dir: &Path,
        keystore: &Arc<FileKeyStore>,
    ) -> Result<Endpoint> {
        let trust = self.agent_trust()?;
        let endpoint = open_endpoint(
            state_dir,
            keystore,
            trust,
            builtin_operations()?,
            self.endpoint.clock(),
        )
        .await?;
        // The agent's own records may be from before a change of the server's keys.
        let line = self.endpoint.server_key_line().await.map_err(domain)?;
        if let Some(first) = line.first() {
            endpoint
                .take_server_changes(first, line)
                .await
                .map_err(domain)?;
        }
        Ok(endpoint)
    }

    async fn agent_runtime(
        &self,
        state_dir: &Path,
        keystore: Arc<FileKeyStore>,
        endpoint: Endpoint,
    ) -> Result<Self> {
        let directory = state_dir.to_owned();
        let release = self.release.clone();
        crate::partners::trust(&endpoint, self.partners.list()).await?;
        let mut runtime =
            Self::from_endpoint(endpoint, release, self.root, directory, None).await?;
        runtime.keystore = Some(keystore);
        runtime.installed = self.installed;
        runtime.route_dir.clone_from(&self.route_dir);
        runtime.trust = Some(self.agent_trust()?);
        runtime.partners = self.partners.clone();
        runtime.save_bootstrap(runtime.endpoint.identity().await.map_err(domain)?)?;
        Ok(runtime)
    }

    /// Attach this agent to the broker its installation's `owner` is attached to. Attaching
    /// again to the same broker does nothing.
    pub async fn attach_with(&self, owner: &Self) -> Result<()> {
        let (local, remote) = {
            let session = owner.broker.lock().await;
            let session = session.as_ref().ok_or_else(|| {
                Error::refused(Outcome::TargetUnavailable, "sequencer is not running")
            })?;
            (
                session.local.clone(),
                session.remote.clone().map(RemoteRoute::snapshot),
            )
        };
        let port = |local: &Option<LocalBroker>| local.as_ref().map(|local| local.port);
        let place = |remote: &Option<RemoteRoute>| {
            remote
                .as_ref()
                .map(|route| (route.endpoint.clone(), route.addresses.clone()))
        };
        let mut slot = self.broker.lock().await;
        if let Some(session) = slot.as_ref()
            && port(&session.local) == port(&local)
            && place(&session.remote) == place(&remote)
        {
            return session
                .client
                .connected(std::time::Duration::from_secs(15))
                .await
                .map_err(domain);
        }
        if let Some(session) = slot.take() {
            let _ = session.client.stop().await;
        }
        // The org's identity authority names this agent in KT before anyone looks it up.
        crate::identity::publish_agent(owner, self.principal).await?;
        let connector = if let Some(local) = &local {
            rtk_sdk::local_broker::connector(&local.directory, local.port, self.endpoint.clock())
                .map_err(domain)?
        } else {
            routed_connector(remote.as_ref().ok_or_else(|| {
                Error::refused(Outcome::TargetUnavailable, "remote broker trust")
            })?)?
        };
        let client = Arc::new(rtk_sdk::BrokerClient::start_bootstrap(
            self.endpoint.clone(),
            Reconnecting {
                inner: connector,
                route: remote.clone(),
            },
        ));
        if let Err(error) = client.connected(std::time::Duration::from_secs(15)).await {
            // Why it was refused is asked of the broker too, which takes this lock.
            drop(slot);
            return Err(crate::renewal::session_refusal(self, error, "agent broker session").await);
        }
        crate::renewal::catch_up(self, &client).await?;
        self.endpoint
            .record_member_embedded_sequencer(local.is_some())
            .await
            .map_err(domain)?;
        match &local {
            Some(local) => self.observe_local_log(Some(local)).await?,
            None => self.observe_remote_log(&owner.state_dir).await?,
        }
        self.prepare_broker_spaces(&client).await?;
        client.flush();
        *slot = Some(BrokerSession::new(
            &self.endpoint,
            client,
            None,
            local,
            remote,
            self.partners.clone(),
        ));
        drop(slot);
        if let Err(error) = self.refresh_broker_operator_labels().await {
            rtk_env::log::note!(
                Warn,
                rtk_env::log::Step::Session,
                "initial operator statement read failed",
                outcome = error.outcome()
            );
        }
        Ok(())
    }

    /// Attach to an operator-provisioned standalone broker over pinned TLS and publish every
    /// locally known space before the caller is told that `up` completed.
    pub async fn start_remote_broker(&self, endpoint: &str) -> Result<()> {
        let provision = load_remote_provision(&self.state_dir)?
            .ok_or_else(|| Error::refused(Outcome::TargetUnavailable, "remote broker trust"))?;
        if provision.endpoint != endpoint {
            return Err(Error::refused(
                Outcome::PolicyDenied,
                "remote broker endpoint is not provisioned",
            ));
        }
        let lan = crate::lan::Lan::load(&self.state_dir)?;
        let mut slot = self.broker.lock().await;
        if let Some(session) = slot.as_mut() {
            let running = match session.child.as_mut() {
                Some(child) => child.try_wait()?.is_none(),
                None => true,
            };
            if running && session.remote.is_none() {
                return Err(Error::refused(
                    Outcome::PolicyDenied,
                    "an embedded broker is already running",
                ));
            }
            if running
                && session
                    .remote
                    .as_ref()
                    .is_some_and(|route| route.endpoint == endpoint)
            {
                let connected = session
                    .client
                    .connected(std::time::Duration::from_secs(15))
                    .await;
                // A sequencer on the LAN may have moved since this session found it (§5.1).
                if connected.is_ok() || lan.is_none() {
                    let context = crate::renewal::unanswered(&session.client);
                    return connected.map_err(|error| assembly(error, context));
                }
            }
            if let Some(session) = slot.take() {
                let _ = session.client.stop().await;
            }
        }
        let route = provisioned_route(provision, lan.as_ref()).await?;
        // The broker refuses a lapsed credential, so a due one is asked for before.
        if let Err(error) = crate::renewal::ask(self).await {
            rtk_env::log::note!(
                Warn,
                rtk_env::log::Step::Session,
                "the organization's authority gave no renewed credential",
                outcome = error.outcome()
            );
        }
        let connector = routed_connector(&route)?;
        let client = Arc::new(rtk_sdk::BrokerClient::start_bootstrap(
            self.endpoint.clone(),
            Reconnecting {
                inner: connector,
                route: Some(route.clone()),
            },
        ));
        if let Err(error) = client.connected(std::time::Duration::from_secs(15)).await {
            let context = crate::renewal::unanswered(&client);
            // Why it was refused is asked of the broker too, which takes this lock.
            drop(slot);
            return Err(crate::renewal::session_refusal(self, error, context).await);
        }
        crate::renewal::catch_up(self, &client).await?;
        self.endpoint
            .record_member_embedded_sequencer(false)
            .await
            .map_err(domain)?;
        self.observe_remote_log(&self.state_dir).await?;
        self.prepare_broker_spaces(&client).await?;
        refresh_listing(&client).await;
        client.flush();
        *slot = Some(BrokerSession::new(
            &self.endpoint,
            client,
            None,
            None,
            Some(route),
            self.partners.clone(),
        ));
        drop(slot);
        if let Err(error) = self.refresh_broker_operator_labels().await {
            rtk_env::log::note!(
                Warn,
                rtk_env::log::Step::Session,
                "initial operator statement read failed",
                outcome = error.outcome()
            );
        }
        Ok(())
    }

    /// Give members a path from their pinned root even if the operator
    /// installed several generations while the broker was stopped (§18.6).
    pub(crate) async fn sync_roots(&self, client: &rtk_sdk::BrokerClient) -> Result<()> {
        let installed = self
            .replaced
            .as_ref()
            .map_or(&[][..], |pin| pin.rotations.as_slice());
        let unserved = self
            .endpoint
            .sync_org_roots_with(client, installed)
            .await
            .map_err(domain)?;
        if installed.iter().any(|step| unserved.contains(&step.org())) {
            return Err(Error::refused(
                Outcome::NotAdmitted,
                "this broker does not serve the founder's organization",
            ));
        }
        Ok(())
    }

    async fn prepare_broker_spaces(&self, client: &rtk_sdk::BrokerClient) -> Result<()> {
        if self
            .replaced
            .as_ref()
            .is_some_and(|pin| !pin.rotations.is_empty())
        {
            self.sync_roots(client).await?;
        }
        if self.endpoint.startup_state() == rtk_sdk::StartupState::Synchronizing {
            // Publication is idempotent and does not advance a ratchet. The comparison needs
            // the broker roster even for a locally created space whose first publication failed.
            self.publish_broker_spaces(client, None).await?;
            // Generation zero has never advanced an outbound ratchet. Finish an interrupted
            // first publication/registration before comparing it; registering zero cannot
            // lower the broker's existing generation high-water mark. Every nonzero generation
            // still compares before registration, preserving §4.6 rollback detection.
            let local = self.endpoint.device_state().await.map_err(domain)?;
            if local.statement.generation == 0 {
                client.register_endpoint_state().await.map_err(domain)?;
            }
            let state = client
                .synchronize_endpoint()
                .await
                .map_err(|error| assembly(error, "endpoint startup comparison"))?;
            // A restored endpoint stays attached: it has discarded its group state and keeps
            // E2/E3 work held while the upkeep task drives its readmission and resync (§4.6).
            if !matches!(
                state,
                rtk_sdk::StartupState::Normal | rtk_sdk::StartupState::Restored
            ) {
                return Err(Error::refused(
                    Outcome::PolicyInputStale,
                    if state == rtk_sdk::StartupState::Synchronizing {
                        crate::ops::DEVICE_LOSS
                    } else {
                        "endpoint requires device readmission"
                    },
                ));
            }
        }
        let required = if self.is_service().await? {
            None
        } else {
            self.bootstrap_solo().await?.map(|pair| pair.0)
        };
        self.publish_broker_spaces(client, required).await?;
        rtk_env::failpoint!("daemon.after_space_publication").map_err(domain)?;
        // Try startup replay before accepting new effects (§4.6). A broker with stale feeds
        // must remain connected for catch-up and cursor reads; the SDK keeps execution
        // fenced by resync_pending until authenticated replay completes. Resync may advance
        // the local counter, so register its resulting state after the attempt.
        let needs_feeds = match self.endpoint.require_fresh_authority().await {
            Ok(()) => false,
            Err(rtk_sdk::SdkError::Outcome(Outcome::PolicyInputStale)) => true,
            Err(error) => return Err(domain(error)),
        };
        let feeds_ready = if needs_feeds {
            match client.refresh_authority().await {
                Ok(()) => true,
                // A space that removed this device while it was away answers `not-found` until the
                // device has read its removal, which it can only once it is attached.
                Err(
                    rtk_sdk::SdkError::Outcome(Outcome::PolicyInputStale | Outcome::NotFound)
                    | rtk_sdk::SdkError::ClocksApart,
                ) => {
                    eprintln!(
                        "rtkd: startup authority feeds are stale; execution remains suspended"
                    );
                    false
                }
                Err(error) => return Err(domain(error)),
            }
        } else {
            true
        };
        if feeds_ready {
            for space in self.endpoint.spaces().await.map_err(domain)? {
                let recovered = self
                    .endpoint
                    .complete_held_files(space, rtk_proto::MAX_BUNDLE_LEN as u64, client)
                    .await;
                if let Err(error) = recovered {
                    let outcome = rtk_types::HasOutcome::outcome(&error);
                    // Per-copy retry/quarantine is durable in the SDK (§10.1). A bad
                    // draft must not prevent attaching or serving unrelated messages.
                    eprintln!("rtkd: a queued message still waits for its files: {outcome}");
                }
            }
        }
        client.register_endpoint_state().await.map_err(domain)?;
        Ok(())
    }

    async fn publish_broker_spaces(
        &self,
        client: &rtk_sdk::BrokerClient,
        required: Option<rtk_types::SpaceId>,
    ) -> Result<()> {
        let mut result = Ok(());
        for space in self.endpoint.spaces().await.map_err(domain)? {
            if self
                .endpoint
                .uses_space_session(space)
                .await
                .map_err(domain)?
            {
                continue;
            }
            match self.endpoint.publish_space(client, space).await {
                // The space exists there, and this device is no member of it any more: it was
                // removed while it was away. That holds up no other space.
                Err(error) if error.outcome() == Outcome::PolicyDenied => {
                    rtk_env::log::note!(
                        Warn,
                        rtk_env::log::Step::Session,
                        "the broker knows a space this device is no member of",
                        space
                    );
                }
                // Try the rest even if the solo that up must return failed.
                Err(error) if required == Some(space) => {
                    result = Err(assembly(error, "solo space publication"));
                }
                Err(error) => {
                    rtk_env::log::note!(
                        Warn,
                        rtk_env::log::Step::Session,
                        "space publication failed; the session tries it again",
                        space,
                        outcome = error.outcome()
                    );
                }
                Ok(()) => {}
            }
        }
        result
    }

    /// Keep the name this principal gives itself. It stays on this device: the directory shows it
    /// only once the controller lists the principal (§13.9).
    pub fn set_display_name(&self, display_name: String) -> Result<()> {
        if display_name.trim().is_empty()
            || display_name.len() > 256
            || display_name.chars().any(char::is_control)
        {
            return Err(Error::malformed("display name"));
        }
        std::fs::write(self.state_dir.join("display-name"), display_name)?;
        Ok(())
    }

    /// Whether this principal is a service whose keys its operator holds. A solo space admits only
    /// a principal-held key custody (PRD §4.3), so a bridge has none.
    async fn is_service(&self) -> Result<bool> {
        let identity = self.endpoint.identity().await.map_err(domain)?;
        Ok(identity.credential.statement.kind == PrincipalKind::Service)
    }

    /// The space only this principal belongs to, which `rtk up` makes and returns: its solo space,
    /// or a bridge's general space of its own. There a bridge journals its posts, and there its
    /// operator, acting through its local API, creates its platform credential: as the space's
    /// creator the bridge confers on itself, by an ordinary signed authority revision (§12.1), the
    /// secret rights a solo space carries (§6.11). Needs the attached broker for a bridge.
    pub async fn own_space(&self) -> Result<(rtk_types::SpaceId, SpaceInfo)> {
        if !self.is_service().await? {
            // A device removed while away must resume its cursors even when
            // its old solo refuses publication. Only up needs a usable solo.
            // Repeat the idempotent publication here, also on a live session.
            let (space, info) = self.ensure_solo().await?;
            let client = self.sequencer().await?;
            self.endpoint
                .publish_space(&client, space)
                .await
                .map_err(|error| assembly(error, "solo space publication. Run `rtk up` again: a device that was removed from its shared solo space gets one of its own then"))?;
            return Ok((space, info));
        }
        let _guard = self.own_space.lock().await;
        let client = self.sequencer().await?;
        let directory = self.state_dir.join("bridge-role");
        rtk_ipc::ensure_secure_socket_dir(&directory)?;
        let path = directory.join("carrier");
        let known = std::fs::read_to_string(&path)
            .ok()
            .and_then(|text| text.trim().parse::<rtk_types::SpaceId>().ok());
        let space = match known {
            Some(space) if self.endpoint.space_info(space).await.is_ok() => space,
            _ => {
                let space = self
                    .endpoint
                    .create_space(
                        rtk_policy::TemplateDocument::builtin(SpaceTemplate::Team),
                        SpaceKind::Group,
                    )
                    .await
                    .map_err(|error| assembly(error, "bridge space creation"))?;
                self.publish_space(space).await?;
                std::fs::write(&path, space.to_string())?;
                space
            }
        };
        let rights = async || {
            self.endpoint
                .authority_view(space, self.principal)
                .await
                .map(|view| view.rights)
                .map_err(domain)
        };
        let secrets = ["secret:create", "secret:use"]
            .into_iter()
            .map(rtk_policy::Right::new)
            .collect::<std::result::Result<BTreeSet<_>, _>>()
            .map_err(domain)?;
        let mut held = rights().await?;
        if !secrets.is_subset(&held) {
            held.extend(secrets.iter().cloned());
            let change = self
                .endpoint
                .publish_authority(
                    space,
                    self.principal,
                    rtk_sdk::AuthorityRules {
                        rights: Some(held),
                        ..Default::default()
                    },
                )
                .await
                .map_err(|error| assembly(error, "bridge space rights"))?;
            let wait = std::time::Duration::from_secs(15);
            client.wait_accepted(change, wait).await.map_err(domain)?;
            self.endpoint
                .publish_managed_policy(&client, space)
                .await
                .map_err(domain)?;
            // The revision is in force once this endpoint reads it back in sequence.
            let deadline = tokio::time::Instant::now() + wait;
            while !secrets.is_subset(&rights().await?) {
                if tokio::time::Instant::now() >= deadline {
                    return Err(Error::refused(Outcome::TimedOut, "bridge space rights"));
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        }
        let info = self
            .endpoint
            .space_info(space)
            .await
            .map_err(|error| assembly(error, "bridge space read"))?;
        Ok((space, info))
    }

    pub fn display_name(&self) -> Result<Option<String>> {
        load_display_name(&self.state_dir)
    }

    /// Get the person's note-to-self (§6.11). Wait for the initial invitation only
    /// while the admitting computer can still send it.
    pub async fn ensure_solo(&self) -> Result<(rtk_types::SpaceId, SpaceInfo)> {
        self.bootstrap_solo().await?.ok_or_else(|| Error::refused(
            Outcome::NotAdmitted,
            "This computer is linked and waiting to join your note-to-self. Keep both daemons running and check `rtk airlock list`. If the invitation ended, run `rtk invite SPACE PRINCIPAL` with the solo space and your own ID on the first computer.",
        ))
    }

    async fn bootstrap_solo(&self) -> Result<Option<(rtk_types::SpaceId, SpaceInfo)>> {
        let mut solo = Vec::new();
        let mut unreadable = None;
        let (spaces, known) = self
            .endpoint
            .note_spaces()
            .await
            .map_err(|error| assembly(error, "solo space listing"))?;
        for space in spaces {
            match self.endpoint.space_info(space).await {
                Ok(info) => solo.push((space, info)),
                Err(error) => {
                    rtk_env::log::note!(
                        Warn,
                        rtk_env::log::Step::Session,
                        "a solo space cannot be read; another one is taken where there is one",
                        space,
                        outcome = error.outcome()
                    );
                    unreadable = Some(error);
                }
            }
        }
        if let Some(shared) = solo.into_iter().min_by_key(|(space, info)| {
            (
                std::cmp::Reverse(info.devices.len()),
                info.name != info.template.id(),
                *space,
            )
        }) {
            return Ok(Some(shared));
        }
        if let Some(error) = unreadable {
            return Err(assembly(error, "solo space read"));
        }
        // Look at the original admission. A rotated key names this device itself.
        if !known {
            let active = self
                .endpoint
                .identity_devices(self.principal())
                .await
                .map_err(domain)?;
            if active.iter().any(|entry| {
                let cert = &entry.statement;
                cert.device == self.device()
                    && matches!(cert.admitted_by, rtk_proto::Admitter::Device(id)
                        if id != cert.device && active.iter().any(|other| other.statement.device == id))
            }) {
                return Ok(None);
            }
        }
        let space = self
            .endpoint
            .create_space(
                rtk_policy::TemplateDocument::builtin(SpaceTemplate::Solo),
                SpaceKind::Solo,
            )
            .await
            .map_err(|error| assembly(error, "solo space creation"))?;
        let info = self
            .endpoint
            .space_info(space)
            .await
            .map_err(|error| assembly(error, "solo space read"))?;
        Ok(Some((space, info)))
    }
}

/// Build a pinned outbound WSS connector with HTTPS fallback for a public remote-broker provision. The endpoint,
/// private CA and address allowlist are public trust configuration; no endpoint key material is
/// accepted. This is the same construction used by [`EndpointRuntime::start_remote_broker`].
pub fn remote_connector(
    endpoint: &str,
    ca: Vec<u8>,
    addresses: Vec<IpAddr>,
) -> Result<rtk_sdk::WssConnector> {
    routed_connector(&RemoteRoute {
        discovery: None,
        endpoint: endpoint.to_owned(),
        ca,
        addresses,
        behind_proxy: false,
        identity: None,
    })
}

fn routed_connector(route: &RemoteRoute) -> Result<rtk_sdk::WssConnector> {
    let destination = rtk_net::Destination::parse(&route.endpoint).map_err(domain)?;
    let path = url::Url::parse(&route.endpoint)
        .map_err(|_| Error::malformed("remote broker endpoint"))?
        .path()
        .to_owned();
    if destination.protocol() != rtk_net::Protocol::Wss
        || path != "/v1/ws"
        || route.ca.len() > 64 * 1024
    {
        return Err(Error::malformed("remote broker endpoint"));
    }
    let network = dial_network(route, &destination)?;
    Ok(rtk_sdk::WssConnector::new(
        network,
        destination,
        rtk_net::Limits {
            request_bytes: rtk_proto::MAX_FRAME_LEN,
            response_bytes: rtk_proto::MAX_FRAME_LEN,
            ..Default::default()
        },
    )
    .behind_proxy(route.behind_proxy))
}

fn dial_network(
    route: &RemoteRoute,
    destination: &rtk_net::Destination,
) -> Result<rtk_net::Network> {
    let https = rtk_sdk::WssConnector::https_destination(destination).map_err(domain)?;
    let roots = trust_roots(route.ca.clone());
    provisioned_network(
        &[
            (destination.clone(), route.addresses.clone()),
            (https, route.addresses.clone()),
        ],
        roots,
        route.identity.as_deref(),
    )
}

// Keep the SDK driver, queue and session cleanup across a change of network.
struct Reconnecting {
    inner: rtk_sdk::WssConnector,
    route: Option<RemoteRoute>,
}

impl rtk_sdk::Connector for Reconnecting {
    type Transport = rtk_sdk::WssTransport;

    fn required_proven(&self) -> &[rtk_types::CapabilityId] {
        self.inner.required_proven()
    }

    async fn connect(&mut self) -> rtk_sdk::Result<(Self::Transport, Option<[u8; 32]>)> {
        let first = self.inner.connect().await;
        let Some(route) = &mut self.route else {
            return first;
        };
        let Some(discovery) = &route.discovery else {
            return first;
        };
        if first.is_ok() {
            return first;
        }
        let addresses = discovery
            .lan
            .find(&discovery.destination, &route.ca)
            .await
            .unwrap_or_else(|error| {
                rtk_env::log::note!(
                    Warn,
                    rtk_env::log::Step::Discovery,
                    "LAN rediscovery failed",
                    outcome = error.outcome()
                );
                None
            })
            .unwrap_or_else(|| discovery.fallback.clone());
        if addresses == route.addresses {
            return first;
        }
        route.addresses = addresses;
        let network = dial_network(route, &discovery.destination)
            .map_err(|_| rtk_sdk::SdkError::Invalid("LAN route"))?;
        self.inner.replace_network(network);
        discovery.current.send_replace(route.addresses.clone());
        self.inner.connect().await
    }
}

/// The network for one operator-provisioned origin.
pub(crate) fn pinned_network(
    destination: &rtk_net::Destination,
    ca: Vec<u8>,
    addresses: Vec<IpAddr>,
    identity: Option<&rtk_net::tls::TlsIdentity>,
) -> Result<rtk_net::Network> {
    provisioned_network(
        &[(destination.clone(), addresses)],
        trust_roots(ca),
        identity,
    )
}

fn trust_roots(ca: Vec<u8>) -> rtk_net::tls::TrustRoots {
    if ca.is_empty() {
        rtk_net::tls::TrustRoots::Public
    } else {
        rtk_net::tls::TrustRoots::Private(vec![ca.into()])
    }
}

/// A network that reaches exactly these destinations: one with addresses at those alone, wherever
/// they are, and one without at the public addresses its name resolves to.
pub(crate) fn provisioned_network(
    destinations: &[(rtk_net::Destination, Vec<IpAddr>)],
    roots: rtk_net::tls::TrustRoots,
    identity: Option<&rtk_net::tls::TlsIdentity>,
) -> Result<rtk_net::Network> {
    let mut policy = rtk_net::NetworkPolicy::default();
    policy.allowed_ports.clear();
    let mut pinned = std::collections::BTreeMap::new();
    for (destination, addresses) in destinations {
        if addresses.len() > 16 {
            return Err(Error::malformed("provisioned addresses"));
        }
        policy
            .allowed_ports
            .insert((destination.protocol(), destination.port()));
        if addresses.is_empty() {
            continue;
        }
        policy
            .internal_destinations
            .push(rtk_net::InternalDestination {
                origin: destination.origin().clone(),
                addresses: addresses.iter().copied().collect::<BTreeSet<_>>(),
            });
        pinned.insert(destination.host().to_owned(), addresses.clone());
    }
    let tls = rtk_net::tls::ClientTls::new(roots, None, identity, Arc::new(rtk_env::SystemClock))
        .map_err(domain)?;
    let system = rtk_net::SystemDns::new().map_err(domain)?;
    Ok(rtk_net::Network::new(
        policy,
        Arc::new(PinnedDns { pinned, system }),
        tls,
    ))
}

/// Public pin available while the daemon owns its key store.
pub(crate) fn partner_anchor(state: &Path) -> Result<Option<rtk_sdk::local_broker::TrustAnchor>> {
    if let Some(provision) = load_remote_provision(state)? {
        return Ok(Some(provision.anchor));
    }
    if let Some(anchor) = crate::founded_root::replaced_anchor(state)? {
        return Ok(Some(anchor));
    }
    let bytes = match std::fs::read(state.join("endpoint-bootstrap.rce")) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let bootstrap: PublicBootstrap =
        rtk_codec::from_slice(&bytes).map_err(|_| Error::malformed("endpoint bootstrap"))?;
    if load_org(&state.join(ORG_FILE))? != bootstrap.anchor.org {
        return Err(Error::malformed("organization of endpoint bootstrap"));
    }
    Ok(Some(bootstrap.anchor))
}

/// The program that runs an extension's process. A host program of the library has none, so the
/// extensions of an endpoint it opened stay unavailable there and nobody is told otherwise.
fn extension_host() -> Option<PathBuf> {
    crate::process::program()
        .inspect_err(|error| {
            rtk_env::log::note!(
                Refused,
                rtk_env::log::Step::Extension,
                "provisioned extensions need the daemon's process",
                outcome = error.outcome()
            );
        })
        .ok()
}

pub(crate) fn load_remote_provision(state_dir: &Path) -> Result<Option<RemoteBrokerProvision>> {
    let path = state_dir.join("remote-broker.rce");
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    decode_remote_provision(&bytes).map(Some)
}

pub(crate) fn decode_remote_provision(bytes: &[u8]) -> Result<RemoteBrokerProvision> {
    let provision: RemoteBrokerProvision =
        rtk_codec::from_slice(bytes).map_err(Error::unreadable("remote broker provisioning"))?;
    provision.validate().map_err(domain)?;
    Ok(provision)
}

/// A listed card says what it must disclose now. An edit never lists (§13.9), so a principal
/// nobody listed stays out of the directory.
async fn refresh_listing(client: &rtk_sdk::BrokerClient) {
    if let Err(error) = client.edit_listing(rtk_sdk::CardEdit::default()).await
        && error.outcome() != Outcome::NotFound
    {
        rtk_env::log::note!(
            Warn,
            rtk_env::log::Step::Session,
            "listed card not refreshed",
            outcome = error.outcome()
        );
    }
}

fn load_display_name(state_dir: &Path) -> Result<Option<String>> {
    let path = state_dir.join("display-name");
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let display_name = String::from_utf8(bytes).map_err(|_| Error::malformed("display name"))?;
    if display_name.trim().is_empty()
        || display_name.len() > 256
        || display_name.chars().any(char::is_control)
    {
        return Err(Error::malformed("display name"));
    }
    Ok(Some(display_name))
}

/// Why `step` of opening an installation failed, for the person whose daemon does not start. Only
/// for errors that repeat no input: the stores say what the file or the database refused.
fn opening<E: rtk_types::HasOutcome + std::fmt::Display>(
    step: &'static str,
) -> impl Fn(E) -> Error {
    move |error| Error::Explained {
        outcome: error.outcome(),
        reason: format!("{step}: {error}"),
    }
}

fn first_identity(error: impl rtk_types::HasOutcome) -> Error {
    assembly(error, "this installation's first identity")
}

fn domain(error: impl rtk_types::HasOutcome) -> Error {
    Error::refused(error.outcome(), "endpoint assembly")
}

pub(crate) fn assembly(error: impl rtk_types::HasOutcome, context: &'static str) -> Error {
    match error.explanation() {
        Some(_) => crate::ops::domain(error),
        None => Error::refused(error.outcome(), context),
    }
}

/// Provisioned names lead to their provisioned addresses, and every other name to what the
/// system resolves.
struct PinnedDns {
    pinned: std::collections::BTreeMap<String, Vec<IpAddr>>,
    system: rtk_net::SystemDns,
}

impl rtk_net::Dns for PinnedDns {
    fn resolve<'a>(
        &'a self,
        host: &'a str,
    ) -> Pin<Box<dyn Future<Output = std::result::Result<Vec<IpAddr>, rtk_net::Error>> + Send + 'a>>
    {
        match self.pinned.get(host) {
            Some(addresses) => Box::pin(std::future::ready(Ok(addresses.clone()))),
            None => self.system.resolve(host),
        }
    }
}

/// The operations every endpoint of this build can execute. Notify and bridge deliveries are
/// typed requests like every other external effect; their operations, with each platform's
/// declared E3 stance, must be registered before the endpoint opens (PRD §10.6).
fn builtin_operations() -> Result<OperationRegistry> {
    #[cfg_attr(not(feature = "notify"), expect(unused_mut))]
    let mut operations = OperationRegistry::core();
    #[cfg(feature = "notify")]
    for platform in rtk_bridges::Platform::ORDER {
        for descriptor in rtk_bridges::outbound::operation_descriptors(platform).map_err(domain)? {
            operations.register(descriptor).map_err(domain)?;
        }
    }
    #[cfg(all(any(unix, windows), feature = "notify"))]
    for descriptor in crate::webhooks::operation_descriptors()? {
        operations.register(descriptor).map_err(domain)?;
    }
    Ok(operations)
}

const KEY_STORE: &str = "this installation's key store";
const BROKER_KEYS: &str = "the keys of this installation's own broker";
const RECORDS: &str = "this installation's records";

pub(crate) fn open_keystore(state_dir: &Path) -> Result<Arc<FileKeyStore>> {
    let key_dir = state_dir.join("endpoint");
    rtk_ipc::ensure_secure_socket_dir(&key_dir)?;
    FileKeyStore::open_device(&key_dir.join("keys.rce"))
        .map(Arc::new)
        .map_err(opening(KEY_STORE))
}

async fn open_endpoint(
    state_dir: &Path,
    keystore: &Arc<FileKeyStore>,
    trust: TrustAnchors,
    operations: OperationRegistry,
    clock: Arc<dyn Clock>,
) -> Result<Endpoint> {
    let pool = ComputePool::new(
        NonZeroUsize::new(2).ok_or_else(|| Error::malformed("compute workers"))?,
        NonZeroUsize::new(64).ok_or_else(|| Error::malformed("compute queue"))?,
    )
    .map_err(domain)?;
    Endpoint::open_or_create(
        EndpointStore::open(state_dir.join("endpoint.db")).map_err(opening(RECORDS))?,
        EndpointConfig {
            keystore: keystore.clone(),
            clock,
            rng: Box::new(OsRng),
            pool: Arc::new(pool),
            profiles: ApprovedProfiles::of_this_build(),
            trust,
            operations,
            wake: rtk_sdk::WakeLimits::default(),
        },
    )
    .await
    .map_err(|error| match error {
        rtk_sdk::SdkError::Store(error) => opening(RECORDS)(error),
        rtk_sdk::SdkError::KeyStore(error) => opening(KEY_STORE)(error),
        error => assembly(error, RECORDS),
    })
}

pub(crate) fn signing_key(store: &dyn KeyStore, name: &str, class: KeyClass) -> Result<SigningKey> {
    if let Some(key) = store.signing_key(name).map_err(opening(KEY_STORE))? {
        return Ok(key);
    }
    let mut rng = OsRng;
    let key = SigningKey::generate(&mut rng, class);
    store
        .put_signing_key(name, &key)
        .map_err(opening(KEY_STORE))?;
    Ok(key)
}

fn load_org(path: &Path) -> Result<OrgId> {
    match std::fs::read(path) {
        Ok(bytes) => {
            return Ok(OrgId::from_bytes(
                bytes
                    .try_into()
                    .map_err(|_| Error::malformed("org id file"))?,
            ));
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    use rand_core::RngCore;
    use std::io::Write;
    let mut bytes = [0; 16];
    OsRng
        .try_fill_bytes(&mut bytes)
        .map_err(|_| Error::refused(rtk_types::Outcome::Failed, "org identity entropy"))?;
    let org = OrgId::from_bytes(bytes);
    let mut file = rtk_crypto::private_fs::create(path)?;
    file.write_all(org.as_bytes())?;
    file.sync_all()?;
    Ok(org)
}
