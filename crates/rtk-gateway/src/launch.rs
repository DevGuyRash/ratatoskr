//! The gateway's configuration and the process that serves it (PRD §17.4, B2). Configuration
//! holds names and paths, never a credential or a private key.
use crate::{
    AuthStore, CustodianProcess, DelegateRegistration, Error, Gateway, Result, control,
    session::{self, report},
    setup::{self, Installation},
};
use rtk_sdk::services::{
    crypto, kt, net, policy,
    store::EndpointStore,
    types::{HasOutcome, KeyCustody, Outcome},
};
use rtk_sdk::{BrokerClient, JoinDriver, StartupState};
use serde::{Deserialize, Serialize};
use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegateFile {
    pub registration: DelegateRegistration,
    pub token_file: PathBuf,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LinkFile {
    /// The creation its creator signed, as `rtk link create` prints it.
    pub creation: PathBuf,
    /// A private file with the `Authorization` value its readers send.
    pub credential: PathBuf,
    /// The assistant the link is for, if it reads through one that has to be examined.
    #[serde(default)]
    pub assistant: Option<crate::classification::Assistant>,
    /// Services besides the gateway that see what the link's readers fetch (§13.6).
    #[serde(default)]
    pub services: Vec<crate::DelegateService>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayConfig {
    /// Private directory of everything the gateway keeps for itself.
    pub state: PathBuf,
    /// Omit for the bundled SC-3 process. Class comes only from signed evidence and KT.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custodian: Option<rtk_sdk::services::custodian::RemoteConfig>,
    pub listen: SocketAddr,
    /// The public `https` origin that delegates use.
    pub origin: String,
    pub tls_certificate: PathBuf,
    pub tls_key: PathBuf,
    #[cfg(feature = "acme")]
    #[serde(default)]
    pub acme: Option<net::renewal::AcmeConfig>,
    #[cfg(not(feature = "acme"))]
    #[serde(default)]
    pub acme: Option<serde_json::Value>,
    /// The organization's connection file: its root, broker, transparency log and witnesses
    /// (`connection.toml`).
    pub connection: PathBuf,
    /// Delegates that sign their requests, provisioned with a capability of their own.
    #[serde(default)]
    pub delegates: Vec<DelegateFile>,
    #[serde(default)]
    pub links: Vec<LinkFile>,
    /// MCP clients that sign in with OAuth, and the delegate each of them is here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oauth: Option<OAuthConfig>,
    /// The pinned release authority whose records can classify an assistant (§25 A1).
    #[serde(default)]
    pub release_trust: Option<kt::ReleaseTrust>,
    /// [`crate::classification::ExaminationRecord`] files, imported at start before the
    /// delegates that depend on them.
    #[serde(default)]
    pub examinations: Vec<PathBuf>,
}

/// The issuer whose access tokens `/mcp` takes, and whose they are here (§4.8, §17.2). The tokens
/// name this gateway's `<origin>/mcp` as their audience and its tools as their scopes.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OAuthConfig {
    /// Exactly as the issuer writes itself in `iss`.
    pub issuer: String,
    /// Its token introspection address (RFC 7662).
    pub introspection: String,
    /// A private file with the `Authorization` value that this gateway shows there.
    pub credential: PathBuf,
    /// DER roots for an issuer whose certificate no public authority signed.
    #[serde(default)]
    pub ca: Vec<PathBuf>,
    pub clients: Vec<crate::OAuthClient>,
}

/// How often revocations and burns are read: far inside the bounds after which the SDK refuses
/// to act on them (§3.9), so a refusal means the broker was away and not that nobody asked.
const FEEDS: Duration = Duration::from_secs(5);
/// How often the transparency log, the operator statement and the members' identity journals are.
const LOG: Duration = Duration::from_secs(60);

fn public_file<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T> {
    let bytes = std::fs::read(path).map_err(|_| {
        Error::new(
            Outcome::NotFound,
            "public configuration artifact unavailable",
        )
    })?;
    if bytes.len() > 8 * 1024 * 1024 {
        return Err(Outcome::Malformed.into());
    }
    serde_json::from_slice(&bytes).map_err(|_| {
        Error::new(
            Outcome::Malformed,
            "public configuration artifact malformed",
        )
    })
}
pub(crate) fn private_file(path: &Path) -> Result<Zeroizing<Vec<u8>>> {
    use std::io::Read;
    let denied = |error: std::io::Error| {
        Error::from(if error.kind() == std::io::ErrorKind::NotFound {
            Outcome::NotFound
        } else {
            Outcome::PolicyDenied
        })
    };
    let file = crypto::private_fs::open(path).map_err(denied)?;
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(8 * 1024 * 1024 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| Error::from(Outcome::Failed))?;
    if bytes.len() > 8 * 1024 * 1024 {
        return Err(Outcome::Malformed.into());
    }
    Ok(bytes)
}
fn tls_identity(config: &GatewayConfig) -> Result<net::tls::TlsIdentity> {
    net::tls::TlsIdentity::from_files(&config.tls_certificate, &config.tls_key).map_err(|error| {
        match error.kind() {
            std::io::ErrorKind::PermissionDenied => Error::from(Outcome::PolicyDenied),
            std::io::ErrorKind::NotFound => Error::from(Outcome::NotFound),
            _ => Error::from(Outcome::Malformed),
        }
    })
}

pub async fn run(config: GatewayConfig) -> Result<()> {
    run_owned(config, None, None).await
}

/// Management is available only over the private pipes inherited from the daemon.
pub async fn run_managed(path: &Path) -> Result<()> {
    let mut parent = crate::management::Parent::open().await?;
    let result = match load(path) {
        Ok(config) => run_owned(config, Some(&mut parent), None).await,
        Err(error) => Err(error),
    };
    if let Err(error) = result {
        if !parent.started {
            parent
                .send(
                    rtk_sdk::services::api::OperationId::GatewayStart,
                    Err(error),
                )
                .await?;
            return Ok(());
        }
        return Err(error);
    }
    Ok(())
}

/// Only the installed service account uses the supervisor's channel. No file
/// or command argument selects a custodian class (§17.5).
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
fn installed_state() -> Result<&'static Path> {
    use rtk_sdk::services::ipc;
    let uid = ipc::current_user_id();
    let account = nix::unistd::User::from_name("rtk-gateway")
        .map_err(|_| Outcome::PolicyDenied)?
        .ok_or(Outcome::PolicyDenied)?;
    let state = Path::new("/var/lib/rtk-gateway");
    if uid == 0 || uid != account.uid.as_raw() {
        return Err(Outcome::PolicyDenied.into());
    }
    Ok(state)
}

/// Public recipient keys and conformance digest to be certified by the organization.
/// This alone makes no class claim. The gateway checks publication at startup.
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
pub async fn installed_evidence() -> Result<serde_json::Value> {
    evidence(installed_state()?).await
}

#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    windows
))]
pub(crate) async fn evidence(state: &Path) -> Result<serde_json::Value> {
    use rtk_sdk::services::custodian::protocol::GateCall;
    let reply =
        rtk_sdk::secret_driver::installed::exchange(state, None, GateCall::Conformance).await?;
    reply.verified.ok_or(Outcome::UnsupportedForRecipient)?;
    let digest = crate::custodian::verified_digest(&reply.identity, reply.answer, reply.verified)?;
    Ok(serde_json::json!([reply.identity, digest]))
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
pub async fn installed() -> Result<()> {
    let state = installed_state()?;
    #[cfg(target_os = "macos")]
    rtk_sdk::services::ipc::observe_service_sandbox();
    tokio::select! {
        result=run_installed(state,state)=>result,
        ()=crate::custodian::parent_closed()=>Err(Outcome::TargetUnavailable.into()),
    }
}

#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    windows
))]
pub(crate) async fn run_installed(state: &Path, channel: &Path) -> Result<()> {
    let path = state.join("gateway.json");
    if !path.try_exists().map_err(|_| Outcome::Failed)? {
        println!("{}", serde_json::json!({"provisioning":true}));
        while !path.try_exists().map_err(|_| Outcome::Failed)? {
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        }
    }
    let config = load(&path)?;
    if config.state != state || config.custodian.is_some() {
        return Err(Error::new(
            Outcome::Malformed,
            "installed gateway requires its own state and service custodian",
        ));
    }
    let peer = crate::CustodianClient::installed(channel).await?;
    run_owned(config, None, Some(peer)).await
}

async fn run_owned(
    config: GatewayConfig,
    mut parent: Option<&mut crate::management::Parent>,
    installed: Option<crate::CustodianClient>,
) -> Result<()> {
    setup::declared(&config.state)?;
    let installation = Installation::open(&config).await?;
    let declaration = installation.declaration(&config)?;
    let endpoint = installation.endpoint.clone();
    let clock = installation.clock.clone();
    let pool = installation.pool.clone();
    if let Some(parent) = parent.as_ref()
        && (parent.start.operator != declaration.operator.to_string()
            || parent.start.infrastructure != declaration.infrastructure.to_string()
            || parent.start.listen != config.listen
            || parent.start.custodian != declaration.device)
    {
        return Err(Error::new(
            Outcome::PolicyDenied,
            "gateway request does not match the recorded declaration",
        ));
    }
    if endpoint.startup_state() == StartupState::NotEnrolled {
        return Err(Error::new(
            Outcome::NotAdmitted,
            "this gateway is not enrolled",
        ));
    }
    let identity = endpoint.identity().await?.certificate.statement;
    if identity.key_custody != KeyCustody::OperatedBy(declaration.operator.clone()) {
        return Err(Error::new(
            Outcome::PolicyDenied,
            "gateway device must declare operated-by custody",
        ));
    }
    let tls_identity = if config.acme.is_some()
        && !config
            .tls_certificate
            .try_exists()
            .map_err(|_| Error::new(Outcome::NotFound, "TLS certificate metadata unavailable"))?
    {
        None
    } else {
        Some(tls_identity(&config)?)
    };
    #[cfg(feature = "acme")]
    let renewal = config
        .acme
        .clone()
        .map(|acme| {
            net::renewal::CertificateRenewal::new(acme, tls_identity.as_ref(), None, clock.clone())
        })
        .transpose()
        .map_err(|e| {
            Error::new(
                e.outcome(),
                match e.kind {
                    net::ErrorKind::AcmeStateLocked => "ACME state already has an owner",
                    net::ErrorKind::AcmeStateKey => {
                        "ACME state key missing, unreadable or not private"
                    }
                    net::ErrorKind::AcmeState => {
                        "ACME saved identity cannot be decrypted or decoded"
                    }
                    net::ErrorKind::InvalidTlsConfiguration => "ACME TLS identity or CA unusable",
                    _ => {
                        "ACME directory, domains, state directory or network configuration unusable"
                    }
                },
            )
        })?;
    #[cfg(feature = "acme")]
    let server_tls = match &renewal {
        Some(owner) => owner.tls(),
        None => net::tls::server_config(
            tls_identity
                .as_ref()
                .ok_or_else(|| Error::new(Outcome::NotFound, "TLS certificate absent"))?,
            None,
            clock.clone(),
        )
        .map_err(|e| Error::from(e.outcome()))?
        .into(),
    };
    #[cfg(not(feature = "acme"))]
    let server_tls = {
        if config.acme.is_some() {
            return Err(Outcome::CapabilityAbsent.into());
        }
        net::tls::server_config(
            tls_identity
                .as_ref()
                .ok_or_else(|| Error::new(Outcome::NotFound, "TLS certificate absent"))?,
            None,
            clock.clone(),
        )
        .map_err(|e| Error::from(e.outcome()))?
        .into()
    };
    let observer = installation.trust.observer(clock.clone())?;
    let client = session::attach(
        &endpoint,
        installation.trust.connector(clock.clone())?,
        &observer,
        &declaration.placement(),
    )
    .await?;
    let store = EndpointStore::open(config.state.join("gateway.db"))?;
    let auth = AuthStore::new(store, pool.clone(), endpoint.clone());
    for path in &config.examinations {
        let record: crate::classification::ExaminationRecord = public_file(path)?;
        // A file may stay listed after a newer record was accepted, from a file or from
        // `rtk gateway examine`.
        if !auth
            .superseded(&record.classification.assistant, &record.release)
            .await?
        {
            examine(&auth, &config, record).await?;
        }
    }
    let listener = rtk_sdk::services::ipc::listen(config.listen)
        .await
        .map_err(|_| Error::new(Outcome::Failed, "gateway listener unavailable"))?;
    let address = listener.address;
    let operator = control::bind(&config.state).await?;
    let separate = if let Some(remote) = config.custodian.clone() {
        Some(
            pool.submit(move || crate::CustodianClient::remote(&remote))?
                .await??,
        )
    } else {
        installed
    };
    let (mut child, custodian) = if let Some(peer) = separate {
        installation.state_gate(&client).await?;
        peer.refresh(&endpoint, &client).await?;
        (None, peer)
    } else {
        let executable = crate::custodian::own_program()?;
        let child = CustodianProcess::spawn(
            &executable,
            &config.state.join("custodian"),
            identity.principal,
        )
        .await?;
        let peer = child.client();
        (Some(child), peer)
    };
    let served = serve(
        &config,
        Service {
            installation: &installation,
            custodian,
            client: client.clone(),
            auth,
            declaration,
            observer,
            listener,
            address,
            operator,
            server_tls,
            #[cfg(feature = "acme")]
            renewal,
        },
        child.as_mut(),
        parent.as_deref_mut(),
    )
    .await;
    if let Some(child) = child {
        child.shutdown().await;
    }
    if let Ok(client) = Arc::try_unwrap(client) {
        client.close().await;
    }
    if let Some(parent) = parent
        && parent.stopped
        && served.is_ok()
    {
        parent
            .send(
                rtk_sdk::services::api::OperationId::GatewayStop,
                Ok(serde_json::json!({})),
            )
            .await?;
    }
    served
}

/// What a started gateway owns besides its custodian.
struct Service<'a> {
    installation: &'a Installation,
    custodian: crate::CustodianClient,
    client: Arc<BrokerClient>,
    auth: AuthStore,
    declaration: crate::Declaration,
    observer: rtk_sdk::KtSource,
    listener: rtk_sdk::services::ipc::Listening,
    address: SocketAddr,
    operator: rtk_sdk::services::ipc::PeerListener,
    server_tls: net::tls::ServerTls,
    #[cfg(feature = "acme")]
    renewal: Option<net::renewal::CertificateRenewal>,
}

async fn serve(
    config: &GatewayConfig,
    service: Service<'_>,
    child: Option<&mut CustodianProcess>,
    mut parent: Option<&mut crate::management::Parent>,
) -> Result<()> {
    let mut gateway = Gateway::new(
        service.installation.endpoint.clone(),
        service.client.clone(),
        service.auth,
        service.declaration,
        config.origin.clone(),
        service.installation.clock.clone(),
        service.custodian,
        service.installation.pool.clone(),
        service.observer,
    )
    .await?;
    gateway.oauth = crate::oauth::open(
        config.oauth.as_ref(),
        &gateway.origin,
        service.installation.clock.clone(),
    )?;
    let gateway = Arc::new(gateway);
    // The members are told of a configured delegate before it can read, like of any other.
    for delegate in &config.delegates {
        // One that expired or was revoked since is out of service; the others are not.
        let admitted = match token(&delegate.token_file) {
            Ok(token) => {
                gateway
                    .admit_delegate(delegate.registration.clone(), token)
                    .await
            }
            Err(error) => Err(error),
        };
        if let Err(error) = admitted {
            report("a configured delegate was not accepted", &error.outcome);
        }
    }
    install_links(config, &gateway, gateway.endpoint.secret_sequencer_key()).await;
    let shutdown = CancellationToken::new();
    let mut tasks = tokio::task::JoinSet::new();
    let joining = service.client.clone();
    let kt = gateway.observer.clone();
    let joins = JoinDriver::start(gateway.endpoint.clone(), move || {
        let session = (joining.clone(), Some(kt.clone()));
        async move { Some(session) }
    });
    if gateway.oauth.is_some() {
        use rtk_sdk::services::env::log::{self, Step};
        tasks.spawn(log::task(
            Step::Gateway,
            oauth_upkeep(gateway.clone(), shutdown.clone()),
        ));
    }
    tasks.spawn(identity_upkeep(gateway.clone(), shutdown.clone()));
    tasks.spawn(upkeep(
        gateway.clone(),
        config.state.join("delegate-handoffs"),
        shutdown.clone(),
    ));
    #[cfg(feature = "acme")]
    if let Some(renewal) = service.renewal {
        let stop = shutdown.clone();
        tasks.spawn(async move {
            renewal.run(stop).await;
            Ok(())
        });
    }
    tasks.spawn(gateway.clone().serve_tls(
        service.listener.socket,
        service.server_tls,
        shutdown.clone(),
    ));
    let served = async {
        if let Some(parent) = parent.as_mut() {
            let view = crate::management::view(&gateway).await;
            parent
                .send(rtk_sdk::services::api::OperationId::GatewayStart, view)
                .await?;
            parent.started = true;
        } else {
            println!(
                "{}",
                serde_json::json!({
                    "listening": service.address,
                    "principal": gateway.principal,
                    "operator": gateway.declaration.operator,
                    "infrastructure": gateway.declaration.infrastructure,
                    "reach": "R1",
                    "evidence": "unproven in this build",
                    "enforcement": "X0",
                    "custodian": gateway.custodian.class(),
                    "operator_holds_secret_values": true,
                    "wake": "none",
                })
            );
        }
        tokio::select! {
            result = async {
                match parent.as_mut() {
                    Some(parent) => parent.serve(&gateway, config).await,
                    None => std::future::pending().await,
                }
            } => result,
            // Ends when the operator asks the gateway to stop.
            stopped = control::serve(service.operator, &gateway, config) => stopped,
            // None of these ends by itself unless something is wrong.
            joined = tasks.join_next() => joined
                .unwrap_or(Ok(Ok(())))
                .unwrap_or_else(|_| Err(Error::from(Outcome::Failed))),
            _ = stop_requested() => Ok(()),
            _ = async {
                match child {
                    Some(child) => child.child.wait().await,
                    None => std::future::pending().await,
                }
            } => Err(Error::new(
                Outcome::TargetUnavailable,
                "required custodian exited",
            )),
        }
    }
    .await;
    shutdown.cancel();
    while tasks.join_next().await.is_some() {}
    joins.close().await;
    served
}

/// An interrupt at the terminal, or the service manager's request to end.
async fn stop_requested() {
    #[cfg(unix)]
    if let Ok(mut terminate) =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
    {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = terminate.recv() => {}
        }
        return;
    }
    let _ = tokio::signal::ctrl_c().await;
}

/// Journal reads can wait for a partner for every member in the round. Keep
/// them off the feed timer and drop the outstanding wait when the service stops.
/// Submitted changes are durable and the broker owns any admitted write.
async fn identity_upkeep(gateway: Arc<Gateway>, stop: CancellationToken) -> Result<()> {
    let mut failing = false;
    loop {
        let result = tokio::select! {
            () = stop.cancelled() => return Ok(()),
            result = session::identities(&gateway.endpoint, &gateway.broker) => result,
        };
        if !failing && let Err(error) = &result {
            report("member identities were not refreshed", &error.outcome);
        }
        failing = result.is_err();
        tokio::select! {
            () = stop.cancelled() => return Ok(()),
            () = tokio::time::sleep(LOG) => {}
        }
    }
}

/// A series of issuer clients can each wait a full announcement interval. Keep that
/// wait off the feed clock. A stopped renewal has granted nothing without a declaration.
async fn oauth_upkeep(gateway: Arc<Gateway>, stop: CancellationToken) -> Result<()> {
    use rtk_sdk::services::env::log::{Step, note};
    let Some(oauth) = &gateway.oauth else {
        return Ok(());
    };
    let mut failing = false;
    loop {
        let renewed = tokio::select! {
            () = stop.cancelled() => return Ok(()),
            result = oauth.renew(&gateway) => result,
        };
        if !failing && let Err(error) = &renewed {
            note!(
                Warn,
                Step::Gateway,
                "OAuth delegate renewal deferred",
                outcome = error.outcome
            );
        }
        failing = renewed.is_err();
        tokio::select! {
            () = stop.cancelled() => return Ok(()),
            () = tokio::time::sleep(FEEDS) => {}
        }
    }
}

/// Keep what every decision rests on current: revocations, burns, the transparency log, who
/// operates the host; tell members what changed about the gateway; and
/// end the delegates of a space the gateway left. A step that fails is reported and tried again
/// at its next turn. It never makes old inputs look fresh: the SDK's gates close first.
async fn upkeep(gateway: Arc<Gateway>, handoffs: PathBuf, stop: CancellationToken) -> Result<()> {
    let mut feeds = tokio::time::interval(FEEDS);
    // `session::attach` has just read the log. A second check at once could fail, and take the
    // log's head away from the first request.
    let mut log = tokio::time::interval_at(tokio::time::Instant::now() + LOG, LOG);
    for interval in [&mut feeds, &mut log] {
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    }
    let mut failing = std::collections::BTreeSet::new();
    let mut note = |what: &'static str, result: Result<()>| match result {
        Ok(()) => {
            failing.remove(what);
        }
        // Once per outage, not once per turn.
        Err(error) => {
            if failing.insert(what) {
                report(what, &error.outcome);
            }
        }
    };
    loop {
        tokio::select! {
            () = stop.cancelled() => return Ok(()),
            () = gateway.changed.notified() => {
                note("members were not told of a change", gateway.publish_inventory().await);
            }
            _ = feeds.tick() => {
                note(
                    "revocations and burns were not refreshed",
                    gateway.broker.refresh_authority().await.map_err(Error::from),
                );
                if let Some(identity) = gateway.custodian.identity() {
                    note("gateway ledger publication failed",rtk_sdk::secret_driver::drain_uses(&gateway.endpoint,&gateway.custodian,gateway.principal,identity.statement_key).await.map_err(Error::from));
                    note("gateway secret reception failed", gateway.endpoint.receive_gateway_secrets(&gateway.custodian, identity, &gateway.observer).await.map_err(Error::from));
                }
                let placement = gateway.declaration.placement();
                note(
                    "spaces were not reviewed",
                    crate::inventory::leave_unfit_spaces(&gateway.endpoint, &placement).await,
                );
                gateway.broker.flush();
                note("delegates were not reviewed", gateway.end_orphans().await);
                note("requests for work were not reviewed", gateway.auth.review_requests().await);
                note("members were not told of a change", gateway.publish_inventory().await);
                let directory = handoffs.clone();
                let now = gateway.endpoint.now();
                let swept = async {
                    gateway
                        .pool
                        .submit(move || crate::management::sweep_handoffs(&directory, now))?
                        .await?
                };
                note("expired credentials were not removed", swept.await);
            }
            _ = log.tick() => {
                let observed = session::observe(&gateway.endpoint, &gateway.observer).await;
                if observed.is_err() {
                    // A log that cannot be checked stops counting at once, and every read with it.
                    // The broker's own word on the log comes with the feeds, as at the start.
                    note(
                        "revocations and burns were not refreshed",
                        gateway.broker.refresh_authority().await.map_err(Error::from),
                    );
                }
                note("key transparency was not refreshed", observed);
                note("gateway custody was not refreshed", gateway.custodian.refresh(&gateway.endpoint, &gateway.broker).await);
                note(
                    "the organization's root was not read",
                    session::root(&gateway.endpoint, &gateway.broker).await,
                );
            }
        }
    }
}

fn token(path: &Path) -> Result<policy::CapabilityToken> {
    policy::CapabilityToken::from_bytes(private_file(path)?.to_vec())
        .map_err(|e| Error::from(e.outcome()))
}

async fn install_links(
    config: &GatewayConfig,
    gateway: &Gateway,
    broker_key: crypto::VerifyingKey,
) {
    for link in &config.links {
        if let Err(error) = install_link(config, gateway, link, broker_key).await {
            eprintln!(
                "{}",
                serde_json::json!({"warning": "a configured link was not installed",
                    "outcome": error.outcome, "reason": error.reason})
            );
        }
    }
}

async fn install_link(
    config: &GatewayConfig,
    gateway: &Gateway,
    link: &LinkFile,
    broker_key: crypto::VerifyingKey,
) -> Result<()> {
    let credential = private_file(&link.credential)?;
    let credential = Zeroizing::new(
        std::str::from_utf8(&credential)
            .map_err(|_| Error::from(Outcome::Malformed))?
            .trim_end()
            .to_owned(),
    );
    let installed = gateway
        .broker
        .import_gateway_link(public_file(&link.creation)?, credential)
        .await?;
    gateway
        .install_link(
            installed,
            link.assistant.clone(),
            link.services.clone(),
            EndpointStore::open(config.state.join("link-reads.db"))?,
            broker_key,
        )
        .await?;
    Ok(())
}

/// Accept a signed examination record under the configured release authority.
pub(crate) async fn examine(
    auth: &AuthStore,
    config: &GatewayConfig,
    record: crate::classification::ExaminationRecord,
) -> Result<()> {
    let trust = config.release_trust.clone().ok_or_else(|| {
        Error::new(
            Outcome::CapabilityAbsent,
            "no release_trust is configured to verify examination records",
        )
    })?;
    auth.record_classification(record.classification, trust, record.release)
        .await
}

pub fn load(path: &Path) -> Result<GatewayConfig> {
    public_file(path)
}
