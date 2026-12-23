//! File configuration and standalone process ownership. Configuration contains public trust
//! documents and paths; credentials and private keys are read only from private stores/files.
use crate::{
    AuthStore, CustodianProcess, Declaration, DelegateRegistration, Error, Gateway, Result,
};
use rtk_sdk::services::{
    crypto::{self, ComputePool, VerifyingKey},
    env::{Clock, SystemClock},
    identity::OrgRoot,
    kt, mls, net, policy,
    proto::Signed,
    store::EndpointStore,
    types::{HasOutcome, OrgId, Outcome},
};
use rtk_sdk::{
    AuthorityFeeds, BrokerClient, Endpoint, EndpointConfig, Identity, KtTrust, PrincipalFacts,
    StartupState, TrustAnchors, WssConnector,
};
use rustls::pki_types::{CertificateDer, pem::PemObject};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use zeroize::Zeroizing;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustConfig {
    pub kt_origin: String,
    pub kt_key: kt::TransparencyPublicKey,
    pub kt_vrf: kt::VrfPublicKey,
    pub witnesses: kt::WitnessPolicy,
    pub org_roots: Vec<(OrgId, VerifyingKey)>,
    pub broker_key: VerifyingKey,
    pub release_signers: Vec<VerifyingKey>,
    pub profiles: Vec<Signed<mls::ProfileRegistry>>,
    pub profile_threshold: usize,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegateFile {
    pub registration: DelegateRegistration,
    pub token_file: PathBuf,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LinkFile {
    pub creation: PathBuf,
    pub credential: PathBuf,
    pub delegate: DelegateFile,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayConfig {
    pub state: PathBuf,
    /// Operator's registered device identity for this gateway's managed custodian.
    /// Required for daemon management; standalone configurations remain compatible.
    #[serde(default)]
    pub custodian_device: Option<rtk_sdk::services::types::DeviceId>,
    pub listen: SocketAddr,
    pub origin: String,
    pub operator_key: VerifyingKey,
    pub declaration: Option<Signed<Declaration>>,
    pub tls_certificate: PathBuf,
    pub tls_key: PathBuf,
    #[cfg(feature = "acme")]
    pub acme: Option<net::renewal::AcmeConfig>,
    #[cfg(not(feature = "acme"))]
    pub acme: Option<serde_json::Value>,
    pub broker_url: String,
    pub broker_ca: Option<PathBuf>,
    /// Explicit operator allowlist for private broker addresses; never a TLS bypass.
    #[serde(default)]
    pub broker_internal_addresses: BTreeSet<IpAddr>,
    pub trust: TrustConfig,
    pub identity: PathBuf,
    pub principals: Vec<PathBuf>,
    pub feeds: PathBuf,
    #[serde(default)]
    pub burn_heads: Vec<PathBuf>,
    #[serde(default)]
    pub posture: Option<PathBuf>,
    #[serde(default)]
    pub delegates: Vec<DelegateFile>,
    #[serde(default)]
    pub links: Vec<LinkFile>,
    /// The pinned release authority whose records can classify an assistant (§25 A1).
    #[serde(default)]
    pub release_trust: Option<kt::ReleaseTrust>,
    /// [`crate::classification::ExaminationRecord`] files, imported at start before the
    /// delegates that depend on them.
    #[serde(default)]
    pub examinations: Vec<PathBuf>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum BurnFeedDocument {
    Head(Signed<rtk_sdk::services::retention::feed::BurnFeedHead>),
    Batch {
        entries: Vec<rtk_sdk::BurnFeedEntry>,
        head: Signed<rtk_sdk::services::retention::feed::BurnFeedHead>,
    },
}
async fn refresh_feeds(
    endpoint: &Endpoint,
    pool: &Arc<ComputePool>,
    feeds: PathBuf,
    burns: Vec<PathBuf>,
) -> Result<()> {
    let value = pool
        .submit(move || public_file::<Signed<AuthorityFeeds>>(&feeds))?
        .await??;
    endpoint.apply_feeds(value).await?;
    for path in burns {
        let document = pool
            .submit(move || public_file::<BurnFeedDocument>(&path))?
            .await??;
        let (entries, head) = match document {
            BurnFeedDocument::Head(head) => (Vec::new(), head),
            BurnFeedDocument::Batch { entries, head } => (entries, head),
        };
        endpoint
            .apply_burn_feed(head.statement.space, entries, head)
            .await?;
    }
    Ok(())
}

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
fn private_file(path: &Path) -> Result<Zeroizing<Vec<u8>>> {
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
async fn endpoint(
    config: &GatewayConfig,
    pool: Arc<ComputePool>,
    clock: Arc<dyn Clock>,
) -> Result<Endpoint> {
    crate::custodian::secure_dir(&config.state)?;
    let path = config.state.join("endpoint-keys");
    let keys = pool
        .submit(move || crate::custodian::keystore(&path))?
        .await??;
    let trust = &config.trust;
    let profiles = mls::ApprovedProfiles::verify(
        &trust.profiles,
        &trust.release_signers,
        trust.profile_threshold,
        None,
    )
    .map_err(|e| Error::from(e.outcome()))?;
    let config_endpoint = EndpointConfig {
        keystore: keys,
        clock,
        rng: Box::new(crypto::OsRng),
        pool: pool.clone(),
        profiles,
        trust: TrustAnchors {
            kt: KtTrust {
                origin: trust.kt_origin.clone(),
                log_key: trust.kt_key.clone(),
                vrf: trust.kt_vrf,
                witnesses: trust.witnesses.clone(),
            },
            org_roots: trust
                .org_roots
                .iter()
                .map(|(org, key)| OrgRoot::new(*org, *key))
                .collect(),
            broker: trust.broker_key,
            release_signers: trust.release_signers.clone(),
        },
        operations: policy::OperationRegistry::core(),
        wake: Default::default(),
    };
    let path = config.state.join("endpoint.db");
    let exists = path.exists();
    let store = pool.submit(move || EndpointStore::open(path))?.await??;
    if exists {
        Ok(Endpoint::open(store, config_endpoint).await?)
    } else {
        Ok(Endpoint::create(store, config_endpoint).await?)
    }
}
pub async fn initialize(config: GatewayConfig) -> Result<serde_json::Value> {
    let pool = Arc::new(ComputePool::new(
        2.try_into().map_err(|_| Error::from(Outcome::Malformed))?,
        128.try_into()
            .map_err(|_| Error::from(Outcome::Malformed))?,
    )?);
    let endpoint = endpoint(&config, pool, Arc::new(SystemClock)).await?;
    Ok(
        serde_json::json!({"device":endpoint.device(),"device_key":endpoint.device_key(),"instruction":"Enroll this device through the identity authority with operated-by gateway custody, then provide its signed identity and principal facts."}),
    )
}
pub async fn run(config: GatewayConfig) -> Result<()> {
    run_owned(config, None).await
}

/// Management is available only over the private pipes inherited from the daemon.
pub async fn run_managed(path: &Path) -> Result<()> {
    let mut parent = crate::management::Parent::open().await?;
    let result = match load(path) {
        Ok(config) => run_owned(config, Some(&mut parent)).await,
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

async fn run_owned(
    config: GatewayConfig,
    mut parent: Option<&mut crate::management::Parent>,
) -> Result<()> {
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let declaration = config.declaration.as_ref().ok_or_else(|| {
        Error::new(
            Outcome::PolicyDenied,
            "operator-and-infrastructure declaration required",
        )
    })?;
    Declaration::verify(
        Some(declaration),
        &config.operator_key,
        declaration.statement.principal,
        clock.now(),
    )?;
    if let Some(parent) = parent.as_ref()
        && (parent.start.operator != declaration.statement.operator.to_string()
            || parent.start.infrastructure != declaration.statement.infrastructure
            || parent.start.listen != config.listen
            || Some(parent.start.custodian) != config.custodian_device)
    {
        return Err(Error::new(
            Outcome::PolicyDenied,
            "gateway request does not match provisioned declaration",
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
    let pool = Arc::new(ComputePool::new(
        2.try_into().map_err(|_| Error::from(Outcome::Malformed))?,
        128.try_into()
            .map_err(|_| Error::from(Outcome::Malformed))?,
    )?);
    let endpoint = endpoint(&config, pool.clone(), clock.clone()).await?;
    let identity: Identity = public_file(&config.identity)?;
    if endpoint.startup_state() == StartupState::NotEnrolled {
        endpoint.install_identity(identity).await?;
    }
    for path in &config.principals {
        endpoint
            .record_principal(public_file::<PrincipalFacts>(path)?)
            .await?;
    }
    if let Some(path) = &config.posture {
        endpoint.record_posture(public_file(path)?).await?;
    }
    endpoint
        .apply_feeds(public_file::<Signed<AuthorityFeeds>>(&config.feeds)?)
        .await?;
    let destination =
        net::Destination::parse(&config.broker_url).map_err(|e| Error::from(e.outcome()))?;
    let roots = if let Some(path) = &config.broker_ca {
        let pem = std::fs::read(path).map_err(|_| Error::from(Outcome::NotFound))?;
        net::tls::TrustRoots::Private(
            CertificateDer::pem_slice_iter(&pem)
                .collect::<std::result::Result<Vec<_>, _>>()
                .map_err(|_| Error::from(Outcome::Malformed))?,
        )
    } else {
        net::tls::TrustRoots::Public
    };
    let tls = net::tls::ClientTls::new(roots, None, None, clock.clone())
        .map_err(|e| Error::from(e.outcome()))?;
    let mut policy = net::NetworkPolicy::default();
    policy
        .allowed_ports
        .insert((net::Protocol::Wss, destination.port()));
    policy.allowed_origins.insert(destination.origin().clone());
    if !config.broker_internal_addresses.is_empty() {
        policy.internal_destinations.push(net::InternalDestination {
            origin: destination.origin().clone(),
            addresses: config.broker_internal_addresses.clone(),
        });
    }
    let network = net::Network::new(
        policy,
        Arc::new(
            net::SystemDns::new()
                .map_err(|e| Error::new(e.outcome(), "system resolver unavailable"))?,
        ),
        tls,
    );
    let client = Arc::new(BrokerClient::start_gateway(
        endpoint.clone(),
        WssConnector::new(
            network,
            destination,
            net::Limits {
                request_bytes: rtk_sdk::services::proto::MAX_FRAME_LEN,
                response_bytes: rtk_sdk::services::proto::MAX_FRAME_LEN,
                ..Default::default()
            },
        ),
    ));
    client.connected(Duration::from_secs(30)).await?;
    if endpoint.startup_state() == StartupState::Synchronizing
        && client.synchronize_gateway().await? != StartupState::Normal
    {
        return Err(Outcome::PolicyStaleSyncRequired.into());
    }
    client.synchronize_gateway_evidence().await?;
    for path in &config.burn_heads {
        let document: BurnFeedDocument = public_file(path)?;
        let (entries, head) = match document {
            BurnFeedDocument::Head(head) => (Vec::new(), head),
            BurnFeedDocument::Batch { entries, head } => (entries, head),
        };
        endpoint
            .apply_burn_feed(head.statement.space, entries, head)
            .await?;
    }
    endpoint.complete_resync().await?;
    client.register_gateway_state().await?;
    endpoint
        .require_fresh_authority()
        .await
        .map_err(|e| Error::new(e.outcome(), "gateway authority feeds are stale"))?;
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
    for delegate in &config.delegates {
        let token = private_file(&delegate.token_file)?;
        let token = policy::CapabilityToken::from_bytes(token.to_vec())
            .map_err(|e| Error::from(e.outcome()))?;
        auth.register(delegate.registration.clone(), token).await?;
    }
    let listener = tokio::net::TcpListener::bind(config.listen)
        .await
        .map_err(|_| Error::new(Outcome::Failed, "gateway listener unavailable"))?;
    let address = listener
        .local_addr()
        .map_err(|_| Error::from(Outcome::Failed))?;
    for link in &config.links {
        let token = private_file(&link.delegate.token_file)?;
        auth.register(
            link.delegate.registration.clone(),
            policy::CapabilityToken::from_bytes(token.to_vec())
                .map_err(|e| Error::from(e.outcome()))?,
        )
        .await?;
    }
    let executable = std::env::current_exe().map_err(|_| Error::from(Outcome::Failed))?;
    let custodian = CustodianProcess::spawn(
        &executable,
        &config.state.join("custodian"),
        declaration.statement.principal,
    )
    .await?;
    let custody = custodian.client();
    let gateway = match Gateway::new(
        endpoint,
        client.clone(),
        auth,
        config.declaration.clone(),
        config.operator_key,
        config.origin.clone(),
        clock,
        custody,
        pool,
    )
    .await
    {
        Ok(g) => Arc::new(g),
        Err(e) => {
            custodian.shutdown().await;
            return Err(e);
        }
    };
    let install_result: Result<()> = async {
        for link in &config.links {
            let creation = public_file(&link.creation)?;
            let credential = private_file(&link.credential)?;
            let credential = Zeroizing::new(
                String::from_utf8(credential.to_vec())
                    .map_err(|_| Error::from(Outcome::Malformed))?,
            );
            let installed = client.import_gateway_link(creation, credential).await?;
            let token = private_file(&link.delegate.token_file)?;
            let registration = &link.delegate.registration;
            let context = rtk_sdk::DelegateContext::new(
                registration.principal,
                policy::CapabilityToken::from_bytes(token.to_vec())
                    .map_err(|e| Error::from(e.outcome()))?,
                registration.holder,
                true,
                rtk_sdk::services::types::RequestId::from_bytes([0; 16]),
            );
            gateway
                .install_link(
                    installed,
                    context,
                    registration.assistant.clone(),
                    registration.services.clone(),
                    EndpointStore::open(config.state.join("link-reads.db"))?,
                    config.trust.broker_key,
                )
                .await?;
        }
        Ok(())
    }
    .await;
    if let Err(error) = install_result {
        custodian.shutdown().await;
        return Err(error);
    }
    if let Some(parent) = parent.as_mut() {
        let result = crate::management::view(&gateway).await;
        if let Err(error) = parent
            .send(rtk_sdk::services::api::OperationId::GatewayStart, result)
            .await
        {
            custodian.shutdown().await;
            return Err(error);
        }
        parent.started = true;
    } else {
        println!(
            "{}",
            serde_json::json!({"listening":address,"operator":gateway.declaration.operator,"reach":"R1","evidence":"unproven in this build","enforcement":"X0","wake":"none"})
        );
    }
    let shutdown = tokio_util::sync::CancellationToken::new();
    let mut tasks = tokio::task::JoinSet::new();
    let feed_endpoint = gateway.endpoint.clone();
    let feed_pool = gateway.pool.clone();
    let feed_path = config.feeds.clone();
    let burn_paths = config.burn_heads.clone();
    let handoffs = config.state.join("delegate-handoffs");
    let feed_stop = shutdown.clone();
    tasks.spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(1));
        loop {
            tokio::select! {
                _ = feed_stop.cancelled() => break,
                _ = interval.tick() => {
                    let directory = handoffs.clone();
                    let now = feed_endpoint.now();
                    if let Ok(pending) = feed_pool.submit(move || crate::management::sweep_handoffs(&directory, now)) {
                        let _ = pending.await;
                    }
                    // Failed refreshes never fabricate freshness or demote assistants. The
                    // SDK's gates close operations when the signed inputs lapse.
                    let _ = refresh_feeds(
                        &feed_endpoint, &feed_pool, feed_path.clone(), burn_paths.clone()
                    ).await;
                }
            }
        }
        Ok(())
    });
    #[cfg(feature = "acme")]
    if let Some(renewal) = renewal {
        let stop = shutdown.clone();
        tasks.spawn(async move {
            renewal.run(stop).await;
            Ok(())
        });
    }
    tasks.spawn(
        gateway
            .clone()
            .serve_tls(listener, server_tls, shutdown.clone()),
    );
    let mut custodian = custodian;
    let result = tokio::select! {
        result = async {
            match parent.as_mut() {
                Some(parent) => parent.serve(&gateway, &config).await,
                None => std::future::pending().await,
            }
        } => result,
        joined=tasks.join_next()=>joined.unwrap_or(Ok(Ok(()))).unwrap_or_else(|_|Err(Error::from(Outcome::Failed))),
        _=tokio::signal::ctrl_c()=>Ok(()),
        _=custodian.child.wait()=>Err(Error::new(Outcome::TargetUnavailable,"required custodian exited")),
    };
    shutdown.cancel();
    while tasks.join_next().await.is_some() {}
    custodian.shutdown().await;
    drop(gateway);
    if let Ok(client) = Arc::try_unwrap(client) {
        client.close().await;
    }
    if let Some(parent) = parent.as_mut()
        && parent.stopped
        && result.is_ok()
    {
        parent
            .send(
                rtk_sdk::services::api::OperationId::GatewayStop,
                Ok(serde_json::json!({})),
            )
            .await?;
    }
    result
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
