//! The gateway's endpoint and its broker session: the same trust, start-up comparison and
//! continuous revocation, burn and key-transparency reads as any other member (PRD §4.6, §7.6,
//! §8.5), owned by the gateway's own process.
use crate::{Error, Result};
use rtk_sdk::services::{
    crypto::{self, ComputePool, KeyClass, KeyStore, SigningKey, VerifyingKey},
    env::Clock,
    mls, policy,
    proto::Signed,
    store::EndpointStore,
    types::{Generation, HasOutcome, Outcome},
};
use rtk_sdk::{
    BrokerClient, Endpoint, EndpointConfig, SdkError, StartupState, TrustAnchors, WssConnector,
    provision::Connection,
};
use std::{path::Path, sync::Arc, time::Duration};

const RELEASE_KEY: &str = "gateway-release-signer";
/// How long the first session may take to come up.
const CONNECT: Duration = Duration::from_secs(30);

/// What this gateway trusts: its organization's connection file, as the operator put it here.
pub(crate) struct Trust(Connection);

impl Trust {
    pub fn load(path: &Path) -> Result<Self> {
        let refused = |outcome| Error::new(outcome, "connection file");
        let text = std::fs::read_to_string(path).map_err(|error| {
            refused(if error.kind() == std::io::ErrorKind::NotFound {
                Outcome::NotFound
            } else {
                Outcome::PolicyDenied
            })
        })?;
        Connection::from_toml(&text)
            .map(Self)
            .map_err(|e| refused(e.outcome()))
    }

    /// What the operator compares with whoever runs the organization's server.
    pub fn fingerprint(&self) -> Result<String> {
        Ok(self.0.fingerprint()?)
    }

    pub fn broker_key(&self) -> VerifyingKey {
        self.0.broker.broker
    }

    pub fn connector(&self, clock: Arc<dyn Clock>) -> Result<WssConnector> {
        self.0
            .connector(clock)
            .map_err(|e| Error::new(e.outcome(), "broker endpoint"))
    }

    pub fn observer(&self, clock: Arc<dyn Clock>) -> Result<rtk_sdk::KtSource> {
        self.0
            .kt_source(clock)
            .map_err(|e| Error::new(e.outcome(), "key-transparency log or witness endpoint"))
    }

    /// Open this gateway's endpoint, creating its device keys on first use.
    pub async fn endpoint(
        &self,
        state: &Path,
        keys: Arc<dyn KeyStore>,
        pool: Arc<ComputePool>,
        clock: Arc<dyn Clock>,
    ) -> Result<Endpoint> {
        let release = signing_key(keys.as_ref(), RELEASE_KEY, KeyClass::ReleaseSigner)?;
        // With its generation and signers, so that this gateway can follow a rotation (§18.6), and
        // with the authority keys the organization certified again after one.
        let root = self.0.broker.anchor.org_root().map_err(|e| {
            Error::new(
                e.outcome(),
                "the organization's root in the connection file",
            )
        })?;
        let path = state.join("endpoint.db");
        let store = pool.submit(move || EndpointStore::open(path))?.await??;
        Ok(Endpoint::open_or_create(
            store,
            EndpointConfig {
                keystore: keys,
                clock,
                rng: Box::new(crypto::OsRng),
                pool,
                profiles: approved_profiles(&release)?,
                trust: TrustAnchors {
                    kt: self.0.kt.clone(),
                    org_roots: vec![root],
                    broker: self.0.broker.broker,
                    release_signers: vec![release.verifying_key()],
                },
                operations: policy::OperationRegistry::core(),
                wake: Default::default(),
            },
        )
        .await?)
    }
}

pub(crate) fn signing_key(keys: &dyn KeyStore, name: &str, class: KeyClass) -> Result<SigningKey> {
    let unavailable = |e: crypto::KeyStoreError| Error::new(e.outcome(), "gateway key store");
    if let Some(key) = keys.signing_key(name).map_err(unavailable)? {
        return Ok(key);
    }
    let key = SigningKey::generate(&mut crypto::OsRng, class);
    keys.put_signing_key(name, &key).map_err(unavailable)?;
    Ok(key)
}

/// This installation's own approval of the one MLS suite it runs, as every daemon makes it.
fn approved_profiles(release: &SigningKey) -> Result<mls::ApprovedProfiles> {
    let refused = |outcome: Outcome| Error::new(outcome, "MLS profile approval");
    let record = Signed::sign(
        mls::ProfileRegistry {
            generation: Generation(1),
            suites: vec![mls::SuiteApproval {
                suite: 1,
                published_specification: "RFC 9420".into(),
                independent_interop: "gateway bootstrap".into(),
                review_record: "gateway bootstrap".into(),
            }],
        },
        release,
    )
    .map_err(|_| refused(Outcome::Failed))?;
    mls::ApprovedProfiles::verify(&[record], &[release.verifying_key()], 1, None)
        .map_err(|e| refused(e.outcome()))
}

/// Connect, compare this device with what the broker last saw of it, and take up every
/// revocation, burn and log head it missed, before anything is served or sent (§4.6).
pub(crate) async fn attach(
    endpoint: &Endpoint,
    connector: WssConnector,
    observer: &rtk_sdk::KtSource,
    placement: &rtk_sdk::services::labels::inventory::Placement,
) -> Result<Arc<BrokerClient>> {
    let client = Arc::new(BrokerClient::start_bootstrap(endpoint.clone(), connector));
    client
        .connected(CONNECT)
        .await
        .map_err(|e| Error::new(e.outcome(), "broker session unavailable"))?;
    if endpoint.startup_state() == StartupState::Synchronizing {
        // A device that never advanced a ratchet has nothing to compare: registering generation
        // zero cannot lower what the broker holds.
        if endpoint.device_state().await?.statement.generation == 0 {
            client.register_endpoint_state().await?;
        }
        if client.synchronize_endpoint().await? != StartupState::Normal {
            return Err(Error::new(
                Outcome::PolicyStaleSyncRequired,
                "this gateway's state is older than the broker's record of it",
            ));
        }
    }
    if let Err(error) = observe(endpoint, observer).await {
        // The gates below judge how old the log may be. Who operates the host has to be known
        // once, or nobody could say whether this gateway is independent of it (§3.4 path 4).
        if endpoint.broker_operating_parties().await?.is_empty() {
            return Err(Error::new(
                error.outcome,
                "the broker's operator statement is unavailable",
            ));
        }
        report("key transparency was not refreshed", &error.outcome);
    }
    // A root that rotated or was declared compromised meanwhile decides whom to believe.
    root(endpoint, &client).await?;
    // A broker connection can close between synchronization and this
    // read. The SDK reports target-unavailable for an offline command.
    // Wait once for the driver's new session and read fresh signed heads
    // before registering or serving. No effect is submitted by this read.
    let feeds = match client.refresh_authority().await {
        Err(SdkError::Outcome(Outcome::TargetUnavailable)) => {
            client.connected(CONNECT).await.map_err(|error| {
                Error::new(
                    error.outcome(),
                    "broker session unavailable during feed refresh",
                )
            })?;
            client.refresh_authority().await
        }
        other => other,
    };
    feeds.map_err(|error| match error {
        SdkError::ClocksApart => error.into(),
        _ => Error::new(error.outcome(), "revocation and burn feeds unavailable"),
    })?;
    client.register_endpoint_state().await?;
    // What its members and approvers were told has to hold here (§3.5). A gateway that was moved
    // to the host's side goes before it fetches what the space said while it was stopped.
    endpoint.end_outdated_joins(placement.clone()).await?;
    crate::inventory::leave_unfit_spaces(endpoint, placement).await?;
    client.flush();
    Ok(client)
}

/// Follow the organization's root, as far as the broker tells of it (§18.6).
pub(crate) async fn root(endpoint: &Endpoint, client: &BrokerClient) -> Result<()> {
    let what = "the organization's root was not read";
    let unserved = endpoint
        .sync_org_roots(client)
        .await
        .map_err(|e| Error::new(e.outcome(), what))?;
    if !unserved.is_empty() {
        // It is this broker's own organization. The gateway keeps the root it has, and says so.
        report(what, &Outcome::NotAdmitted);
    }
    let differences = endpoint
        .org_root_differences()
        .await
        .map_err(|e| Error::new(e.outcome(), what))?;
    for other in differences {
        report(
            if other.broker_behind {
                "the server stands on an earlier root of the organization: whoever runs it has to install the present one"
            } else {
                "this gateway stands on an earlier root of the organization than its server: it has to be enrolled again"
            },
            &Outcome::PolicyInputStale,
        );
    }
    Ok(())
}

/// Tell the operator what upkeep could not do. It is tried again; the SDK's gates close every
/// operation whose inputs grew too old in the meantime.
pub(crate) fn report(what: &'static str, outcome: &Outcome) {
    eprintln!(
        "{}",
        serde_json::json!({"warning": what, "outcome": outcome})
    );
}

/// Read who operates the host, and the transparency log.
pub(crate) async fn observe(endpoint: &Endpoint, observer: &rtk_sdk::KtSource) -> Result<()> {
    endpoint
        .refresh_operator_statement(&observer.network, &observer.broker)
        .await?;
    endpoint
        .refresh_transparency(&observer.network, &observer.broker, None)
        .await?;
    Ok(())
}

/// Learn what changed about this gateway's own principal and the other members: devices linked,
/// removed or rotated, and principals recovered or replaced (§4.5–§4.7).
pub(crate) async fn identities(endpoint: &Endpoint, client: &BrokerClient) -> Result<()> {
    endpoint.submit_device_set_changes(client).await?;
    endpoint.sync_identity(client).await?;
    endpoint.sync_member_identities(client).await?;
    Ok(())
}
