//! Assembly inputs for a co-located broker process. The broker keeps its own keys, primary
//! database and journals; the endpoint pins its public key and connects through `rtk-net`.
use crate::{BrokerClient, Endpoint, Result, SdkError, WssConnector};
use rtk_crypto::VerifyingKey;
use rtk_env::Clock;
use rtk_types::{HasOutcome, Outcome, SpaceId};
use std::{path::Path, sync::Arc, time::Duration};

pub use rtk_broker::wire::TrustAnchor;

fn domain(error: impl HasOutcome) -> SdkError {
    error.outcome().into()
}

fn io(error: std::io::Error) -> SdkError {
    let _ = error;
    Outcome::TargetUnavailable.into()
}

/// Load the broker's durable identity before opening the endpoint's trust configuration.
pub fn key(directory: &Path) -> Result<VerifyingKey> {
    std::fs::create_dir_all(directory).map_err(io)?;
    Ok(
        rtk_broker::BrokerKeys::load_or_create(directory, "rtk.broker.kt")
            .map_err(domain)?
            .verifying_key(),
    )
}

/// Prepare a private, persistent TLS identity and the ordinary broker configuration. The
/// caller launches the existing broker binary/role; no service logic is duplicated here.
pub fn prepare(directory: &Path, anchor: TrustAnchor, port: u16) -> Result<()> {
    if port == 0 {
        return Err(Outcome::Malformed.into());
    }
    key(directory)?;
    let cert = directory.join("tls.der");
    let pem = directory.join("tls.pem");
    let private = directory.join("tls-key.pem");
    if !cert.try_exists().map_err(io)? {
        let generated = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()])
            .map_err(|_| SdkError::Outcome(Outcome::Failed))?;
        let pem_key = zeroize::Zeroizing::new(generated.signing_key.serialize_pem());
        let der_key = zeroize::Zeroizing::new(generated.signing_key.serialize_der());
        private_write(&private, pem_key.as_bytes())?;
        private_write(&directory.join("tls-key.der"), &der_key)?;
        std::fs::write(&pem, generated.cert.pem()).map_err(io)?;
        std::fs::write(&cert, generated.cert.der()).map_err(io)?;
    }
    if !private.try_exists().map_err(io)? || !pem.try_exists().map_err(io)? {
        return Err(Outcome::TargetUnavailable.into());
    }
    std::fs::write(directory.join("trust.rce"), rtk_codec::to_vec(&anchor)?).map_err(io)?;
    let path = toml::Value::String(
        directory
            .to_str()
            .ok_or(SdkError::Outcome(Outcome::Malformed))?
            .to_owned(),
    );
    let config = format!(
        "[server]\nlisten = \"127.0.0.1:{port}\"\ntls_cert = \"tls.pem\"\ntls_key = \"tls-key.pem\"\n\
         [state]\ndir = {path}\n\
         [store]\nbackend = \"sqlite\"\npath = \"primary.db\"\n\
         [journal.authority]\nbackend = \"sqlite\"\npath = \"authority.db\"\n\
         [journal.evidence]\nbackend = \"sqlite\"\npath = \"evidence.db\"\n\
         [trust]\nanchors = [\"trust.rce\"]\n\
         [operator]\noperator = \"member-embedded\"\njurisdiction = \"local owner\"\n\
         client_ip_retention = \"local owner storage\"\nsession_log_retention = \"local owner storage\"\n\
         audit_log_retention = \"local owner storage\"\ndelivery_record_retention = \"local owner storage\"\n\
         link_webhook_log_retention = \"local owner storage\"\njoin_request_retention = \"local owner storage\"\n\
         call_metadata_retention = \"local owner storage\"\nat_rest_encryption = \"operating system storage\"\n\
         legal_demand_policy = \"local owner\"\ntransparency_report_cadence = \"none\"\nroles = []\n"
    );
    rtk_broker::BrokerConfig::parse(&config).map_err(domain)?;
    std::fs::write(directory.join("broker.toml"), config).map_err(io)
}

/// Record the local enrollment in the broker's real KT store before its serving process
/// starts. This uses the broker's authority API, including its ordinary startup/restore checks.
pub async fn provision_identity(directory: &Path, identity: &crate::Identity) -> Result<()> {
    // Bootstrap is not an identity-authority update. In particular, restarting an endpoint
    // must not replace a device set that may have acquired other devices or revocations.
    let enrollment = directory.join("enrollment.rce");
    let digest = rtk_proto::tagged_digest("ratatoskr.local-broker.enrollment/1", identity)?;
    match std::fs::read(&enrollment) {
        Ok(previous) if previous == digest => return Ok(()),
        Ok(_) => return Err(Outcome::PolicyInputStale.into()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(io(error)),
    }
    let clock: Arc<dyn Clock> = Arc::new(rtk_env::SystemClock);
    let tls = rtk_net::tls::TlsIdentity::from_pkcs8(
        vec![std::fs::read(directory.join("tls.der")).map_err(io)?.into()],
        zeroize::Zeroizing::new(std::fs::read(directory.join("tls-key.der")).map_err(io)?),
    )?;
    let broker = listen(
        directory,
        &tls,
        None,
        clock.clone(),
        std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0)),
    )
    .await?;
    let result = broker
        .kt_append(
            rtk_kt::LookupIdentifier::Principal(identity.credential.statement.principal_id),
            rtk_kt::KtEntry {
                principal: identity.credential.statement.principal_id,
                devices: vec![identity.certificate.statement.clone()],
                custodian_keys: vec![],
                credentials: vec![identity.credential.statement.clone()],
                controller_set: identity.credential.statement.controller_set.clone(),
                attributes: vec![],
            },
            clock.now(),
        )
        .map_err(domain);
    broker.shutdown().await;
    result?;
    private_write(&enrollment, &digest)
}

/// Concrete SQLite sequencer used by local and LAN role assembly. The owner must call
/// `shutdown` and await it before releasing its runtime.
pub type LocalSequencer =
    rtk_broker::Broker<rtk_store::SqlitePrimaryStore, rtk_store::SqliteJournalStore>;

/// Start the ordinary broker with optional required client certificates. Direct LAN TLS
/// retains exporter binding; it is not the broker's TLS-terminating-proxy configuration.
pub async fn listen(
    directory: &Path,
    identity: &rtk_net::tls::TlsIdentity,
    clients: Option<rtk_net::tls::TrustRoots>,
    clock: Arc<dyn Clock>,
    address: std::net::SocketAddr,
) -> Result<LocalSequencer> {
    let config = rtk_broker::BrokerConfig::load(&directory.join("broker.toml")).map_err(domain)?;
    let keys =
        rtk_broker::BrokerKeys::load_or_create(directory, "rtk.broker.kt").map_err(domain)?;
    let leases = rtk_broker::Leases::single(keys.broker_id());
    let anchor: TrustAnchor =
        rtk_codec::from_slice(&std::fs::read(directory.join("trust.rce")).map_err(io)?)?;
    rtk_broker::BrokerBuilder::new(
        rtk_store::SqlitePrimaryStore::open(directory.join("primary.db"))?,
        rtk_store::SqliteJournalStore::open(directory.join("authority.db"))?,
        rtk_store::SqliteJournalStore::open(directory.join("evidence.db"))?,
        keys,
        leases,
        clock.clone(),
        rtk_net::tls::server_config(identity, clients, clock)?,
        address,
        rtk_broker::operator_statement(&config.operator),
        Arc::new(rtk_broker::ProviderPush::new(None, None)),
        directory.to_owned(),
    )
    .trust(vec![anchor])
    .kt_origin("rtk.broker/kt/1")
    .start()
    .await
    .map_err(domain)
}

fn private_write(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path).map_err(io)?;
    file.write_all(bytes).map_err(io)?;
    file.sync_all().map_err(io)
}

/// Dial only this locally provisioned broker, with its private certificate trust and an
/// exact internal-destination allowlist. No public-CA fallback or redirect is possible.
pub fn connector(directory: &Path, port: u16, clock: Arc<dyn Clock>) -> Result<WssConnector> {
    let destination = rtk_net::Destination::parse(&format!("wss://127.0.0.1:{port}/v1/ws"))?;
    let mut policy = rtk_net::NetworkPolicy::default();
    policy.allowed_ports.insert((rtk_net::Protocol::Wss, port));
    policy
        .internal_destinations
        .push(rtk_net::InternalDestination {
            origin: destination.origin().clone(),
            addresses: [std::net::Ipv4Addr::LOCALHOST.into()].into(),
        });
    let certificate = std::fs::read(directory.join("tls.der")).map_err(io)?;
    let tls = rtk_net::tls::ClientTls::new(
        rtk_net::tls::TrustRoots::Private(vec![certificate.into()]),
        None,
        None,
        clock,
    )?;
    let network = rtk_net::Network::new(policy, Arc::new(rtk_net::SystemDns::new()?), tls);
    Ok(WssConnector::new(
        network,
        destination,
        rtk_net::Limits {
            request_bytes: rtk_proto::MAX_FRAME_LEN,
            response_bytes: rtk_proto::MAX_FRAME_LEN,
            ..Default::default()
        },
    ))
}

impl Endpoint {
    /// Apply the sequencer's initial policy notice without treating it as an MLS message.
    /// The notice must exactly match the locally authenticated initial policy; a broker cannot
    /// use this bootstrap path to change rights, visibility or membership. Later authority
    /// changes require their owning SDK operation and are refused here.
    pub async fn apply_initial_broker_notice(
        &self,
        delivery: rtk_broker::wire::NoticeDeliver,
    ) -> Result<()> {
        self.run_changed(move |ctx| {
            let annotation = delivery.annotation.verify(&ctx.inner.trust.broker)?;
            if annotation.header_digest != delivery.notice.digest().map_err(domain)? {
                return Err(Outcome::SignatureInvalid.into());
            }
            let key = crate::store::seq_key(annotation.space, annotation.seq);
            if let Some(prior) = ctx
                .tx
                .get::<rtk_broker::wire::NoticeDeliver>("broker-notice", &key)?
            {
                return if prior == delivery {
                    Ok(())
                } else {
                    Err(Outcome::PolicyDenied.into())
                };
            }
            let mut record = crate::space::load(ctx.tx, annotation.space)?;
            match &delivery.notice {
                rtk_broker::wire::Notice::Policy(policy) => {
                    if annotation.seq != rtk_types::Seq(1) {
                        policy.validate(annotation.space).map_err(domain)?;
                        let prior: rtk_broker::SpacePolicy = ctx
                            .tx
                            .get("native-broker-policy", annotation.space.as_bytes())?
                            .unwrap_or(initial_policy(&record)?);
                        if policy.generation < prior.generation
                            || (policy.generation == prior.generation && **policy != prior)
                        {
                            return Err(Outcome::PolicyInputStale.into());
                        }
                        ctx.tx.put(
                            "native-broker-policy",
                            annotation.space.as_bytes(),
                            &**policy,
                        )?;
                        record.cursor = record.cursor.max(annotation.seq);
                        crate::space::store(ctx.tx, &record)?;
                        return ctx.tx.put("broker-notice", &key, &delivery);
                    }
                    if annotation.seq != rtk_types::Seq(1)
                        || record.cursor != rtk_types::Seq(0)
                        || record.policy.generation != rtk_types::Generation(1)
                        || **policy != initial_policy(&record)?
                    {
                        return Err(Outcome::PolicyDenied.into());
                    }
                    let info = crate::space::info(ctx, record.space)?;
                    if annotation.epoch != info.epoch {
                        return Err(Outcome::EpochStale.into());
                    }
                    crate::receive::observe_generation(
                        ctx.tx,
                        record.space,
                        annotation.generation,
                    )?;
                    record.cursor = annotation.seq;
                    crate::space::store(ctx.tx, &record)?;
                    ctx.tx.put(
                        "native-broker-policy",
                        annotation.space.as_bytes(),
                        &**policy,
                    )?;
                    ctx.tx.put("broker-notice", &key, &delivery)
                }
                rtk_broker::wire::Notice::JoinRequest {
                    requester,
                    request,
                    sealed,
                } => {
                    // Notice contents are untrusted airlock data. Do not acknowledge a request
                    // whose ciphertext cannot be opened: the broker must redeliver it after the
                    // admission key or authority facts are repaired.
                    let holder = record.policy.holds(ctx.principal()?, "invite")
                        || record.policy.holds(ctx.principal()?, "admit");
                    if holder
                        && *requester != record.policy.creator
                        && let Ok(sealed_request) =
                            rtk_codec::from_slice::<crate::join::SealedJoinRequest>(sealed)
                        && sealed_request.request == *request
                        && sealed_request.sealed.key.space == annotation.space
                        && sealed_request.sealed.requester == *requester
                    {
                        crate::join::open_and_store_join_request(ctx, sealed_request)?;
                    } else if holder && *requester != record.policy.creator {
                        return Err(Outcome::Malformed.into());
                    }
                    record.cursor = record.cursor.max(annotation.seq);
                    crate::space::store(ctx.tx, &record)?;
                    ctx.tx.put("broker-notice", &key, &delivery)
                }
                _ => {
                    // Burn, budget and later policy notices belong to their normal feed/control
                    // paths. Recording and advancing them here keeps an ordinary daemon session
                    // live when this bootstrap helper does not own the notice.
                    record.cursor = record.cursor.max(annotation.seq);
                    crate::space::store(ctx.tx, &record)?;
                    ctx.tx.put("broker-notice", &key, &delivery)
                }
            }
        })
        .await
    }

    /// Publish a new space to its authenticated sequencer. The broker's private-space
    /// constructor owns initial header authority (including creation's administrative right);
    /// the endpoint retains its stricter MLS policy and the authenticated membership lock.
    pub async fn publish_space(&self, client: &BrokerClient, space: SpaceId) -> Result<()> {
        let request = self
            .run(move |ctx| {
                let record = crate::space::load(ctx.tx, space)?;
                let info = crate::space::info(ctx, space)?;
                let policy = initial_policy(&record)?;
                Ok(rtk_broker::wire::SpaceCreate {
                    space,
                    epoch: info.epoch,
                    policy,
                })
            })
            .await?;
        let _: rtk_broker::wire::SpaceCreated =
            client.request(&request, Duration::from_secs(10)).await?;
        self.activate_published_space(space).await?;
        Ok(())
    }
}

pub(crate) fn initial_policy(
    record: &crate::space::SpaceRecord,
) -> Result<rtk_broker::SpacePolicy> {
    let mut policy = rtk_broker::SpacePolicy::new_private(record.policy.creator);
    if record.policy.kind == crate::SpaceKind::Solo {
        // §6.11 permits the principal's own sealed secrets in note-to-self. Native request
        // revalidation intersects broker rights as well as the stricter MLS policy.
        policy
            .roles
            .get_mut("owner")
            .ok_or(Outcome::PolicyDenied)?
            .extend(crate::space::rights(&["secret:create", "secret:use"]));
    }
    policy.lock = match record.group.membership.clone() {
        rtk_mls::MembershipLock::Unlocked => rtk_identity::MembershipLock::None,
        rtk_mls::MembershipLock::Solo(principal) => rtk_identity::MembershipLock::Solo(principal),
        rtk_mls::MembershipLock::Pair(first, second) => {
            rtk_identity::MembershipLock::Pair { first, second }
        }
        rtk_mls::MembershipLock::BridgedPair {
            bridge,
            linked_principal: Some(linked),
            counterpart,
            ..
        } => rtk_identity::MembershipLock::BridgedPair {
            parties: [bridge, linked, counterpart].into(),
        },
        rtk_mls::MembershipLock::BridgedPair {
            linked_principal: None,
            ..
        } => return Err(Outcome::UnsupportedForRecipient.into()),
    };
    policy.visibility = record.policy.policy.discoverability;
    policy.confidentiality = record.policy.policy.confidentiality;
    policy.generation = record.policy.generation;
    Ok(policy)
}
