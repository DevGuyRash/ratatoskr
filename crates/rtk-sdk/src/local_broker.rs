//! Assembly inputs for a co-located broker process. The broker keeps its own keys, primary
//! database and journals; the endpoint pins its public key and connects through `rtk-net`.
use crate::{BrokerClient, Endpoint, Result, SdkError, WssConnector};
use rtk_crypto::VerifyingKey;
use rtk_env::Clock;
use rtk_env::log::{Step, note};
use rtk_types::{HasOutcome, Outcome, SpaceId};
use std::{collections::BTreeMap, path::Path, sync::Arc, time::Duration};

pub use rtk_broker::wire::TrustAnchor;

/// How long publishing a space waits for a broker cluster that is electing a leader (§18.3).
const ELECTION_WAIT: Duration = Duration::from_secs(15);

fn domain(error: impl HasOutcome) -> SdkError {
    error.outcome().into()
}

/// A refusal of what the owner configured, said in the log: the outcome alone goes to the caller.
#[track_caller]
fn refused(error: rtk_broker::BrokerError) -> SdkError {
    note!(
        Error,
        Step::Broker,
        "the local broker does not start",
        outcome = error.outcome(),
        development_detail = rtk_env::log::causes(&error)
    );
    domain(error)
}

#[track_caller]
fn io(error: std::io::Error) -> SdkError {
    note!(
        Error,
        Step::Storage,
        "a file of the local broker is not usable",
        os_error = error.raw_os_error().unwrap_or_default(),
        development_detail = rtk_env::log::causes(&error)
    );
    Outcome::TargetUnavailable.into()
}

/// Load the broker's durable identity before opening the endpoint's trust configuration.
pub fn key(directory: &Path) -> Result<VerifyingKey> {
    Ok(keys(directory)?.verifying_key())
}

/// The key transparency this broker hosts, for its own members to pin (§5.1, §7.6). Nobody else
/// observes the log, so it counts no witness: spaces on it are at most `sealed`.
pub fn kt_trust(directory: &Path) -> Result<crate::KtTrust> {
    trust_from_keys(&keys(directory)?)
}

/// Read the public identity of an existing installation without creating any files.
pub fn existing_identity(directory: &Path) -> Result<(VerifyingKey, crate::KtTrust)> {
    let keys = rtk_broker::BrokerKeys::load(directory, rtk_broker::KT_KEY_NAME).map_err(domain)?;
    Ok((keys.verifying_key(), trust_from_keys(&keys)?))
}

fn trust_from_keys(keys: &rtk_broker::BrokerKeys) -> Result<crate::KtTrust> {
    Ok(crate::KtTrust {
        origin: rtk_broker::KT_ORIGIN.into(),
        log_key: keys.transparency_key(),
        vrf: keys.transparency_vrf(),
        witnesses: keys.member_operated_witnesses().map_err(domain)?,
    })
}

fn keys(directory: &Path) -> Result<rtk_broker::BrokerKeys> {
    #[cfg(windows)]
    rtk_crypto::private_fs::directory(directory).map_err(io)?;
    #[cfg(not(windows))]
    std::fs::create_dir_all(directory).map_err(io)?;
    rtk_broker::BrokerKeys::load_or_create(directory, rtk_broker::KT_KEY_NAME).map_err(domain)
}

/// The owner's choice of an independent store for the embedded broker's journals (§5.1, §19):
/// the `[journal]` tables of a broker configuration, kept in this file of the broker's
/// directory. It is chosen before the first start, because journals do not move between stores.
const JOURNAL: &str = "journal.toml";

/// Whether the owner put the embedded broker's journals outside its directory.
pub fn independent_journals(directory: &Path) -> bool {
    directory.join(JOURNAL).is_file()
}

/// The identity the broker serves with, and the one its clients already accept in its place (§4.9).
const TLS: &str = "tls";
const NEXT_TLS: &str = "tls-next";
/// The files of an identity. The private key the broker reads comes last: while it is missing, the
/// identity is not finished.
const TLS_FILES: [&str; 4] = [".der", ".pem", "-key.der", "-key.pem"];

/// Keep two TLS identities in the directory. Removing `tls-key.pem` retires the first: the second
/// takes its place at the next start, and another is made to follow it.
fn tls_identities(directory: &Path) -> Result<()> {
    let present = |name: String| directory.join(name).try_exists().map_err(io);
    if !present(format!("{TLS}-key.pem"))? {
        if present(format!("{NEXT_TLS}-key.pem"))? {
            for file in TLS_FILES {
                let next = directory.join(format!("{NEXT_TLS}{file}"));
                // Moved already, where the last start ended in between.
                if next.try_exists().map_err(io)? {
                    std::fs::rename(next, directory.join(format!("{TLS}{file}"))).map_err(io)?;
                    // Persist each promotion before moving the completion marker.
                    rtk_crypto::private_fs::sync_directory(directory).map_err(io)?;
                }
            }
        } else {
            new_identity(directory, TLS)?;
        }
    }
    if !present(format!("{TLS}.der"))? || !present(format!("{TLS}.pem"))? {
        return Err(Outcome::TargetUnavailable.into());
    }
    if !present(format!("{NEXT_TLS}-key.pem"))? {
        new_identity(directory, NEXT_TLS)?;
    }
    Ok(())
}

fn new_identity(directory: &Path, name: &str) -> Result<()> {
    let generated = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()])
        .map_err(|_| SdkError::Outcome(Outcome::Failed))?;
    let pem_key = zeroize::Zeroizing::new(generated.signing_key.serialize_pem());
    let der_key = zeroize::Zeroizing::new(generated.signing_key.serialize_der());
    let [der, pem, key_der, key_pem] =
        TLS_FILES.map(|file| directory.join(format!("{name}{file}")));
    use std::io::Write;
    let pem_cert = generated.cert.pem();
    for (path, bytes) in [
        (der, generated.cert.der().as_ref()),
        (pem, pem_cert.as_bytes()),
    ] {
        let mut file = std::fs::File::create(path).map_err(io)?;
        file.write_all(bytes)
            .and_then(|()| file.sync_all())
            .map_err(io)?;
    }
    // Left by a start that ended before the identity was finished.
    match std::fs::remove_file(&key_der) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => return Err(io(error)),
        _ => {}
    }
    private_write(&key_der, &der_key)?;
    private_write(&key_pem, pem_key.as_bytes())
}

/// Prepare a private, persistent TLS identity and the ordinary broker configuration. The
/// caller launches the existing broker binary/role; no service logic is duplicated here.
pub fn prepare(directory: &Path, anchor: TrustAnchor, port: u16) -> Result<()> {
    if port == 0 {
        return Err(Outcome::Malformed.into());
    }
    key(directory)?;
    tls_identities(directory)?;
    std::fs::write(directory.join("trust.rce"), rtk_codec::to_vec(&anchor)?).map_err(io)?;
    let path = toml::Value::String(
        directory
            .to_str()
            .ok_or(SdkError::Outcome(Outcome::Malformed))?
            .to_owned(),
    );
    let journal = match std::fs::read_to_string(directory.join(JOURNAL)) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            "[journal.authority]\nbackend = \"sqlite\"\npath = \"authority.db\"\n\
             [journal.evidence]\nbackend = \"sqlite\"\npath = \"evidence.db\"\n"
                .to_owned()
        }
        Err(error) => return Err(io(error)),
    };
    // The journal lock limits restore age. Only the owner can declare how long backups survive.
    #[derive(Default, serde::Deserialize, serde::Serialize)]
    #[serde(deny_unknown_fields)]
    struct Storage {
        progress_dir: Option<String>,
        encryption_layer: Option<rtk_kt::EncryptionLayer>,
        at_rest_encryption: Option<String>,
        backup_retention_days: Option<u64>,
    }
    let mut storage: Storage = match std::fs::read_to_string(directory.join("storage.toml")) {
        Ok(text) => toml::from_str(&text).map_err(|_| SdkError::Outcome(Outcome::Malformed))?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Storage::default(),
        Err(error) => return Err(io(error)),
    };
    let progress = storage
        .progress_dir
        .take()
        .map_or_else(String::new, |root| {
            format!("progress_dir = {}\n", toml::Value::String(root))
        });
    let storage = toml::to_string(&storage).map_err(|_| SdkError::Outcome(Outcome::Malformed))?;
    let config = format!(
        "[server]\nlisten = \"127.0.0.1:{port}\"\ntls_cert = \"tls.pem\"\ntls_key = \"tls-key.pem\"\n\
         [state]\ndir = {path}\nmember_operated_log = true\nembedded = true\n{progress}\
         [store]\nbackend = \"sqlite\"\npath = \"primary.db\"\n\
         {journal}\n\
         [trust]\nanchors = [\"trust.rce\"]\n\
         [operator]\noperator = \"member-embedded\"\njurisdiction = \"local owner\"\n\
         client_ip_retention = \"local owner storage\"\nsession_log_retention = \"local owner storage\"\n\
         audit_log_retention = \"local owner storage\"\ndelivery_record_retention = \"local owner storage\"\n\
         link_webhook_log_retention = \"local owner storage\"\njoin_request_retention = \"local owner storage\"\n\
         call_metadata_retention = \"local owner storage\"\n{storage}\n\
         legal_demand_policy = \"local owner\"\ntransparency_report_cadence = \"none\"\nroles = []\n"
    );
    rtk_broker::BrokerConfig::parse(&config).map_err(refused)?;
    std::fs::write(directory.join("broker.toml"), config).map_err(io)
}

/// Record the local enrollment in the broker's real KT store before its serving process
/// starts. This uses the broker's authority API, including its ordinary startup/restore checks.
pub async fn provision_identity(directory: &Path, identity: &crate::Identity) -> Result<()> {
    provision(directory, identity, Vec::new()).await
}

/// Preserve the authority's confirmation for agents approved by an external device (§4.2).
pub async fn provision_endpoint(directory: &Path, endpoint: &crate::Endpoint) -> Result<()> {
    provision(
        directory,
        &endpoint.identity().await?,
        attributes(endpoint).await?,
    )
    .await
}

/// What a new broker's log says about `endpoint` before the broker first serves.
pub async fn endpoint_entry(endpoint: &crate::Endpoint) -> Result<rtk_kt::KtEntry> {
    Ok(entry(
        &endpoint.identity().await?,
        attributes(endpoint).await?,
    ))
}

async fn attributes(endpoint: &crate::Endpoint) -> Result<Vec<rtk_kt::KtAttribute>> {
    let identity = endpoint.identity().await?;
    let certificate = &identity.certificate.statement;
    let mut attributes = Vec::new();
    if matches!(certificate.admitted_by, rtk_proto::Admitter::Device(id) if id != certificate.device)
    {
        let facts = endpoint.identity_facts(certificate.principal).await?;
        if let Some(proof) = facts.sponsored_admission() {
            attributes.push(rtk_kt::KtAttribute::SponsoredAdmission(Box::new(
                proof.clone(),
            )));
        }
    }
    Ok(attributes)
}

fn entry(identity: &crate::Identity, attributes: Vec<rtk_kt::KtAttribute>) -> rtk_kt::KtEntry {
    rtk_kt::KtEntry {
        principal: identity.credential.statement.principal_id,
        devices: vec![identity.certificate.statement.clone()],
        custodian_keys: vec![],
        credentials: vec![identity.credential.statement.clone()],
        controller_set: identity.credential.statement.controller_set.clone(),
        attributes,
    }
}

async fn provision(
    directory: &Path,
    identity: &crate::Identity,
    attributes: Vec<rtk_kt::KtAttribute>,
) -> Result<()> {
    // Bootstrap is not an identity-authority update. In particular, restarting an endpoint
    // must not replace a device set that may have acquired other devices or revocations.
    let enrollment = directory.join("enrollment.rce");
    // The device's certificate names whose broker this is. The credential beside it is renewed
    // (§4.1), so it is no part of that.
    let digest =
        rtk_proto::tagged_digest("ratatoskr.local-broker.enrollment/2", &identity.certificate)?;
    match std::fs::read(&enrollment) {
        Ok(previous) if previous == digest => return Ok(()),
        Ok(_) => return Err(Outcome::PolicyInputStale.into()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(io(error)),
    }
    let bootstrap = directory.join("enrollment-kt.rce");
    std::fs::write(&bootstrap, rtk_codec::to_vec(&entry(identity, attributes))?).map_err(io)?;
    let mut config =
        rtk_broker::BrokerConfig::load(&directory.join("broker.toml")).map_err(refused)?;
    config.server.listen = (std::net::Ipv4Addr::LOCALHOST, 0).into();
    config.state.bootstrap_kt = vec![bootstrap];
    rtk_broker::launch(&config, false)
        .await
        .map_err(refused)?
        .shutdown()
        .await;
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
    let keys = keys(directory)?;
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
    .kt_origin(rtk_broker::KT_ORIGIN)
    .member_operated_log(config.state.member_operated_log)
    .start()
    .await
    .map_err(domain)
}

fn private_write(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    let directory = path.parent().ok_or(Outcome::Malformed)?;
    let mut file = tempfile::Builder::new()
        .make_in(directory, |path| rtk_crypto::private_fs::create(path))
        .map_err(io)?;
    file.write_all(bytes).map_err(io)?;
    file.as_file().sync_all().map_err(io)?;
    if path.extension().is_some_and(|extension| extension == "pem") {
        rtk_env::failpoint!("local_broker.before_tls_publish")?;
    }
    file.persist_noclobber(path)
        .map_err(|error| io(error.error))?;
    rtk_crypto::private_fs::sync_directory(directory).map_err(io)?;
    note!(
        Debug,
        Step::Storage,
        "published a complete private broker file"
    );
    Ok(())
}

/// Dial only this locally provisioned broker, pinned to its key and the one that follows it, and an
/// exact internal-destination allowlist. No public-CA fallback or redirect is possible.
pub fn connector(directory: &Path, port: u16, clock: Arc<dyn Clock>) -> Result<WssConnector> {
    let destination = rtk_net::Destination::parse(&format!("wss://127.0.0.1:{port}/v1/ws"))?;
    let mut policy = rtk_net::NetworkPolicy::default();
    for route in [
        &destination,
        &WssConnector::https_destination(&destination)?,
    ] {
        policy.allowed_ports.insert((route.protocol(), port));
        policy
            .internal_destinations
            .push(rtk_net::InternalDestination {
                origin: route.origin().clone(),
                addresses: [std::net::Ipv4Addr::LOCALHOST.into()].into(),
            });
    }
    let [active, next] = [TLS, NEXT_TLS]
        .map(|name| std::fs::read(directory.join(format!("{name}{}", TLS_FILES[0]))).map_err(io));
    let (active, next) = (active?, next?);
    let pins = rtk_net::tls::SpkiPins::new(
        rtk_net::tls::SpkiPin::from_certificate(&active)?,
        vec![rtk_net::tls::SpkiPin::from_certificate(&next)?],
    )?;
    let tls = rtk_net::tls::ClientTls::new(
        rtk_net::tls::TrustRoots::Private(vec![active.into(), next.into()]),
        Some(pins),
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
    /// Apply an authenticated broker notice through the ordered receive pipeline (§5, §8.5,
    /// §13.9). A notice past a gap is held until earlier positions arrive; `Ok` also covers
    /// that durable buffering. Kept under its original name for bootstrap callers.
    pub async fn apply_initial_broker_notice(
        &self,
        delivery: rtk_broker::wire::NoticeDeliver,
    ) -> Result<()> {
        self.run_changed(move |ctx| {
            crate::receive::take(
                ctx,
                crate::receive::Sequenced::BrokerNotice(Box::new(delivery)),
            )?;
            Ok(())
        })
        .await
    }

    /// A row that a version which does not know the kind of `frame`'s notice kept ahead of the cursor.
    #[cfg(feature = "test-support")]
    pub async fn keep_as_unknown_notice(&self, frame: rtk_proto::Frame) -> Result<()> {
        let annotation = frame.open::<rtk_broker::wire::NoticeDeliver>()?.annotation;
        self.run_changed(move |ctx| {
            let item = crate::receive::Sequenced::UnknownNotice {
                annotation,
                frame: Box::new(frame),
            };
            crate::receive::take(ctx, item).map(drop)
        })
        .await
    }

    /// Publish a new space to its authenticated sequencer. The broker's private-space
    /// constructor owns initial header authority (including creation's administrative right);
    /// the endpoint retains its stricter MLS policy and the authenticated membership lock.
    ///
    /// Where that fails, the space waits by itself: [`Endpoint::unpublished_spaces`] names it, and
    /// the broker is asked nothing about it until a later call publishes it.
    pub async fn publish_space(&self, client: &BrokerClient, space: SpaceId) -> Result<()> {
        let published = self.publish_to_broker(client, space).await;
        if let Err(error) = &published {
            let outcome = error.outcome();
            self.run(move |ctx| crate::native_broker::not_published(ctx, space, &outcome))
                .await?;
        }
        published
    }

    async fn publish_to_broker(&self, client: &BrokerClient, space: SpaceId) -> Result<()> {
        let elsewhere = self
            .run(move |ctx| Ok(crate::sequencer::partner(ctx.tx, space)?.is_some()))
            .await?;
        // A partner's broker has it already, and this endpoint's own is not to make another one
        // of the same name (§18.1).
        if elsewhere {
            return self.activate_published_space(space).await;
        }
        let (request, recovery) = self
            .run(move |ctx| {
                let record = crate::space::load(ctx.tx, space)?;
                let recovery = record.policy.recovery.as_ref().map(|plan| plan.source);
                let info = crate::space::info(ctx, space)?;
                let policy = initial_policy(ctx, &record)?;
                Ok((
                    rtk_broker::wire::SpaceCreate {
                        space,
                        epoch: info.epoch,
                        policy,
                        retention: Some(record.policy.envelope()?.retention),
                    },
                    recovery,
                ))
            })
            .await?;
        rtk_env::failpoint!(&format!("endpoint.publish.{space}"))?;
        let first = request.policy.generation;
        // A broker cluster electing a leader refuses with `fenced` before it writes anything
        // (§18.3). Creating the same space again is idempotent, so wait for the election.
        let electing = tokio::time::Instant::now() + ELECTION_WAIT;
        loop {
            if let Some(source) = recovery {
                self.run(move |ctx| crate::contradiction::require_consistent_broker(ctx, source))
                    .await?;
            }
            let created: Result<rtk_broker::wire::SpaceCreated> =
                client.request(&request, Duration::from_secs(10)).await;
            match created {
                Err(error)
                    if error.outcome() == Outcome::Fenced
                        && tokio::time::Instant::now() < electing =>
                {
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
                created => {
                    created?;
                    break;
                }
            }
        }
        // Whoever is invited before the broker's first notice is here has to learn from the
        // invitation that this sequencer counts its policies itself: a newcomer who does not goes
        // on by the sealed policy's number, and is refused for good once that one changes.
        self.run_changed(move |ctx| {
            if let Some(source) = recovery {
                crate::contradiction::require_consistent_broker(ctx, source)?;
            }
            if crate::space::broker_generation(ctx.tx, space)?.is_some() {
                return Ok(());
            }
            let sealed = crate::space::load(ctx.tx, space)?.policy.generation;
            crate::space::begin_broker_generation(ctx.tx, space, first, sealed)
        })
        .await?;
        self.activate_published_space(space).await
    }
}

pub(crate) fn initial_policy(
    ctx: &crate::endpoint::Ctx<'_>,
    record: &crate::space::SpaceRecord,
) -> Result<rtk_broker::SpacePolicy> {
    let mut policy = rtk_broker::SpacePolicy::new_private(record.policy.creator);
    if record.policy.policy.community_reporting {
        for role in policy.roles.values_mut() {
            role.extend(crate::space::rights(&["report"]));
        }
    }
    if record.policy.kind == crate::SpaceKind::Solo {
        // §6.11 permits the principal's own sealed secrets in note-to-self. Native request
        // revalidation intersects broker rights as well as the stricter MLS policy.
        policy
            .roles
            .get_mut("owner")
            .ok_or(Outcome::PolicyDenied)?
            .extend(crate::space::rights(&["secret:create", "secret:use"]));
    }
    policy.external_rejoin = record.group.external_rejoin;
    policy.lock = crate::space::admission_lock(&record.group);
    let mut policy = project_rights(ctx, record, &policy)?;
    // The initial notice precedes the first sealed admission-key distribution.
    // Publish a Listed card only after the current holders share its key (§13.9).
    if record.policy.policy.discoverability != rtk_types::Discoverability::Private {
        policy.visibility = rtk_types::Discoverability::Unlisted;
        policy.awaiting_card =
            record.policy.policy.discoverability == rtk_types::Discoverability::Listed;
        policy.join_mode = record.policy.policy.join_mode;
    }
    policy.confidentiality = record.policy.policy.confidentiality;
    policy.webhooks = record.policy.policy.webhooks_allowed;
    policy.only_thread = record
        .policy
        .policy
        .single_thread
        .then_some(record.main_thread);
    policy.succession = record.policy.succession.clone();
    policy.generation = record.policy.generation;
    Ok(policy)
}

/// §3.3, §12.2. Limit extra permissions to broker decisions, including
/// ordering authority changes and revoking a link. Never copy arbitrary
/// operation names or a wildcard covering unrelated operations.
pub(crate) fn broker_rights<'a>(
    grants: impl IntoIterator<Item = &'a rtk_policy::Right> + Copy,
) -> Vec<rtk_policy::Right> {
    use rtk_broker::policy::rights;
    let mut result: Vec<_> = rights::ALL
        .into_iter()
        .chain(rights::LINKS)
        .chain(rights::TOLD)
        .filter_map(|name| rtk_policy::Right::new(name).ok())
        .filter(|right| grants.into_iter().any(|g| g.covers(right)))
        .collect();
    result.extend(
        grants
            .into_iter()
            .filter(|g| g.as_str().starts_with("spend:"))
            .cloned(),
    );
    result
}

/// How the space's sealed policy departs, now, from the broker roles every member starts with
/// (§11.3, §12.2): named roles, grants for the whole space and authority revisions, over exactly
/// the rights the broker enforces from the header or orders commits by. An expired role or grant departs no more, so
/// the projection is derived afresh each time it is published.
pub(crate) fn project_rights(
    ctx: &crate::endpoint::Ctx<'_>,
    record: &crate::space::SpaceRecord,
    base: &rtk_broker::SpacePolicy,
) -> Result<rtk_broker::SpacePolicy> {
    use rtk_broker::policy::{Departure, rights};
    let mut departures = BTreeMap::new();
    let mut expires = BTreeMap::new();
    let mut wake_limits = BTreeMap::new();
    for principal in record.policy.rights.keys() {
        let expected = crate::space::expected_rights(&record.policy, *principal);
        let limits = crate::authority::wake_schedule(record, *principal, ctx.now);
        if !limits.is_empty() {
            wake_limits.insert(*principal, limits);
        }
        let mut departure = Departure::default();
        for name in rights::ALL
            .into_iter()
            .chain(rights::LINKS)
            .chain(rights::TOLD)
        {
            if name == rights::SPEND && !base.budgets.is_empty() {
                // Drop even the broker owner's broad default. Preserve each permitted ledger
                // separately so a stopped member cannot consume another slice at the sequencer.
                departure.withheld.insert(rtk_policy::Right::new(name)?);
                for ledger in base.budgets.keys() {
                    if crate::receive::verdict(crate::budget::spend(
                        ctx, record, *principal, None, None, None, ledger,
                    ))?
                    .is_ok()
                    {
                        let right = rtk_policy::Right::new(format!("spend:{ledger}"))?;
                        if let Some(end) =
                            record
                                .policy
                                .runs_out(*principal, &[right.as_str()], ctx.now)
                        {
                            expires
                                .entry(*principal)
                                .or_insert_with(BTreeMap::new)
                                .insert(right.clone(), end);
                        }
                        departure.conferred.insert(right);
                    }
                }
                continue;
            }
            // The header names the interrupt right by its wake level.
            let (names, level): (&[&str], _) = match name {
                rights::WAKE_INTERRUPT => (&[name, "interrupt"], rtk_types::WakeLevel::Interrupt),
                rights::WAKE_URGENT => (&[name], rtk_types::WakeLevel::Urgent),
                rights::WAKE_NORMAL => (&[name], rtk_types::WakeLevel::Normal),
                // Endpoints let an administrator remove members (§12.2).
                rights::REMOVE => (&[name, rights::ADMIN], rtk_types::WakeLevel::None),
                _ => (&[name], rtk_types::WakeLevel::None),
            };
            let mut may = false;
            for name in names {
                may |= crate::authority::may(
                    ctx,
                    record,
                    *principal,
                    &rtk_policy::Right::new(*name)?,
                )?;
            }
            if may
                && (matches!(
                    name,
                    rights::BURN | rights::ADMIN | rights::SEND | rights::ROLE_EDIT
                ) || level != rtk_types::WakeLevel::None)
                && let Some(end) = record.policy.runs_out(*principal, names, ctx.now)
            {
                expires
                    .entry(*principal)
                    .or_insert_with(BTreeMap::new)
                    .insert(rtk_policy::Right::new(name)?, end);
            }
            let by_default = names
                .iter()
                .any(|name| crate::governance::covers(&expected, name));
            let side = match (may, by_default) {
                (true, false) => &mut departure.conferred,
                // Broker roles can start higher than the sealed defaults. In particular,
                // an owner's urgent right would still authorize normal wakes after a
                // tightening. Remove every unheld level from the assigned role (§11.3).
                (false, _) if by_default || level != rtk_types::WakeLevel::None => {
                    &mut departure.withheld
                }
                _ => continue,
            };
            side.insert(rtk_policy::Right::new(name)?);
        }
        if departure != Departure::default() {
            departures.insert(*principal, departure);
        }
    }
    let mut policy = base.with_departures(&departures);
    if !policy.budgets.is_empty() {
        let applied = ctx
            .tx
            .get::<rtk_types::Seq>(SPENDING_CHANGE, record.space.as_bytes())?;
        if applied > policy.spend_through {
            if crate::missed::lacks_a_withdrawal(ctx.tx, record.space)? {
                return Err(Outcome::PolicyInputStale.into());
            }
            policy.spend_through = applied;
        }
    }
    policy.expires = expires;
    policy.wake_limits = wake_limits;
    Ok(policy)
}

impl BrokerClient {
    /// Tell the sequencer of every space of this session what a role, a grant or its expiry changed
    /// in the rights it enforces, where this member may (§11.3, §12.2). A device that has not read a
    /// space to its end knows no better than the sequencer, and leaves it to a later call.
    pub async fn align_rights(&self) {
        for space in self.endpoint.spaces().await.unwrap_or_default() {
            if self.successor_space.is_some_and(|own| own != space)
                || !self.endpoint.inner.read_to_end.contains(&space, None)
            {
                continue;
            }
            if let Err(error) = self.endpoint.align_broker_rights(self, space).await
                && !matches!(error, SdkError::PublisherNeeded)
            {
                rtk_env::log::note!(
                    Warn,
                    rtk_env::log::Step::Policy,
                    "broker rights update pending",
                    space,
                    outcome = rtk_types::HasOutcome::outcome(&error)
                );
            }
        }
    }
}

/// High-water mark for a projection, never the cursor of an unrelated later message.
pub(crate) const SPENDING_CHANGE: &str = "spending-authority-change";

impl Endpoint {
    /// Bring the rights the space's sequencer enforces from the header in line with what the
    /// space's sealed roles, grants and authority revisions say now (§11.3, §12.2). Any member
    /// the broker lets do it may: an administrator, or an editor of named roles. Returns whether
    /// a change was published. Endpoints apply a tightening at its own position meanwhile; for a
    /// right enforced at both places the stricter result governs.
    pub async fn align_broker_rights(&self, client: &BrokerClient, space: SpaceId) -> Result<bool> {
        let change = self
            .run(move |ctx| {
                use rtk_broker::policy::{holds, rights};
                let record = crate::space::load(ctx.tx, space)?;
                let Some(held) = ctx
                    .tx
                    .get::<rtk_broker::SpacePolicy>(crate::join::BROKER_POLICY, space.as_bytes())?
                else {
                    return Err(Outcome::PolicyInputStale.into());
                };
                let mut policy = project_rights(ctx, &record, &held)?;
                crate::custody_evidence::anchor(ctx, &record, &mut policy)?;
                if policy == held {
                    return Ok((None, false));
                }
                if !record.is_operational() {
                    return Err(Outcome::PolicyInputStale.into());
                }
                let mine = held.rights_at(ctx.principal()?, ctx.now);
                if !(holds(&mine, rights::ADMIN) || holds(&mine, rights::ROLE_EDIT)) {
                    return Err(SdkError::PublisherNeeded);
                }
                let pending =
                    !holds(&mine, rights::ADMIN) && policy.retain_wake_limits(&held, ctx.now);
                if policy == held {
                    return Ok((None, pending));
                }
                policy.generation = held.generation.next().ok_or(Outcome::PolicyDenied)?;
                Ok((
                    Some(rtk_broker::wire::PolicyChange { space, policy }),
                    pending,
                ))
            })
            .await?;
        let (change, pending) = change;
        if let Some(change) = &change {
            let _: rtk_broker::wire::AuthorityAck =
                client.request(change, Duration::from_secs(10)).await?;
        }
        if pending {
            return Err(SdkError::AdministratorNeeded);
        }
        Ok(change.is_some())
    }
}
