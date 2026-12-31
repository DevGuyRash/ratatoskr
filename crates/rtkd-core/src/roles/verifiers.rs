//! PRD §7.11 E-INV, §25 A3. Offline operator installation and the dedicated
//! single-custodian HTTPS role. The operator supplies public pins at both ends.
use crate::{Error, Result, custody, inbound_https::ListenerConfig, operator_files::Writer};
use axum::{
    Router,
    body::Bytes,
    extract::{DefaultBodyLimit, State},
    http::StatusCode,
    routing::post,
};
use rtk_authority::{VERIFIER_KEY, VerifierConfiguration};
use rtk_broker::witnessing::WitnessNetwork;
use rtk_crypto::{FileKeyStore, KeyStore, SigningKey, VerifyingKey};
use rtk_custodian::{
    Custodian, CustodianConfig, StoreConfig,
    verifier::{
        AuthorizeRequest, AuthorizeVote, Certificate, Installation, OnlineRequest, principal,
    },
};
use rtk_env::{Clock, SystemClock};
use rtk_proto::Signed;
use rtk_secrets::epoch::{AnchorGuard, AnchoredHead, Epoch};
use rtk_types::{HasOutcome, Outcome, Seq};
use rusqlite::{Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    io::Write,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};
use tokio_util::sync::CancellationToken;

pub(super) const VIEW: &str = "V sees identifiers, epochs, commitments and signatures, never values, policies or destinations. Availability commitment is ";
mod handover;
pub use handover::{change, log_key};

fn domain(e: impl HasOutcome) -> Error {
    Error::refused(e.outcome(), "verifier set")
}
fn storage(_: rusqlite::Error) -> Error {
    Error::refused(Outcome::JournalUnavailable, "verifier journal")
}
fn stale() -> Error {
    Error::refused(Outcome::EpochStale, "verifier head")
}
fn parse<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    serde_json::from_slice(bytes).map_err(|_| Error::malformed("verifier installation"))
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    /// Keys for which the operator requires public curation in addition to
    /// signed peer declarations. Never read a trust root from the plan.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pool_verifiers: Vec<VerifyingKey>,
    generation: u32,
    configuration: VerifierConfiguration,
    urls: Vec<String>,
    network: WitnessNetwork,
}
impl Plan {
    fn pins(&self) -> Result<Installation> {
        let c = &self.configuration;
        c.validate().map_err(domain)?;
        if !self.pool_verifiers.is_empty() {
            let pool = crate::release_desk::deployment_pool()?
                .ok_or_else(|| Error::denied("no authenticated public verifier pool"))?;
            let mut seen = std::collections::BTreeSet::new();
            for key in &self.pool_verifiers {
                let reviewed = pool.members.iter().find(|m| m.verifier_key == Some(*key));
                let signed = c.members.iter().find(|m| m.statement.key == *key);
                if !seen.insert(key.to_bytes())
                    || !matches!((reviewed, signed), (Some(review), Some(member))
                    if review.witness.independence == member.statement.independence)
                {
                    return Err(Error::denied(
                        "verifier key or operator lacks public review",
                    ));
                }
            }
        }
        if c.release_log.is_some() || !c.witnesses.is_empty() || c.release_witness_quorum != 0 {
            let (policy, _) = rtk_authority::transition_witness_policy(c, c).map_err(domain)?;
            policy.validate_pins().map_err(domain)?;
            if usize::from(policy.k) <= c.witnesses.len() / 2 {
                return Err(Error::denied("release witness quorums must intersect"));
            }
        }
        if c.members.iter().any(|m| {
            m.statement
                .availability_commitment
                .strip_prefix(VIEW)
                .is_none_or(|s| s.trim().is_empty())
        }) || c.bootstrap
            || c.trusted_clock
            || self
                .urls
                .iter()
                .collect::<std::collections::BTreeSet<_>>()
                .len()
                != self.urls.len()
            || self.urls.iter().any(|url| {
                rtk_net::Destination::parse(url).ok().is_none_or(|d| {
                    d.protocol() != rtk_net::Protocol::Https
                        || *url != format!("{}/v", d.origin().as_str())
                })
            })
        {
            return Err(Error::denied(
                "independent V set requires epoch time and /v endpoints",
            ));
        }
        let pins = Installation {
            generation: self.generation,
            configuration: c.id().map_err(domain)?.0,
            threshold: c.quorum,
            keys: c.members.iter().map(|m| m.statement.key).collect(),
            urls: self.urls.clone(),
            ca: self.network.ca.clone(),
            internal: self.network.internal_destinations.clone(),
            manifest: rtk_codec::to_vec(self).map_err(domain)?,
        };
        pins.set().map_err(domain)?;
        if rtk_codec::to_vec(&pins).map_err(domain)?.len() > 1_048_576 {
            return Err(Error::refused(Outcome::Overloaded, "V pins"));
        }
        Ok(pins)
    }
}

fn directory(state: &Path, gateway: bool) -> PathBuf {
    if gateway {
        state.to_owned()
    } else {
        state.join("custodian")
    }
}
fn publish(dir: &Path, writer: &Writer, before: Option<&[u8]>, bytes: &[u8]) -> Result<()> {
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    tmp.write_all(bytes)?;
    tmp.as_file().sync_all()?;
    writer.replace(before, tmp.into_temp_path(), "V pins changed")?;
    rtk_crypto::private_fs::sync_directory(dir)?;
    Ok(())
}
async fn open(state: &Path, gateway: bool, pins: &Installation) -> Result<Custodian> {
    let dir = directory(state, gateway);
    let compute = custody::pool()?;
    let clock = Arc::new(SystemClock);
    let verifier = pins
        .client(compute.clone(), clock.clone())
        .map_err(domain)?;
    let (keys, store) = if gateway {
        (
            custody::key_store_named(
                &dir.join("custody"),
                rtk_crypto::MachineKey::load_or_create,
                "keys",
                None,
            )?,
            None,
        )
    } else {
        (
            custody::key_store(&dir)?,
            custody::network_provision(state)?
                .map(|n| n.store())
                .transpose()?
                .flatten(),
        )
    };
    Custodian::open(CustodianConfig {
        deployment_keys: None,
        verifier: Some(verifier),
        key_store: keys,
        store: store.unwrap_or_else(|| StoreConfig::Sqlite(dir.join("custodian.db"))),
        clock,
        network: None,
        compute,
        conformance: custody::user_install(SystemClock.now(), [0; 32]),
        cells: rtk_custodian::CellBackend::Unavailable,
        rng: Box::new(rtk_crypto::OsRng),
        gate_minted_lifetime: CustodianConfig::DEFAULT_GATE_MINTED_LIFETIME,
        designations: rtk_custodian::Designations::load(&dir).map_err(domain)?,
        reviewed_adapters: rtk_custodian::adapter::review::Reviews::load(&dir).map_err(domain)?,
    })
    .await
    .map_err(domain)
}
fn report(c: &Custodian, pins: &Installation, plan: &Plan, checked: usize) -> Result<Value> {
    Ok(
        json!({"config":pins.set().map_err(domain)?.id,"generation":pins.generation,"custodian":c.identity().statement_key,
        "checked_pool_verifiers": plan.pool_verifiers.len(),
        "independence":"declared","checked_declarations":pins.keys.len(),"checked_signatures":checked,
        "quorum":pins.threshold,"protocol":"unreviewed"}),
    )
}
pub async fn initialize(state: &Path, gateway: bool, input: Vec<u8>) -> Result<Value> {
    let plan: Plan = parse(&input)?;
    let pins = plan.pins()?;
    if pins.generation != 0 {
        return Err(stale());
    }
    let dir = directory(state, gateway);
    rtk_ipc::ensure_secure_socket_dir(&dir)?;
    let writer = Writer::open(&dir.join(Installation::FILE))?;
    let encoded = rtk_codec::to_vec(&pins).map_err(domain)?;
    let held = writer.read()?;
    if held.as_ref().is_some_and(|old| old.as_slice() != encoded) {
        return Err(stale());
    }
    let c = open(state, gateway, &pins).await?;
    if held.is_none() {
        publish(&dir, &writer, None, &encoded)?
    }
    report(&c, &pins, &plan, 0)
}
pub async fn check(state: &Path, gateway: bool) -> Result<Value> {
    let pins = Installation::read(&directory(state, gateway))
        .map_err(domain)?
        .ok_or_else(stale)?;
    let plan: Plan = rtk_codec::from_slice(&pins.manifest).map_err(domain)?;
    if plan.pins()?.set().map_err(domain)? != pins.set().map_err(domain)? {
        return Err(stale());
    }
    let c = open(state, gateway, &pins).await?;
    let (epoch, checked) = c.check_verifiers().await.map_err(domain)?;
    let mut value = report(&c, &pins, &plan, checked)?;
    value["counter"] = epoch.counter.into();
    Ok(value)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Service {
    previous: Option<Plan>,
    plan: Plan,
    custodian: VerifyingKey,
    listener: ListenerConfig,
}
fn keys(state: &Path) -> Result<Arc<FileKeyStore>> {
    let dir = state.join("authority/verifier");
    if !dir.join("keys.rce").is_file() || !dir.join("machine.key").is_file() {
        return Err(Error::denied("provision a verifier key first"));
    }
    custody::key_store(&dir)
}
fn signer(keys: &FileKeyStore) -> Result<SigningKey> {
    keys.signing_key(VERIFIER_KEY)
        .map_err(domain)?
        .ok_or_else(|| Error::denied("missing verifier key"))
}
impl Service {
    fn validate(&self, key: &VerifyingKey) -> Result<Installation> {
        let pins = self.plan.pins()?;
        let index = pins
            .keys
            .iter()
            .position(|k| k == key)
            .ok_or_else(|| Error::denied("V is outside this set"))?;
        let url = rtk_net::Destination::parse(&pins.urls[index]).map_err(domain)?;
        if url.port() != self.listener.listen.port()
            || !self.listener.certificate.is_absolute()
            || !self.listener.key.is_absolute()
        {
            return Err(Error::denied("V endpoint"));
        }
        match &self.previous {
            None if pins.generation == 0 => {}
            Some(previous) => {
                handover::policy(previous, &self.plan)?;
            }
            _ => return Err(stale()),
        }
        Ok(pins)
    }
}
#[derive(Default, Serialize, Deserialize)]
struct Progress {
    counter: u64,
    head: Option<AnchoredHead>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    step: Option<Signed<AuthorizeVote>>,
    frozen: Option<[u8; 32]>,
    accepted: Option<[u8; 32]>,
    activated: bool,
    halted: bool,
}
impl Progress {
    /// Sign the exact epoch step before adopting its counter, even after
    /// missing a boundary. The vote and head share one journal transaction.
    fn enter(
        &mut self,
        config: rtk_secrets::ConfigId,
        target: Epoch,
        step: Option<&Signed<AuthorizeRequest>>,
        signer: &SigningKey,
    ) -> Result<bool> {
        let current = self
            .step
            .as_ref()
            .and_then(|v| v.statement.request.advance_to)
            .unwrap_or(0);
        if target.config != config || target.counter < current {
            return Err(stale());
        }
        if target.counter == current {
            return Ok(false);
        }
        let request = &step.ok_or_else(stale)?.statement;
        if request.epoch.config != config || request.advance_to != Some(target.counter) {
            return Err(stale());
        }
        check_step(request)?;
        self.step = Some(
            Signed::sign(
                AuthorizeVote {
                    verifier: principal(&signer.verifying_key()),
                    request: request.clone(),
                },
                signer,
            )
            .map_err(domain)?,
        );
        Ok(true)
    }

    fn live(&self, service: &Service) -> bool {
        !self.halted && self.frozen.is_none() && (service.previous.is_none() || self.activated)
    }
    fn load<'a>(
        db: &'a mut Connection,
        keys: &FileKeyStore,
    ) -> Result<(rusqlite::Transaction<'a>, Self)> {
        let tx = db
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(storage)?;
        let bytes: Vec<u8> = tx
            .query_row("SELECT progress FROM service", [], |r| r.get(0))
            .map_err(storage)?;
        let progress: Progress = rtk_codec::from_slice(&bytes).map_err(domain)?;
        if keys.state_counter() > progress.counter {
            return Err(stale());
        }
        Ok((tx, progress))
    }
    fn commit(
        mut self,
        tx: rusqlite::Transaction<'_>,
        keys: &FileKeyStore,
        changed: bool,
    ) -> Result<()> {
        if changed {
            self.counter = self.counter.checked_add(1).ok_or_else(stale)?;
            tx.execute(
                "UPDATE service SET progress=?1",
                [rtk_codec::to_vec(&self).map_err(domain)?],
            )
            .map_err(storage)?;
        }
        tx.commit().map_err(storage)?;
        while keys.state_counter() < self.counter {
            keys.advance_state_counter().map_err(domain)?;
        }
        Ok(())
    }
}
fn database(state: &Path) -> Result<Connection> {
    let db = Connection::open(state.join("authority/verifier/service.db")).map_err(storage)?;
    db.execute_batch("PRAGMA synchronous=FULL;
        CREATE TABLE IF NOT EXISTS transitions (phase BLOB PRIMARY KEY, evidence BLOB NOT NULL);
        CREATE TABLE IF NOT EXISTS service (id INTEGER PRIMARY KEY CHECK(id=1), config BLOB NOT NULL, progress BLOB NOT NULL);
        CREATE TABLE IF NOT EXISTS releases (id BLOB PRIMARY KEY, commitment BLOB NOT NULL, redeemed INTEGER NOT NULL);").map_err(storage)?;
    Ok(db)
}
pub fn install(state: &Path, input: Vec<u8>) -> Result<Value> {
    let service: Service = parse(&input)?;
    let keys = keys(state)?;
    let key = signer(&keys)?.verifying_key();
    let pins = service.validate(&key)?;
    service.listener.tls()?;
    let db = database(state)?;
    let config = rtk_codec::to_vec(&service).map_err(domain)?;
    if keys.state_counter() != 0 {
        return Err(stale());
    }
    db.execute(
        "INSERT OR IGNORE INTO service VALUES(1,?1,?2)",
        rusqlite::params![
            &config,
            rtk_codec::to_vec(&Progress::default()).map_err(domain)?
        ],
    )
    .map_err(storage)?;
    let installed: Vec<u8> = db
        .query_row("SELECT config FROM service", [], |row| row.get(0))
        .map_err(storage)?;
    if installed != config {
        return Err(stale());
    }
    #[cfg(target_os = "linux")]
    let unit = Some(crate::user_service::verifier_unit(state, key)?);
    #[cfg(not(target_os = "linux"))]
    let unit: Option<PathBuf> = None;
    Ok(
        json!({"config":pins.set().map_err(domain)?.id,"key":key,"independence":"declared","unit":unit}),
    )
}

struct Member {
    keys: Arc<FileKeyStore>,
    signer: SigningKey,
    db: Connection,
    service: Service,
    pins: Installation,
    config: rtk_secrets::ConfigId,
}
impl Member {
    fn load(state: &Path) -> Result<Self> {
        let keys = keys(state)?;
        let signer = signer(&keys)?;
        let db = database(state)?;
        let config: Vec<u8> = db
            .query_row("SELECT config FROM service", [], |row| row.get(0))
            .map_err(storage)?;
        let service: Service = rtk_codec::from_slice(&config).map_err(domain)?;
        let pins = service.validate(&signer.verifying_key())?;
        let config = pins.set().map_err(domain)?.id;
        Ok(Self {
            keys,
            signer,
            db,
            service,
            pins,
            config,
        })
    }
    fn decide(&mut self, online: OnlineRequest) -> Result<Vec<u8>> {
        let request = &online.request.statement;
        if request.advance_to.is_some() {
            check_step(request)?;
        }
        let (tx, mut progress) = Progress::load(&mut self.db, &self.keys)?;
        if !progress.live(&self.service) {
            return Err(stale());
        }
        let mut changed = progress.enter(
            self.config,
            request.epoch,
            online.step.as_ref(),
            &self.signer,
        )?;
        if let Some(proposal) = &request.anchor {
            let previous = &proposal.previous;
            if request.release.is_some()
                || previous.epoch.config != self.config
                || previous.epoch > request.epoch
                || (previous.epoch != request.epoch
                    && (previous.digest != proposal.next_digest
                        || online.step.as_ref().is_none_or(|s| {
                            s.statement.epoch != previous.epoch
                                || s.statement.advance_to != Some(request.epoch.counter)
                        })))
                || AnchorGuard::new(previous.clone())
                    .commit_command(proposal.next_digest, request.epoch)
                    .map_err(domain)?
                    != request.command
            {
                return Err(stale());
            }
            let next = AnchoredHead {
                sequence: Seq(previous.sequence.0.checked_add(1).ok_or_else(stale)?),
                digest: proposal.next_digest,
                epoch: request.epoch,
                ..previous.clone()
            };
            if progress.head.as_ref() != Some(&next) {
                follow(
                    &self.pins,
                    progress.head.as_ref(),
                    previous,
                    &online.previous,
                )?;
                progress.head = Some(next);
                changed = true;
            }
        }
        if let Some(release) = request.release {
            let existing: Option<(Vec<u8>, bool)> = tx
                .query_row(
                    "SELECT commitment,redeemed FROM releases WHERE id=?1",
                    [release.0.as_slice()],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()
                .map_err(storage)?;
            if let Some((existing, redeemed)) = existing {
                if redeemed || existing != request.command {
                    return Err(Error::refused(Outcome::CasConflict, "logical release"));
                }
            } else {
                tx.execute(
                    "INSERT INTO releases VALUES(?1,?2,0)",
                    [release.0.as_slice(), request.command.as_slice()],
                )
                .map_err(storage)?;
                changed = true;
            }
        }
        progress.commit(tx, &self.keys, changed)?;
        let vote = Signed::sign(
            AuthorizeVote {
                verifier: principal(&self.signer.verifying_key()),
                request: online.request.statement,
            },
            &self.signer,
        )
        .map_err(domain)?;
        rtk_codec::to_vec(&vote).map_err(domain)
    }
}

/// The custodian clock can propose an hour, but it cannot advance a
/// verifier beyond that verifier's own hour. A slow clock costs availability.
fn check_step(request: &AuthorizeRequest) -> Result<()> {
    let target = request.advance_to.ok_or_else(stale)?;
    let hour = SystemClock.now().as_millis() / rtk_types::DurationMs::from_hours(1).as_millis();
    if request.anchor.is_some()
        || request.release.is_some()
        || target <= request.epoch.counter
        || target > hour
        || request.command != request.epoch.command(target).map_err(domain)?
    {
        return Err(stale());
    }
    Ok(())
}

fn follow(
    pins: &Installation,
    known: Option<&AnchoredHead>,
    head: &AnchoredHead,
    certificate: &Certificate,
) -> Result<()> {
    if let Some(old) = known {
        if old == head {
            return Ok(());
        }
        if old.sequence >= head.sequence || old.fencing > head.fencing {
            return Err(stale());
        }
    } else if head.sequence.0 == 0 && head.fencing == 1 {
        return Ok(());
    }
    let first = &certificate.first().ok_or_else(stale)?.statement.request;
    let p = first.anchor.as_ref().ok_or_else(stale)?;
    if first.epoch != head.epoch
        || p.previous.sequence.0.checked_add(1) != Some(head.sequence.0)
        || p.next_digest != head.digest
        || p.previous.fencing != head.fencing
        || certificate.len() > pins.keys.len()
    {
        return Err(stale());
    }
    let count = pins
        .keys
        .iter()
        .filter(|key| {
            certificate.iter().any(|v| {
                v.statement.verifier == principal(key)
                    && v.statement.request == *first
                    && v.verify(key).is_ok()
            })
        })
        .count();
    if count < usize::from(pins.threshold) {
        return Err(stale());
    }
    Ok(())
}
#[derive(Clone)]
struct Server {
    custodian: VerifyingKey,
    member: Arc<Mutex<Member>>,
    compute: Arc<rtk_crypto::ComputePool>,
}
async fn post_vote(
    State(server): State<Server>,
    body: Bytes,
) -> std::result::Result<Vec<u8>, StatusCode> {
    server
        .compute
        .submit(move || {
            let online: OnlineRequest = rtk_codec::from_slice_with_limits(
                &body,
                rtk_codec::Limits {
                    max_size: 65536,
                    max_depth: 24,
                    max_seq_len: 256,
                },
            )
            .map_err(domain)?;
            online.request.verify(&server.custodian).map_err(domain)?;
            if let Some(step) = &online.step {
                step.verify(&server.custodian).map_err(domain)?;
            }
            server.member.lock().map_err(|_| stale())?.decide(online)
        })
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
        .await
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
        .map_err(|_| StatusCode::FORBIDDEN)
}
pub async fn serve(state: &Path) -> Result<()> {
    let member = Member::load(state)?;
    let tls = member.service.listener.tls()?;
    let listener = tokio::net::TcpListener::bind(member.service.listener.listen).await?;
    let server = Server {
        custodian: member.service.custodian,
        member: Arc::new(Mutex::new(member)),
        compute: custody::pool()?,
    };
    let router = Router::new()
        .route("/v", post(post_vote).layer(DefaultBodyLimit::max(65536)))
        .route(
            "/v/change",
            post(handover::post_change).layer(DefaultBodyLimit::max(handover::LIMIT)),
        )
        .with_state(server);
    crate::inbound_https::serve(
        listener,
        move || tls.clone(),
        router,
        CancellationToken::new(),
    )
    .await
}
