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
    verifier::{AuthorizeVote, Certificate, Installation, OnlineRequest, principal},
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

pub(super) const VIEW: &str = "V sees identifiers, epochs, commitments and signatures, never values, policies or destinations. Availability: ";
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
    generation: u32,
    configuration: VerifierConfiguration,
    urls: Vec<String>,
    network: WitnessNetwork,
}
impl Plan {
    fn pins(&self) -> Result<Installation> {
        let c = &self.configuration;
        c.validate().map_err(domain)?;
        if c.members.iter().any(|m| {
            m.statement
                .availability_commitment
                .strip_prefix(VIEW)
                .is_none_or(|s| s.trim().is_empty())
        }) || c.bootstrap
            || c.trusted_clock
            || self.urls.iter().any(|url| !url.ends_with("/v"))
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
        reviewed_adapters: Default::default(),
    })
    .await
    .map_err(domain)
}
fn report(c: &Custodian, pins: &Installation, checked: usize) -> Result<Value> {
    Ok(
        json!({"config":pins.set().map_err(domain)?.id,"generation":pins.generation,"custodian":c.identity().statement_key,
        "independence":"declared","checked_declarations":pins.keys.len(),"checked_signatures":checked,
        "quorum":pins.threshold,"protocol":"unreviewed"}),
    )
}
pub async fn initialize(state: &Path, gateway: bool, input: Vec<u8>) -> Result<Value> {
    let pins = parse::<Plan>(&input)?.pins()?;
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
    report(&c, &pins, 0)
}
pub async fn check(state: &Path, gateway: bool) -> Result<Value> {
    let pins = Installation::read(&directory(state, gateway))
        .map_err(domain)?
        .ok_or_else(stale)?;
    let c = open(state, gateway, &pins).await?;
    report(&c, &pins, c.check_verifiers().await.map_err(domain)?)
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
            || url.url() != format!("{}/v", url.origin().as_str())
            || pins.generation != 0
            || self.previous.is_some()
        {
            return Err(Error::denied("V endpoint or generation"));
        }
        Ok(pins)
    }
}
#[derive(Default, Serialize, Deserialize)]
struct Progress {
    counter: u64,
    head: Option<AnchoredHead>,
}
fn database(state: &Path) -> Result<Connection> {
    let db = Connection::open(state.join("authority/verifier/service.db")).map_err(storage)?;
    db.execute_batch("PRAGMA synchronous=FULL;
        CREATE TABLE IF NOT EXISTS service (id INTEGER PRIMARY KEY CHECK(id=1), config BLOB NOT NULL, progress BLOB NOT NULL);
        CREATE TABLE IF NOT EXISTS releases (id BLOB PRIMARY KEY, commitment BLOB NOT NULL);").map_err(storage)?;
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
    Ok(json!({"config":pins.set().map_err(domain)?.id,"key":key,"independence":"declared"}))
}

struct Member {
    keys: Arc<FileKeyStore>,
    signer: SigningKey,
    db: Connection,
    service: Service,
    pins: Installation,
    epoch: Epoch,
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
        let epoch = Epoch {
            config: pins.set().map_err(domain)?.id,
            counter: 0,
        };
        Ok(Self {
            keys,
            signer,
            db,
            service,
            pins,
            epoch,
        })
    }
    fn decide(&mut self, body: &[u8]) -> Result<Vec<u8>> {
        let online: OnlineRequest = rtk_codec::from_slice_with_limits(
            body,
            rtk_codec::Limits {
                max_size: 65536,
                max_depth: 24,
                max_seq_len: 256,
            },
        )
        .map_err(domain)?;
        let request = online
            .request
            .verify(&self.service.custodian)
            .map_err(domain)?;
        if request.epoch != self.epoch {
            return Err(stale());
        }
        let tx = self
            .db
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(storage)?;
        let bytes: Vec<u8> = tx
            .query_row("SELECT progress FROM service", [], |r| r.get(0))
            .map_err(storage)?;
        let mut progress: Progress = rtk_codec::from_slice(&bytes).map_err(domain)?;
        if self.keys.state_counter() > progress.counter {
            return Err(stale());
        }
        let mut changed = false;
        if let Some(proposal) = &request.anchor {
            let previous = &proposal.previous;
            if request.release.is_some()
                || previous.epoch != self.epoch
                || AnchorGuard::new(previous.clone())
                    .commit_command(proposal.next_digest, self.epoch)
                    .map_err(domain)?
                    != request.command
            {
                return Err(stale());
            }
            let next = AnchoredHead {
                sequence: Seq(previous.sequence.0.checked_add(1).ok_or_else(stale)?),
                digest: proposal.next_digest,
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
            let existing: Option<Vec<u8>> = tx
                .query_row(
                    "SELECT commitment FROM releases WHERE id=?1",
                    [release.0.as_slice()],
                    |r| r.get(0),
                )
                .optional()
                .map_err(storage)?;
            if let Some(existing) = existing {
                if existing != request.command {
                    return Err(Error::refused(Outcome::CasConflict, "logical release"));
                }
            } else {
                tx.execute(
                    "INSERT INTO releases VALUES(?1,?2)",
                    [release.0.as_slice(), request.command.as_slice()],
                )
                .map_err(storage)?;
                changed = true;
            }
        }
        if changed {
            progress.counter = progress.counter.checked_add(1).ok_or_else(stale)?;
            tx.execute(
                "UPDATE service SET progress=?1",
                [rtk_codec::to_vec(&progress).map_err(domain)?],
            )
            .map_err(storage)?;
        }
        tx.commit().map_err(storage)?;
        while self.keys.state_counter() < progress.counter {
            self.keys.advance_state_counter().map_err(domain)?;
        }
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
    member: Arc<Mutex<Member>>,
    compute: Arc<rtk_crypto::ComputePool>,
}
async fn post_vote(
    State(server): State<Server>,
    body: Bytes,
) -> std::result::Result<Vec<u8>, StatusCode> {
    server
        .compute
        .submit(move || server.member.lock().map_err(|_| stale())?.decide(&body))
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
        member: Arc::new(Mutex::new(member)),
        compute: custody::pool()?,
    };
    let router = Router::new()
        .route("/v", post(post_vote))
        .layer(DefaultBodyLimit::max(65536))
        .with_state(server);
    crate::inbound_https::serve(
        listener,
        move || tls.clone(),
        router,
        CancellationToken::new(),
    )
    .await
}
