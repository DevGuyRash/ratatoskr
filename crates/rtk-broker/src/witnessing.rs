//! Periodic journal-head witnessing, independent retention and peer mirrors (PRD §19).
use crate::{BrokerError, BrokerResult};
use rtk_env::log::{Step, note};
use rtk_kt::{CheckpointNote, JournalKind, LogHead, RecordLog, SqliteStore, WitnessedJournalHead};
use rtk_store::{JournalApplier, JournalStore, PrimaryStore};
use rtk_types::{HasOutcome, Outcome};
use serde::{Deserialize, Serialize};
use std::{
    net::IpAddr,
    path::PathBuf,
    sync::{Arc, Mutex},
};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WitnessNetwork {
    pub ca: Vec<Vec<u8>>,
    pub internal_destinations: Vec<(String, Vec<IpAddr>)>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct JournalWitnessing {
    pub policy: rtk_kt::WitnessPolicy,
    pub origin: String,
    /// This file is retained outside the broker primary and its backup set, as §19 requires.
    pub retained_heads: PathBuf,
    pub network: WitnessNetwork,
}

/// Where the audit log lives: beside the retained heads that anchor it, when there are any. Were
/// it in the broker's state, restoring that state would rewind the log to before its witnessed
/// heads, which is what a rewritten log looks like (§9.3), and the broker could never start.
/// `former` are the retained heads of a server that this one took over from (§18.4). Its log goes
/// on, so it is looked for beside them first.
pub(crate) fn audit_database(
    configuration: Option<&JournalWitnessing>,
    state: &std::path::Path,
    former: Option<&std::path::Path>,
) -> BrokerResult<PathBuf> {
    let inside = former
        .map(|heads| heads.with_extension("audit.db"))
        .filter(|path| path.is_file())
        .unwrap_or_else(|| state.join("audit.db"));
    let Some(configuration) = configuration else {
        return Ok(inside);
    };
    let path = configuration.retained_heads.with_extension("audit.db");
    let failed = |error: &dyn std::fmt::Display| BrokerError::Config(format!("audit log: {error}"));
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| failed(&e))?;
    }
    // A log from before the broker was witnessed, or from a release that kept it in the state.
    if !path.exists() && inside.exists() {
        copy_audit(&inside, &path)?;
    }
    Ok(path)
}

/// Whether the configuration at `path` is one a broker can publish its journal heads with. That
/// the retained file lies outside the broker's own state is checked where that state is known.
pub fn check(path: &std::path::Path) -> BrokerResult<()> {
    let bytes = std::fs::read(path).map_err(|e| BrokerError::Config(e.to_string()))?;
    let config: JournalWitnessing = crate::wire::decode(&bytes)?;
    if !config.retained_heads.is_absolute() {
        return Err(BrokerError::refused(Outcome::Malformed));
    }
    config.network(Arc::new(rtk_env::SystemClock)).map(drop)
}

impl JournalWitnessing {
    fn network(&self, clock: Arc<dyn rtk_env::Clock>) -> BrokerResult<rtk_net::Network> {
        self.policy.validate()?;
        network(
            &self.network,
            &self
                .policy
                .witnesses
                .iter()
                .map(|w| w.cosigning_endpoint.clone())
                .collect::<Vec<_>>(),
            clock,
        )
    }
}

/// Copy the audit log at `from`, whose server need not be stopped, to `to`.
pub(crate) fn copy_audit(from: &std::path::Path, to: &std::path::Path) -> BrokerResult<()> {
    let failed = |error: &dyn std::fmt::Display| BrokerError::Config(format!("audit log: {error}"));
    let mut pending = to.to_path_buf().into_os_string();
    pending.push(".pending");
    let _ = std::fs::remove_file(&pending);
    rusqlite::Connection::open(from)
        .and_then(|db| db.execute("VACUUM INTO ?1", [pending.to_string_lossy()]))
        .map_err(|e| failed(&e))?;
    std::fs::File::open(&pending)
        .and_then(|file| file.sync_all())
        .and_then(|()| std::fs::rename(&pending, to))
        .map_err(|e| failed(&e))
}

/// The audit log that a server takes over has to reach what the former server's witnesses saw of it.
/// `heads` is that server's file of retained journal heads, whose trust the operator vouches for.
pub(crate) fn verify_former_audit(
    audit: &crate::audit::AuditStore,
    heads: &std::path::Path,
    trust: &crate::WitnessedHeads,
    former: &crate::keys::Former,
    now: rtk_types::Timestamp,
) -> BrokerResult<()> {
    let bytes = match std::fs::read(heads.with_extension("audit.rce")) {
        Ok(bytes) => bytes,
        // Its witnesses saw journals and never an audit log.
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(_) => return Err(BrokerError::refused(Outcome::JournalUnavailable)),
    };
    let retained: Vec<WitnessedJournalHead> = crate::wire::decode(&bytes)?;
    // A change of its keys between two publications leaves the two files under different ones.
    let keys: Vec<_> = std::iter::once(trust.log_key.clone())
        .chain(former.logs_of(&trust.log_key))
        .collect();
    for witnessed in &retained {
        let seen = keys.iter().any(|key| {
            rtk_kt::check_journal_mirror(
                JournalKind::Audit,
                witnessed,
                &witnessed.journal_head,
                &trust.policy,
                &trust.origin,
                key,
                now,
            )
            .is_ok()
        });
        if !seen || !audit.holds(&witnessed.journal_head)? {
            rtk_env::log::note!(
                Refused,
                rtk_env::log::Step::Broker,
                "the former server's audit log does not reach what its witnesses signed, restore the whole log",
                position = witnessed.journal_head.position
            );
            return Err(BrokerError::Failed(
                "missing or damaged signed space audit history",
            ));
        }
    }
    Ok(())
}

/// Consume the external audit anchors before a restore or publication can replace them.
pub(crate) fn verify_audit(
    audit: &crate::audit::AuditStore,
    configuration: Option<&JournalWitnessing>,
    keys: &crate::BrokerKeys,
    now: rtk_types::Timestamp,
) -> BrokerResult<()> {
    audit.verify(
        &keys.verifying_key(),
        &audit_anchors(configuration, keys, now)?,
    )
}

fn audit_anchors(
    configuration: Option<&JournalWitnessing>,
    keys: &crate::BrokerKeys,
    now: rtk_types::Timestamp,
) -> BrokerResult<Vec<rtk_proto::JournalHead>> {
    let mut heads = Vec::new();
    if let Some(configuration) = configuration {
        let path = configuration.retained_heads.with_extension("audit.rce");
        match std::fs::read(&path) {
            Ok(bytes) => {
                let log_key = keys.retained_log(&bytes, true);
                let retained: Vec<WitnessedJournalHead> = crate::wire::decode(&bytes)?;
                for witnessed in retained {
                    rtk_kt::check_journal_mirror(
                        JournalKind::Audit,
                        &witnessed,
                        &witnessed.journal_head,
                        &configuration.policy,
                        &configuration.origin,
                        &log_key,
                        now,
                    )?;
                    heads.push(witnessed.journal_head);
                }
            }
            Err(error)
                if error.kind() == std::io::ErrorKind::NotFound
                    && !configuration.retained_heads.exists() => {}
            Err(_) => return Err(BrokerError::refused(Outcome::JournalUnavailable)),
        }
    }
    Ok(heads)
}

pub(crate) struct Publisher {
    config: JournalWitnessing,
    network: rtk_net::Network,
    log: Mutex<RecordLog<SqliteStore>>,
    cycle: tokio::sync::Mutex<()>,
}

/// The operator's route to the witnesses.
pub fn network(
    config: &WitnessNetwork,
    endpoints: &[String],
    clock: Arc<dyn rtk_env::Clock>,
) -> BrokerResult<rtk_net::Network> {
    rtk_net::Network::https(endpoints, &config.ca, &config.internal_destinations, clock)
        .map_err(|error| BrokerError::refused(error.outcome()))
}

/// Have the witnesses of `policy` co-sign `checkpoint` over C2SP tlog-witness (§7.6), registering
/// the log where it is new, and return it once enough independent ones did. A witness that is
/// unreachable or answers wrongly does not count. `consistency` proves growth from the head a
/// witness holds; `running` stops between requests.
pub async fn cosign<F>(
    network: &rtk_net::Network,
    policy: &rtk_kt::WitnessPolicy,
    log_key: &rtk_kt::TransparencyPublicKey,
    checkpoint: CheckpointNote,
    now: impl Fn() -> rtk_types::Timestamp,
    running: impl Fn() -> BrokerResult<()>,
    consistency: impl Fn(LogHead) -> F,
) -> BrokerResult<CheckpointNote>
where
    F: Future<Output = BrokerResult<Vec<u8>>>,
{
    let hash =
        data_encoding::HEXLOWER.encode(&rtk_crypto::sha256(checkpoint.head().origin.as_bytes()));
    let checkpoint = checkpoint.log_only(log_key)?;
    let mut combined = checkpoint.clone();
    let mut signed = std::collections::BTreeSet::new();
    for (index, witness) in policy.witnesses.iter().enumerate() {
        running()?;
        if signed.contains(&witness.public_key.to_bytes()) {
            continue;
        }
        let endpoint = witness.cosigning_endpoint.trim_end_matches('/');
        let old = request(
            network,
            &format!("{endpoint}/{hash}/checkpoint"),
            Vec::new(),
        )
        .await;
        let old = match old {
            Ok(response) if response.status == http::StatusCode::OK => {
                let Ok(note) = CheckpointNote::from_note(response.body.to_vec()) else {
                    note!(
                        Warn,
                        Step::Journal,
                        "a witness answers with no checkpoint; it does not count",
                        witness = index
                    );
                    continue;
                };
                // The last head may predate a key change. The witness's
                // own signature suffices to identify its consistency point.
                // Only the live log key can sign the checkpoint we submit.
                if note.head().origin != checkpoint.head().origin
                    || (note.verify_log_signature(log_key).is_err()
                        && witness
                            .timely_signature(
                                &note,
                                now(),
                                rtk_types::DurationMs::from_millis(u64::MAX),
                            )
                            .is_none())
                {
                    note!(
                        Warn,
                        Step::Journal,
                        "a witness holds a checkpoint of another log or key; it does not count",
                        witness = index
                    );
                    continue;
                }
                note.head().clone()
            }
            Ok(response) if response.status == http::StatusCode::NOT_FOUND => {
                #[derive(Serialize)]
                struct Registration<'a> {
                    origin: &'a str,
                    key: rtk_kt::TransparencyPublicKey,
                }
                let registration = serde_json::to_vec(&Registration {
                    origin: &checkpoint.head().origin,
                    key: log_key.clone(),
                })
                .map_err(|_| BrokerError::refused(Outcome::Malformed))?;
                running()?;
                if !matches!(request(network, &format!("{endpoint}/register"), registration).await, Ok(response) if response.status == http::StatusCode::OK)
                {
                    note!(
                        Warn,
                        Step::Journal,
                        "a witness does not register the log; it does not count",
                        witness = index
                    );
                    continue;
                }
                LogHead::empty(checkpoint.head().origin.clone())?
            }
            Ok(response) => {
                note!(
                    Warn,
                    Step::Journal,
                    "a witness refuses to show its checkpoint; it does not count",
                    witness = index,
                    status = response.status.as_u16()
                );
                continue;
            }
            Err(error) => {
                note!(
                    Warn,
                    Step::Journal,
                    "a witness is not reached; it does not count",
                    witness = index,
                    outcome = rtk_types::HasOutcome::outcome(&error)
                );
                continue;
            }
        };
        let old_size = old.size;
        let proof = match consistency(old).await {
            Ok(proof) => proof,
            Err(error) => {
                note!(
                    Warn,
                    Step::Journal,
                    "the log does not prove its growth to a witness; it does not count",
                    witness = index,
                    size = old_size,
                    outcome = rtk_types::HasOutcome::outcome(&error)
                );
                continue;
            }
        };
        let body = rtk_kt::AddCheckpointRequest {
            old_size,
            consistency_proof: proof,
            checkpoint: checkpoint.as_bytes().to_vec(),
        }
        .to_bytes()?;
        running()?;
        let response = match request(network, &format!("{endpoint}/add-checkpoint"), body).await {
            Ok(r) => r,
            Err(error) => {
                note!(
                    Warn,
                    Step::Journal,
                    "a witness does not answer a new checkpoint; it does not count",
                    witness = index,
                    outcome = rtk_types::HasOutcome::outcome(&error)
                );
                continue;
            }
        };
        if response.status != http::StatusCode::OK {
            note!(
                Warn,
                Step::Journal,
                "a witness refuses a new checkpoint; it does not count",
                witness = index,
                status = response.status.as_u16()
            );
            continue;
        }
        let mut bytes = checkpoint.as_bytes().to_vec();
        bytes.extend_from_slice(&response.body);
        let Ok(observed) = CheckpointNote::from_note(bytes) else {
            note!(
                Warn,
                Step::Journal,
                "a witness answers with no signature; it does not count",
                witness = index
            );
            continue;
        };
        if let Some(signature) =
            witness.timely_signature(&observed, now(), rtk_types::defaults::KT_MAX_STALENESS)
        {
            combined = combined.with_signature(signature.clone())?;
            signed.insert(witness.public_key.to_bytes());
        } else {
            note!(
                Warn,
                Step::Journal,
                "a witness has no timely signature of its key on the checkpoint; it does not count",
                witness = index
            );
        }
    }
    rtk_kt::evaluate_freshness(
        &combined,
        None,
        &[],
        policy,
        now(),
        rtk_types::defaults::KT_MAX_STALENESS,
        &checkpoint.head().origin,
        log_key,
    )?
    .require_fresh(now())?;
    Ok(combined)
}

async fn request(
    network: &rtk_net::Network,
    url: &str,
    body: Vec<u8>,
) -> BrokerResult<rtk_net::HttpResponse> {
    network
        .send(
            rtk_net::HttpRequest::new(
                if body.is_empty() {
                    http::Method::GET
                } else {
                    http::Method::POST
                },
                rtk_net::Destination::parse(url).map_err(|e| BrokerError::refused(e.outcome()))?,
                zeroize::Zeroizing::new(body),
            ),
            rtk_net::Limits {
                response_bytes: 20_000,
                ..Default::default()
            },
            rtk_net::SendProgress::default(),
        )
        .await
        .map_err(|e| BrokerError::refused(e.outcome()))
}

impl Publisher {
    /// A newly linked peer receives the durable snapshot even without a new journal head (§19).
    pub(crate) fn retained_heads(&self) -> BrokerResult<Option<crate::WitnessedHeads>> {
        match std::fs::read(&self.config.retained_heads) {
            Ok(bytes) => Ok(Some(crate::wire::decode(&bytes)?)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(BrokerError::Config(error.to_string())),
        }
    }

    pub(crate) fn open(
        config: JournalWitnessing,
        state: &std::path::Path,
        clock: Arc<dyn rtk_env::Clock>,
        keys: &crate::BrokerKeys,
    ) -> BrokerResult<Self> {
        config.policy.validate()?;
        let state = rtk_crypto::private_fs::canonical(state)
            .map_err(|e| BrokerError::Config(e.to_string()))?;
        let parent = config
            .retained_heads
            .parent()
            .ok_or_else(|| BrokerError::refused(Outcome::Malformed))?;
        std::fs::create_dir_all(parent).map_err(|e| BrokerError::Config(e.to_string()))?;
        let parent = rtk_crypto::private_fs::canonical(parent)
            .map_err(|e| BrokerError::Config(e.to_string()))?;
        if !config.retained_heads.is_absolute() || parent.starts_with(&state) {
            return Err(BrokerError::Config(
                "witnessed heads must be retained outside primary state and backups".into(),
            ));
        }
        let now = clock.now();
        let network = config.network(clock)?;
        let path = config.retained_heads.with_extension("log.db");
        let legacy = state.join("journal-log.db");
        if !path.exists() && legacy.exists() {
            let pending = tempfile::NamedTempFile::new_in(&parent)
                .map_err(|e| BrokerError::Config(e.to_string()))?;
            SqliteStore::open(&legacy)?.copy_to(pending.path())?;
            pending
                .as_file()
                .sync_all()
                .map_err(|e| BrokerError::Config(e.to_string()))?;
            pending
                .persist_noclobber(&path)
                .map_err(|e| BrokerError::Config(e.to_string()))?;
            rtk_crypto::private_fs::sync_directory(&parent)
                .map_err(|e| BrokerError::Config(e.to_string()))?;
        }
        let log = RecordLog::open(config.origin.clone(), SqliteStore::open(&path)?)?;
        let mut anchors = Vec::new();
        if config.retained_heads.exists() {
            let bytes = std::fs::read(&config.retained_heads)
                .map_err(|e| BrokerError::Config(e.to_string()))?;
            let log_key = keys.retained_log(&bytes, false);
            let old: crate::WitnessedHeads = crate::wire::decode(&bytes)?;
            anchors.extend(
                old.authority
                    .into_iter()
                    .map(|h| (JournalKind::Authority, h, log_key.clone())),
            );
            anchors.extend(
                old.evidence
                    .into_iter()
                    .map(|h| (JournalKind::Evidence, h, log_key.clone())),
            );
        }
        let audit_path = config.retained_heads.with_extension("audit.rce");
        if audit_path.exists() {
            let bytes =
                std::fs::read(audit_path).map_err(|e| BrokerError::Config(e.to_string()))?;
            let log_key = keys.retained_log(&bytes, true);
            let old: Vec<WitnessedJournalHead> = crate::wire::decode(&bytes)?;
            anchors.extend(
                old.into_iter()
                    .map(|h| (JournalKind::Audit, h, log_key.clone())),
            );
        }
        for (kind, anchor, log_key) in anchors {
            rtk_kt::check_journal_mirror(
                kind,
                &anchor,
                &anchor.journal_head,
                &config.policy,
                &config.origin,
                &log_key,
                now,
            )?;
            log.consistency(anchor.checkpoint.head()).map_err(|_| {
                BrokerError::Config(
                    "retained record log is behind or inconsistent with its witnessed anchor"
                        .into(),
                )
            })?;
        }
        Ok(Self {
            config,
            network,
            log: Mutex::new(log),
            cycle: tokio::sync::Mutex::new(()),
        })
    }

    async fn cosign<P, J>(
        &self,
        shared: &Arc<crate::context::Shared<P, J>>,
        checkpoint: CheckpointNote,
        kt: bool,
    ) -> BrokerResult<CheckpointNote>
    where
        P: PrimaryStore + JournalApplier + Clone + 'static,
        J: JournalStore + Clone + 'static,
    {
        let log = shared.publisher.clone();
        cosign(
            &self.network,
            &self.config.policy,
            &shared.keys.kt_log().public_key(),
            checkpoint,
            || shared.now(),
            || shared.check_running(),
            |old| {
                let publisher = log.clone();
                let kt_log = shared.kt.clone();
                crate::space::run_compute(shared, move || {
                    if kt {
                        return kt_log.consistency(&old);
                    }
                    Ok(publisher
                        .as_ref()
                        .ok_or_else(|| BrokerError::refused(Outcome::TargetUnavailable))?
                        .log
                        .lock()
                        .map_err(|_| BrokerError::refused(Outcome::Failed))?
                        .consistency(&old)?)
                })
            },
        )
        .await
    }

    pub(crate) async fn publish<P, J>(
        &self,
        shared: &Arc<crate::context::Shared<P, J>>,
    ) -> BrokerResult<crate::WitnessedHeads>
    where
        P: PrimaryStore + JournalApplier + Clone + 'static,
        J: JournalStore + Clone + 'static,
    {
        let _cycle = self.cycle.lock().await;
        shared.check_running()?;
        if shared.journals.mode() != crate::ServingMode::Serving {
            return Err(BrokerError::refused(Outcome::JournalUnavailable));
        }
        let audit = shared.audit.clone();
        let configuration = self.config.clone();
        let keys = shared.keys.clone();
        let now = shared.now();
        crate::space::run_compute(shared, move || {
            audit.verify_anchors(
                &keys.verifying_key(),
                &audit_anchors(Some(&configuration), &keys, now)?,
            )
        })
        .await?;
        let authority = crate::audit::collect(shared).await?;
        let evidence = heads(shared, &shared.journals.evidence).await?;
        shared.check_running()?;
        let publisher = shared
            .publisher
            .clone()
            .ok_or_else(|| BrokerError::refused(Outcome::TargetUnavailable))?;
        let keys = shared.keys.clone();
        let audit = shared.audit.clone();
        let (checkpoint, indexed, audit_proofs) = crate::space::run_compute(shared, move || {
            let mut log = publisher
                .log
                .lock()
                .map_err(|_| BrokerError::refused(Outcome::Failed))?;
            let mut indexed = Vec::new();
            let inputs = authority
                .iter()
                .map(|head| (JournalKind::Authority, head))
                .chain(evidence.iter().map(|head| (JournalKind::Evidence, head)));
            for (kind, head) in inputs {
                let index = log.append_once(rtk_kt::encode_journal_head(kind, head)?)?;
                indexed.push((kind, *head, index));
            }
            let mut audit_proofs = Vec::new();
            for head in audit.heads()? {
                let index =
                    log.append_once(rtk_kt::encode_journal_head(JournalKind::Audit, &head)?)?;
                audit_proofs.push((head, index));
            }
            let note = log.checkpoint(keys.kt_log())?;
            let indexed = indexed
                .into_iter()
                .map(|(kind, head, index)| Ok((kind, head, index, log.inclusion(index)?)))
                .collect::<BrokerResult<Vec<_>>>()?;
            let audit_proofs = audit_proofs
                .into_iter()
                .map(|(head, index)| Ok((head, index, log.inclusion(index)?)))
                .collect::<BrokerResult<Vec<_>>>()?;
            Ok((note, indexed, audit_proofs))
        })
        .await?;
        let checkpoint = self.cosign(shared, checkpoint, false).await?;
        let mut retained = crate::WitnessedHeads {
            policy: self.config.policy.clone(),
            origin: self.config.origin.clone(),
            log_key: shared.keys.kt_log().public_key(),
            authority: Vec::new(),
            evidence: Vec::new(),
        };
        for (kind, head, index, inclusion) in indexed {
            let witnessed = WitnessedJournalHead {
                kind,
                journal_head: head,
                checkpoint: checkpoint.clone(),
                kt_index: index,
                inclusion_proof: inclusion,
            };
            rtk_kt::check_journal_mirror(
                kind,
                &witnessed,
                &head,
                &retained.policy,
                &retained.origin,
                &retained.log_key,
                shared.now(),
            )?;
            if kind == JournalKind::Authority {
                retained.authority.push(witnessed);
            } else {
                retained.evidence.push(witnessed);
            }
        }
        let path = self.config.retained_heads.clone();
        let bytes = rtk_codec::to_vec(&retained)?;
        let audit_proofs: Vec<_> = audit_proofs
            .into_iter()
            .map(|(head, index, inclusion)| WitnessedJournalHead {
                kind: JournalKind::Audit,
                journal_head: head,
                checkpoint: checkpoint.clone(),
                kt_index: index,
                inclusion_proof: inclusion,
            })
            .collect();
        let audit_path = self.config.retained_heads.with_extension("audit.rce");
        let audit_bytes = rtk_codec::to_vec(&audit_proofs)?;
        let candidate = retained.clone();
        let now = shared.now();
        let keys = shared.keys.clone();
        let changed = crate::space::run_compute(shared, move || {
            if path.exists() {
                let previous =
                    std::fs::read(&path).map_err(|e| BrokerError::Config(e.to_string()))?;
                let old: crate::WitnessedHeads = crate::wire::decode(&previous)?;
                if old.log_key != keys.retained_log(&previous, false)
                    || candidate.origin != old.origin
                    || candidate.policy != old.policy
                {
                    return Err(BrokerError::refused(Outcome::PolicyDenied));
                }
                candidate.check_positions(Some(&old), now)?;
                let same_journals = [&old.authority, &old.evidence]
                    .into_iter()
                    .zip([&candidate.authority, &candidate.evidence])
                    .all(|(old, new)| {
                        old.iter()
                            .map(|h| h.journal_head)
                            .eq(new.iter().map(|h| h.journal_head))
                    });
                let old_audit: Vec<WitnessedJournalHead> = crate::wire::decode(
                    &std::fs::read(&audit_path).map_err(|e| BrokerError::Config(e.to_string()))?,
                )?;
                if same_journals
                    && candidate.log_key == old.log_key
                    && old_audit
                        .iter()
                        .map(|h| h.journal_head)
                        .eq(audit_proofs.iter().map(|h| h.journal_head))
                {
                    return Ok(false);
                }
            } else {
                candidate.check_extension(None, now)?;
            }
            // Publish the audit anchor first: a crash may leave it newer than the journal
            // anchor, but can never make a published journal snapshot lose its audit anchor.
            persist(&audit_path, &audit_bytes)?;
            persist(&path, &bytes)?;
            Ok(true)
        })
        .await?;
        if changed && let Some(federation) = &shared.federation {
            federation.mirror_heads();
        }
        if let Err(error) = self.witness_keys(shared).await {
            note!(
                Warn,
                Step::Journal,
                "KT witnessing unavailable",
                outcome = error.outcome()
            );
        }
        Ok(retained)
    }

    /// Have the witnesses sign the key log as it stands. A lookup counts for an admission only at a
    /// head they signed (§4.3), and lookups are answered at the newest head.
    async fn witness_keys<P, J>(
        &self,
        shared: &Arc<crate::context::Shared<P, J>>,
    ) -> BrokerResult<()>
    where
        P: PrimaryStore + JournalApplier + Clone + 'static,
        J: JournalStore + Clone + 'static,
    {
        crate::kt::refresh(shared).await?;
        let kt = shared.kt.clone();
        let keys = shared.keys.clone();
        let note = crate::space::run_compute(shared, move || {
            kt.require_complete()?;
            kt.checkpoint(keys.kt_log())
        })
        .await?;
        let note = self.cosign(shared, note, true).await?;
        shared.kt.set_cosigned(note);
        Ok(())
    }
}

pub(crate) fn persist(path: &std::path::Path, bytes: &[u8]) -> BrokerResult<()> {
    use std::io::Write;
    let parent = path
        .parent()
        .ok_or_else(|| BrokerError::refused(Outcome::Malformed))?;
    std::fs::create_dir_all(parent).map_err(|e| BrokerError::Config(e.to_string()))?;
    let mut pending =
        tempfile::NamedTempFile::new_in(parent).map_err(|e| BrokerError::Config(e.to_string()))?;
    pending
        .write_all(bytes)
        .map_err(|e| BrokerError::Config(e.to_string()))?;
    pending
        .as_file()
        .sync_all()
        .map_err(|e| BrokerError::Config(e.to_string()))?;
    pending
        .persist(path)
        .map_err(|e| BrokerError::Config(e.to_string()))?;
    rtk_crypto::private_fs::sync_directory(parent).map_err(|e| BrokerError::Config(e.to_string()))
}

/// Each authenticated head and its rollback check need separate objects.
/// Overlap those reads, retaining registry order and refusing the whole
/// checkpoint on a failed read. Never witness a cached, possibly older head.
pub(crate) async fn heads<P, J>(
    shared: &Arc<crate::context::Shared<P, J>>,
    journal: &J,
) -> BrokerResult<Vec<rtk_proto::JournalHead>>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    use futures::{StreamExt, TryStreamExt};
    let scopes = if shared.appointed.is_empty() {
        journal.scopes().await?
    } else {
        let spaces = shared.appointed.iter().copied();
        spaces.map(rtk_proto::Scope::Space).collect()
    };
    let reads = scopes.into_iter().map(|scope| async move {
        shared.check_running()?;
        let head = journal.head(scope).await?;
        if head.scope != scope {
            return Err(BrokerError::refused(Outcome::JournalUnavailable));
        }
        Ok(head)
    });
    futures::stream::iter(reads)
        .buffered(16)
        .try_collect()
        .await
}

/// How long entries of the key log are gathered before the witnesses sign them: one enrollment
/// adds several.
const GATHER: std::time::Duration = std::time::Duration::from_secs(1);

pub(crate) fn start<P, J>(shared: &Arc<crate::context::Shared<P, J>>)
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let publisher = shared.publisher.clone();
    let owner = shared.clone();
    shared.tracker.spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(60));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                biased;
                _ = owner.cancel.cancelled() => break,
                _ = interval.tick() => {}
                publisher = async {
                    let Some(publisher) = &publisher else { return std::future::pending().await };
                    owner.kt.grown().await;
                    tokio::time::sleep(GATHER).await;
                    publisher
                } => {
                    let _cycle = publisher.cycle.lock().await;
                    if let Err(error) = publisher.witness_keys(&owner).await
                        && !owner.cancel.is_cancelled()
                    {
                        note!(Warn, Step::Journal, "KT witnessing unavailable", outcome = error.outcome());
                    }
                    continue;
                }
            }
            if let Some(publisher) = &publisher && let Some(local) = &owner.operator.local {
                let result = cosign(
                    &publisher.network,
                    &publisher.config.policy,
                    &owner.keys.transparency_key(),
                    local.inclusion.checkpoint.clone(),
                    || owner.now(),
                    || owner.check_running(),
                    |old| std::future::ready(local.consistency(&old)),
                ).await.and_then(|note| owner.operator.publish(note));
                if let Err(error) = result {
                    note!(Warn, Step::Journal, "operator statement witnessing unavailable", outcome = error.outcome());
                }
            }
            // The collector checks shutdown between pages. Never detach an in-flight write.
            let result = match &publisher {
                Some(publisher) => publisher.publish(&owner).await.map(|_| ()),
                None => crate::audit::collect(&owner).await.map(drop),
            };
            if owner.cancel.is_cancelled()
                && matches!(
                    result,
                    Err(BrokerError::Refused(Outcome::TargetUnavailable))
                )
            {
                break;
            }
            if let Err(error) = result {
                note!(Warn, Step::Journal, "journal witnessing unavailable", outcome = error.outcome());
            }
        }
    });
}
