//! PRD §7.11, §25 A3. The private archive holds the one old quorum record
//! for this generation. Rebuilding its one-leaf log cannot extend it past a freeze.
use super::*;
use rtk_custodian::verifier::{Ballot, Barrier, Phase};
use rtk_kt::{
    CheckpointNote, MemoryStore, NoteRole, RecordLog, TransparencyPublicKey,
    TransparencySigningKey, WitnessPolicy,
};
use rtk_secrets::epoch::Redemption;
use std::io::Read;
use zeroize::Zeroizing;

pub(super) const LIMIT: usize = 16 * 1024 * 1024;

fn log_signer(dir: &Path, origin: &str) -> Result<TransparencySigningKey> {
    Ok(crate::roles::note_signer(
        &dir.join("transition-log"),
        origin,
        NoteRole::Log,
        "rtkd.transition.log",
        b"ratatoskr.custodian.transition-log/1",
    )?
    .1)
}
pub fn log_key(state: &Path, gateway: bool, input: Vec<u8>) -> Result<Value> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Log {
        origin: String,
    }
    let log: Log = parse(&input)?;
    let dir = directory(state, gateway);
    rtk_ipc::ensure_secure_socket_dir(&dir)?;
    Ok(json!(log_signer(&dir, &log.origin)?.public_key()))
}

pub(super) fn policy(old: &Plan, next: &Plan) -> Result<(WitnessPolicy, TransparencyPublicKey)> {
    old.pins()?;
    next.pins()?;
    let c = &old.configuration;
    if old.generation.checked_add(1) != Some(next.generation)
        || c.host != next.configuration.host
        || c.custodian != next.configuration.custodian
    {
        return Err(Error::denied(
            "handover generation, parties or witness threshold",
        ));
    }
    let (policy, key) =
        rtk_authority::transition_witness_policy(c, &next.configuration).map_err(domain)?;
    policy.validate_pins().map_err(domain)?;
    Ok((policy, key))
}

fn witness_network(old: &Plan, next: &Plan, policy: &WitnessPolicy) -> Result<rtk_net::Network> {
    let urls = policy
        .witnesses
        .iter()
        .map(|w| w.cosigning_endpoint.clone())
        .collect::<Vec<_>>();
    let source = if old.configuration.release_log.is_some() {
        old
    } else {
        next
    };
    rtk_broker::witnessing::network(&source.network, &urls, Arc::new(SystemClock)).map_err(domain)
}

#[derive(Serialize, Deserialize)]
struct Record {
    begin: Signed<Barrier>,
    previous: Certificate,
    frozen: Vec<Signed<Ballot>>,
}
impl Record {
    fn ballot(&self, phase: Phase) -> Result<Ballot> {
        Ok(Ballot {
            barrier: self.begin.statement.hash().map_err(domain)?,
            phase,
        })
    }
    fn log(&self, key: &TransparencyPublicKey) -> Result<RecordLog<MemoryStore>> {
        let mut log = RecordLog::open(key.name().into(), MemoryStore::new()).map_err(domain)?;
        let leaf = rtk_proto::tagged_digest("ratatoskr.custodian.witnessed-transition", self)
            .map_err(domain)?;
        log.append(leaf.to_vec()).map_err(domain)?;
        Ok(log)
    }
    fn verify(&self, old: &Plan, next: &Plan, note: &CheckpointNote) -> Result<()> {
        let (policy, key) = policy(old, next)?;
        self.ballot(Phase::Freeze)?
            .signers(&old.pins()?, &self.frozen)
            .map_err(domain)?;
        if self.log(&key)?.head() != *note.head() {
            return Err(stale());
        }
        note.verify_log_signature(&key).map_err(domain)?;
        if policy.count_independent(
            note,
            SystemClock.now(),
            rtk_types::defaults::KT_MAX_STALENESS,
        ) < usize::from(policy.k)
        {
            return Err(Error::refused(
                Outcome::PolicyInputStale,
                "transition witnesses",
            ));
        }
        Ok(())
    }
    async fn witness(&self, dir: &Path, old: &Plan, next: &Plan) -> Result<CheckpointNote> {
        let (policy, key) = policy(old, next)?;
        let signer = log_signer(dir, key.name())?;
        if signer.public_key() != key {
            return Err(stale());
        }
        let log = self.log(&key)?;
        let checkpoint = log.checkpoint(&signer).map_err(domain)?;
        let network = witness_network(old, next, &policy)?;
        let note = rtk_broker::witnessing::cosign(
            &network,
            &policy,
            &key,
            checkpoint,
            || SystemClock.now(),
            || Ok(()),
            |previous| std::future::ready(log.consistency(&previous).map_err(Into::into)),
        )
        .await
        .map_err(domain)?;
        self.verify(old, next, &note)?;
        Ok(note)
    }
}

#[derive(Serialize, Deserialize)]
struct Step {
    phase: Phase,
    record: Record,
    checkpoint: Option<CheckpointNote>,
    accepted: Vec<Signed<Ballot>>,
}
impl Member {
    fn step(&mut self, step: Step, body: &[u8]) -> Result<Vec<u8>> {
        let b = &step.record.begin.statement;
        let ballot = step.record.ballot(step.phase)?;
        let hash = ballot.barrier;
        let digest = &b.digest;
        let heads = &digest.heads;
        if digest.old_epoch != b.head.epoch
            || digest.successor.id <= digest.old_epoch.config
            || digest
                .redemptions
                .values()
                .any(|s| *s == Redemption::Pending)
            || [
                heads.leakage,
                heads.revocation,
                heads.policy,
                heads.releases,
                heads.fingerprints,
                heads.quarantine,
            ]
            .iter()
            .any(|root| *root != b.head.digest)
        {
            return Err(stale());
        }
        let (tx, mut progress) = Progress::load(&mut self.db, &self.keys)?;
        if progress.halted {
            return Err(stale());
        }
        let mut changed = false;
        match step.phase {
            Phase::Freeze => {
                if b.head.epoch.config != self.config
                    || progress.frozen.is_some_and(|f| f != hash)
                    || (self.service.previous.is_some() && !progress.activated)
                {
                    return Err(stale());
                }
                progress.enter(self.config, b.head.epoch, b.step.as_ref(), &self.signer)?;
                follow(
                    &self.pins,
                    progress.head.as_ref(),
                    &b.head,
                    &step.record.previous,
                )?;
                if progress.frozen.is_none() {
                    progress.frozen = Some(hash);
                    progress.head = Some(b.head.clone());
                    changed = true;
                }
            }
            Phase::Accept | Phase::Activate => {
                let old = self.service.previous.as_ref().ok_or_else(stale)?;
                if b.head.epoch.config != old.pins()?.set().map_err(domain)?.id
                    || digest.successor != self.pins.set().map_err(domain)?
                    || progress.frozen.is_some()
                {
                    return Err(stale());
                }
                step.record.verify(
                    old,
                    &self.service.plan,
                    step.checkpoint.as_ref().ok_or_else(stale)?,
                )?;
                if progress.accepted.is_some_and(|f| f != hash) {
                    progress.halted = true;
                    progress.commit(tx, &self.keys, true)?;
                    return Err(Error::refused(
                        Outcome::Fenced,
                        "conflicting anchored transitions",
                    ));
                }
                if progress.accepted.is_none() {
                    progress.accepted = Some(hash);
                    changed = true;
                }
                if step.phase == Phase::Activate {
                    step.record
                        .ballot(Phase::Accept)?
                        .signers(&self.pins, &step.accepted)
                        .map_err(domain)?;
                    if !progress.activated {
                        for (id, commitment) in &digest.committed_releases {
                            tx.execute(
                                "INSERT INTO releases VALUES(?1,?2,1)",
                                [id.0.as_slice(), commitment.as_slice()],
                            )
                            .map_err(storage)?;
                        }
                        progress.head = Some(b.genesis().map_err(domain)?);
                        progress.activated = true;
                        changed = true;
                    }
                }
            }
        }
        if changed {
            tx.execute(
                "INSERT INTO transitions VALUES(?1,?2)",
                [
                    rtk_codec::to_vec(&step.phase).map_err(domain)?,
                    body.to_vec(),
                ],
            )
            .map_err(storage)?;
        }
        progress.commit(tx, &self.keys, changed)?;
        let signed = Signed::sign(ballot, &self.signer).map_err(domain)?;
        rtk_codec::to_vec(&signed).map_err(domain)
    }
}

pub(super) async fn post_change(
    State(server): State<Server>,
    body: Bytes,
) -> std::result::Result<Vec<u8>, StatusCode> {
    server
        .compute
        .submit(move || {
            let step: Step = rtk_codec::from_slice_with_limits(
                &body,
                rtk_codec::Limits {
                    max_size: LIMIT,
                    max_depth: 32,
                    max_seq_len: 1 << 20,
                },
            )
            .map_err(domain)?;
            let barrier = step
                .record
                .begin
                .verify(&server.custodian)
                .map_err(domain)?;
            if let Some(advance) = &barrier.step {
                advance.verify(&server.custodian).map_err(domain)?;
            }
            server.member.lock().map_err(|_| stale())?.step(step, &body)
        })
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
        .await
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
        .map_err(|_| StatusCode::FORBIDDEN)
}

async fn collect(pins: &Installation, step: &Step) -> Result<Vec<Signed<Ballot>>> {
    use futures::StreamExt;
    let ballot = step.record.ballot(step.phase)?;
    let body = rtk_codec::to_vec(step).map_err(domain)?;
    if body.len() > LIMIT {
        return Err(Error::refused(Outcome::Overloaded, "V transition"));
    }
    let network =
        rtk_net::Network::https(&pins.urls, &pins.ca, &pins.internal, Arc::new(SystemClock))
            .map_err(domain)?;
    let call = async |url: &str, key: &VerifyingKey| {
        let target = rtk_net::Destination::parse(&format!("{url}/change")).ok()?;
        let request =
            rtk_net::HttpRequest::new(http::Method::POST, target, Zeroizing::new(body.clone()));
        let response = network
            .send(
                request,
                rtk_net::Limits {
                    request_bytes: LIMIT,
                    response_bytes: 2048,
                    ..Default::default()
                },
                rtk_net::SendProgress::default(),
            )
            .await
            .ok()?;
        if !response.status.is_success() {
            return None;
        }
        let vote: Signed<Ballot> = rtk_codec::from_slice(&response.body).ok()?;
        (vote.verify(key).ok()? == &ballot).then_some(vote)
    };
    let mut replies = futures::stream::iter(
        pins.urls
            .iter()
            .zip(&pins.keys)
            .map(|(url, key)| call(url, key)),
    )
    .buffered(4);
    let mut votes = Vec::new();
    while let Some(reply) = replies.next().await {
        if let Some(vote) = reply {
            votes.push(vote)
        }
    }
    ballot.signers(pins, &votes).map_err(domain)?;
    Ok(votes)
}

#[derive(Serialize, Deserialize)]
struct Archive {
    old: Plan,
    record: Record,
}
pub async fn change(state: &Path, gateway: bool, input: Vec<u8>) -> Result<Value> {
    let next: Plan = parse(&input)?;
    let new = next.pins()?;
    let dir = directory(state, gateway);
    let writer = Writer::open(&dir.join(Installation::FILE))?;
    let held = Installation::read(&dir)
        .map_err(domain)?
        .ok_or_else(stale)?;
    let path = dir.join(format!("handover-{}.rce", next.generation));
    let archive = if path.try_exists()? {
        let mut data = Vec::new();
        rtk_crypto::private_fs::open(&path)?
            .take(LIMIT as u64 + 1)
            .read_to_end(&mut data)?;
        rtk_codec::from_slice::<Archive>(&data).map_err(domain)?
    } else {
        let old: Plan = rtk_codec::from_slice(&held.manifest).map_err(domain)?;
        if old.pins()?.set().map_err(domain)? != held.set().map_err(domain)? {
            return Err(stale());
        }
        // Validate both networks and the archive bound before the first binding vote.
        new.client(custody::pool()?, Arc::new(SystemClock))
            .map_err(domain)?;
        let (witnesses, key) = policy(&old, &next)?;
        witness_network(&old, &next, &witnesses)?;
        if log_signer(&dir, key.name())?.public_key() != key {
            return Err(stale());
        }
        let c = open(state, gateway, &held).await?;
        let (begin, previous) = c
            .prepare_handover(new.set().map_err(domain)?)
            .await
            .map_err(domain)?;
        let mut step = Step {
            phase: Phase::Freeze,
            record: Record {
                begin,
                previous,
                frozen: vec![],
            },
            checkpoint: None,
            accepted: vec![],
        };
        // Allow for the plan, 16 signatures and the bounded C2SP checkpoint.
        if rtk_codec::to_vec(&step).map_err(domain)?.len() + held.manifest.len() + 65_536 > LIMIT {
            return Err(Error::refused(Outcome::Overloaded, "V archive"));
        }
        c.reserve_handover(&step.record.begin)
            .await
            .map_err(domain)?;
        rtk_env::failpoint!("verifier.reserved").map_err(domain)?;
        step.record.frozen = collect(&held, &step).await?;
        rtk_env::failpoint!("verifier.before_archive").map_err(domain)?;
        let archive = Archive {
            old,
            record: step.record,
        };
        let bytes = rtk_codec::to_vec(&archive).map_err(domain)?;
        if bytes.len() > LIMIT {
            return Err(Error::refused(Outcome::Overloaded, "V archive"));
        }
        let mut tmp = tempfile::NamedTempFile::new_in(&dir)?;
        tmp.write_all(&bytes)?;
        tmp.as_file().sync_all()?;
        tmp.persist_noclobber(&path)
            .map_err(|e| Error::from(e.error))?;
        rtk_crypto::private_fs::sync_directory(&dir)?;
        archive
    };
    rtk_env::failpoint!("verifier.archived").map_err(domain)?;
    let old = archive.old.pins()?;
    let target = new.set().map_err(domain)?;
    if archive.record.begin.statement.digest.successor != target
        || (held.set().map_err(domain)? != old.set().map_err(domain)?
            && held.set().map_err(domain)? != target)
    {
        return Err(stale());
    }
    let (c, adopted) = match open(state, gateway, &old).await {
        Ok(c) => (c, false),
        Err(e) if e.outcome() == Outcome::EpochStale => (open(state, gateway, &new).await?, true),
        Err(e) => return Err(e),
    };
    archive
        .record
        .begin
        .verify(&c.identity().statement_key)
        .map_err(domain)?;
    let note = archive.record.witness(&dir, &archive.old, &next).await?;
    let (witnesses, _) = policy(&archive.old, &next)?;
    let checked = witnesses.count_independent(
        &note,
        SystemClock.now(),
        rtk_types::defaults::KT_MAX_STALENESS,
    );
    rtk_env::failpoint!("verifier.witnessed").map_err(domain)?;
    let mut step = Step {
        phase: Phase::Accept,
        record: archive.record,
        checkpoint: Some(note),
        accepted: vec![],
    };
    step.accepted = collect(&new, &step).await?;
    rtk_env::failpoint!("verifier.accepted").map_err(domain)?;
    step.phase = Phase::Activate;
    let active = collect(&new, &step).await?;
    rtk_env::failpoint!("verifier.activated").map_err(domain)?;
    if !adopted {
        c.finish_handover(&old, &new, &step.record.begin, &step.record.frozen, &active)
            .await
            .map_err(domain)?;
        rtk_env::failpoint!("verifier.adopted").map_err(domain)?;
    } else {
        drop(c)
    }
    publish(
        &dir,
        &writer,
        Some(&rtk_codec::to_vec(&held).map_err(domain)?),
        &rtk_codec::to_vec(&new).map_err(domain)?,
    )?;
    rtk_env::failpoint!("verifier.published").map_err(domain)?;
    let mut value = check(state, gateway).await?;
    value["checked_witnesses"] = checked.into();
    value["old_votes"] = step.record.frozen.len().into();
    value["successor_votes"] = active.len().into();
    Ok(value)
}
