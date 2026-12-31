//! Whether the original of a copy was deleted (§8.5, §8.8), also after its space changed servers.
//!
//! A reader who holds only the copy trusts the key that sequenced the original when the copy was
//! made. A server that takes a space over keeps the old key's signature over its own
//! ([`SequencerHandover`]) and sends it with each answer. A replacement admits nobody but the
//! members of its conversation, so readers ask the server they already use, and that one asks the
//! replacements its operator configured. No address travels in a copy: whoever wrote
//! the copy could otherwise make every reader connect to a server of their choice.
use crate::{
    BrokerError, BrokerKeys, BrokerResult, LogSource,
    context::{Caller, Shared},
    wire::{CheckProjection, LogRecord, ProjectionStatus, decode, encode, state_key},
};
use rtk_crypto::VerifyingKey;
use rtk_env::log::{Step, note};
use rtk_proto::{ProjectionEnd, Scope, SequencerHandover, Signed};
use rtk_store::{JournalApplier, JournalStore, PrimaryStore, SequencedTxn, StateTable};
use rtk_types::{DurationMs, Generation, MessageRef, Outcome, SpaceId, Timestamp};

/// Where another server asks a replacement over HTTPS.
pub(crate) const PATH: &str = "/v1/projection";
/// 64 references with their salt fit well inside.
pub(crate) const MAX_QUESTION: usize = 16 * 1024;
const MAX_ANSWER: usize = 64 * 1024;

fn handovers_key() -> rtk_proto::DedupKey {
    state_key("succession.handovers", &[])
}

/// Keep the former key's word for its successor, in the transaction that transfers the space.
/// Without the former key there is none, and copies made under it stay with their projector.
pub(crate) async fn hand_over(
    tx: &mut impl SequencedTxn,
    former: Option<&BrokerKeys>,
    space: SpaceId,
    successor: VerifyingKey,
    generation: Generation,
) -> BrokerResult<()> {
    let Some(former) = former else {
        note!(
            Refused,
            Step::Broker,
            "no keys of the former server to vouch for this one to readers of copies",
            space = space
        );
        return Ok(());
    };
    let table = StateTable::Registers;
    let mut kept: Vec<Signed<SequencerHandover>> = tx
        .get(table, handovers_key())
        .await?
        .as_deref()
        .map(decode)
        .transpose()?
        .unwrap_or_default();
    kept.push(Signed::sign(
        SequencerHandover {
            source: SequencerHandover::source(space)?,
            former: former.verifying_key(),
            successor,
            generation,
        },
        former.signing(),
    )?);
    tx.put(table, handovers_key(), encode(&kept)?).await?;
    Ok(())
}

/// The words of a server's replaced keys for the ones after them, beside its keys. They are signed
/// before the change, because the old key is gone after it, and reach the stores at the next start.
const VOUCHED_FILE: &str = "key-handovers.rce";

/// [`hand_over`], from a server to itself under the key that is about to replace `old`.
pub(crate) fn vouch(
    dir: &std::path::Path,
    old: &BrokerKeys,
    successor: VerifyingKey,
    spaces: &[(SpaceId, Generation)],
) -> BrokerResult<()> {
    if spaces.is_empty() {
        return Ok(());
    }
    let mut kept = vouched(dir)?;
    for (space, generation) in spaces {
        kept.push(Signed::sign(
            SequencerHandover {
                source: SequencerHandover::source(*space)?,
                former: old.verifying_key(),
                successor,
                generation: *generation,
            },
            old.signing(),
        )?);
    }
    crate::witnessing::persist(&dir.join(VOUCHED_FILE), &encode(&kept)?)
}

/// What [`vouch`] kept in `dir`.
pub(crate) fn vouched(dir: &std::path::Path) -> BrokerResult<Vec<Signed<SequencerHandover>>> {
    match std::fs::read(dir.join(VOUCHED_FILE)) {
        Ok(bytes) => decode(&bytes),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(_) => Err(BrokerError::Failed("cannot read the key handovers")),
    }
}

/// Put what [`vouch`] kept about `space` into the stores. A change that ended before its new key
/// was written names a key that this server never had, and is left out.
pub(crate) async fn take_vouched(
    tx: &mut impl rtk_store::ApplyTxn,
    space: SpaceId,
    keys: &BrokerKeys,
    vouched: &[Signed<SequencerHandover>],
) -> BrokerResult<bool> {
    let source = SequencerHandover::source(space)?;
    let table = StateTable::Registers;
    let mut kept: Vec<Signed<SequencerHandover>> = tx
        .get_sequenced(table, handovers_key())
        .await?
        .as_deref()
        .map(decode)
        .transpose()?
        .unwrap_or_default();
    let held = kept.len();
    for word in vouched {
        let of = &word.statement;
        if of.source == source
            && keys.is_own(&of.successor)
            && word.verify(&of.former).is_ok()
            && !kept.contains(word)
        {
            kept.push(word.clone());
        }
    }
    if kept.len() == held {
        return Ok(false);
    }
    tx.put_sequenced(table, handovers_key(), encode(&kept)?)
        .await?;
    Ok(true)
}

/// This server's own answer, or `None` where it does not sequence the space of the originals.
pub(crate) async fn answer<P, J>(
    shared: &Shared<P, J>,
    query: &CheckProjection,
) -> BrokerResult<Option<ProjectionStatus>>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    // Refuses an empty selection and one over several spaces.
    ProjectionEnd::selection(query.salt, &query.sources)?;
    let space = query.sources[0].space;
    let scope = Scope::Space(space);
    // The stores of a replacement can hold more than it was appointed to.
    if shared.elsewhere(space) || shared.journals.authority.head(scope).await?.position == 0 {
        return Ok(None);
    }
    let checked_at = shared.now();
    let mut burned = false;
    for source in &query.sources {
        if burned_for_all(shared, *source).await? {
            burned = true;
            break;
        }
    }
    let handovers = shared
        .journals
        .primary
        .read_register(space, handovers_key())
        .await?
        .as_deref()
        .map(decode)
        .transpose()?
        .unwrap_or_default();
    sign(shared, query, checked_at, burned, handovers).map(Some)
}

/// What a reference to nothing here gets. It equals the answer for a message that is still there,
/// so nobody can find out which spaces this server holds.
pub(crate) fn unknown<P, J>(
    shared: &Shared<P, J>,
    query: &CheckProjection,
) -> BrokerResult<ProjectionStatus>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    sign(shared, query, shared.now(), false, Vec::new())
}

fn sign<P, J>(
    shared: &Shared<P, J>,
    query: &CheckProjection,
    checked_at: Timestamp,
    burned: bool,
    handovers: Vec<Signed<SequencerHandover>>,
) -> BrokerResult<ProjectionStatus> {
    let key = shared.keys.signing();
    let end = Signed::sign(
        ProjectionEnd {
            selection: ProjectionEnd::selection(query.salt, &query.sources)?,
            sequencer: key.verifying_key(),
            checked_at,
            burned,
        },
        key,
    )?;
    Ok(ProjectionStatus { end, handovers })
}

async fn burned_for_all<P, J>(shared: &Shared<P, J>, source: MessageRef) -> BrokerResult<bool>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let key = crate::journal::burn_key(source.seq);
    let scope = Scope::Space(source.space);
    let Some(bytes) = shared.journals.authority_state(scope, key).await? else {
        return Ok(false);
    };
    let notice: rtk_proto::BurnNotice = decode(&bytes)?;
    Ok(notice.space == source.space
        && notice.seq == source.seq
        && notice.header_digest == source.header_digest
        && notice.trigger_class != rtk_proto::BurnTriggerClass::PerPrincipal)
}

/// The answer of a replacement to somebody without a session here, whom it would not admit. Only
/// the holder of an exact reference learns anything.
pub(crate) async fn public<P, J>(
    shared: &Shared<P, J>,
    query: &CheckProjection,
) -> BrokerResult<Option<ProjectionStatus>>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let Some(&source) = query
        .sources
        .first()
        .filter(|_| !shared.appointed.is_empty())
    else {
        return Ok(None);
    };
    // The digest of the header, not the space's name, is what entitles to an answer.
    let page = shared
        .journals
        .primary
        .read_space_from(source.space, source.seq, 1)
        .await?;
    let held = match page.first().filter(|row| row.seq == source.seq) {
        Some(row) => LogRecord::decode(&row.ciphertext)?.digest()? == source.header_digest,
        None => false,
    };
    if !held && !burned_for_all(shared, source).await? {
        return Ok(None);
    }
    answer(shared, query).await
}

/// The replacements that this server asks for its readers.
#[derive(Default)]
pub(crate) struct Sources(Vec<(LogSource, rtk_net::Network)>);

impl Sources {
    pub(crate) fn new(
        servers: Vec<LogSource>,
        clock: &std::sync::Arc<dyn rtk_env::Clock>,
    ) -> BrokerResult<Self> {
        servers
            .into_iter()
            .map(|server| {
                let network = server.network(clock.clone())?;
                Ok((server, network))
            })
            .collect::<BrokerResult<_>>()
            .map(Self)
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// Ask on behalf of `caller`. The reader checks the signatures, so nothing here has to.
pub(crate) async fn relay<P, J>(
    shared: &Shared<P, J>,
    caller: &Caller,
    query: &CheckProjection,
) -> BrokerResult<Option<ProjectionStatus>>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    if shared.sources.is_empty() {
        return Ok(None);
    }
    if !shared.limiter.allow_identity(
        "projection-relay",
        caller,
        shared.rates.lookups,
        &shared.rates,
        shared.now(),
    ) {
        return Err(BrokerError::Overloaded {
            retry_after: DurationMs::from_millis(shared.rates.lookups.per_ms),
        });
    }
    let body = encode(query)?;
    let limits = rtk_net::Limits {
        response_bytes: MAX_ANSWER,
        ..Default::default()
    };
    let asked = shared.sources.0.iter().map(|(server, network)| {
        let body = zeroize::Zeroizing::new(body.clone());
        async move {
            let answer = server.post(network, PATH, body, limits).await?;
            answer
                .map(|bytes| decode::<ProjectionStatus>(&bytes))
                .transpose()
        }
    });
    let mut away = 0_usize;
    for answer in futures::future::join_all(asked).await {
        match answer {
            Ok(Some(status)) => return Ok(Some(status)),
            Ok(None) => {}
            Err(_) => away += 1,
        }
    }
    if away == 0 {
        return Ok(None);
    }
    note!(
        Warn,
        Step::Broker,
        "a replacement did not say whether an original was deleted",
        servers = away
    );
    Err(BrokerError::refused(Outcome::TargetUnavailable))
}
