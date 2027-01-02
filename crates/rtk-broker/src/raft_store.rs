//! Durable OpenRaft votes, log, lease state and snapshots. Every operation is serialized by
//! SQLite BEGIN IMMEDIATE on the bounded compute pool; Raft acknowledgments follow FULL commit.

use std::collections::BTreeMap;
use std::fmt::Debug;
use std::io::Cursor;
use std::ops::RangeBounds;
use std::sync::Arc;

use openraft::storage::{LogFlushed, RaftLogStorage, RaftStateMachine};
use openraft::{
    EntryPayload, LogId, LogState, RaftLogReader, RaftSnapshotBuilder, Snapshot, SnapshotMeta,
    StorageError, StoredMembership, Vote,
};
use serde::{Deserialize, Serialize};

use crate::raft::{LeaseReply, LeaseRequest, NodeId, TypeConfig};

type Result<T> = std::result::Result<T, StorageError<NodeId>>;
type Entry = openraft::Entry<TypeConfig>;

/// The largest accepted snapshot; the RPC boundary checks offsets before handing a chunk to
/// OpenRaft. A bounded cluster of lease records does not need unbounded snapshot allocation.
pub(crate) const MAX_SNAPSHOT: usize = 16 * 1024 * 1024;
const MAX_SCOPES: usize = 32_768;
const STATE_KEY: &[u8] = b"broker-raft-state/1";

#[derive(Clone, Default, Serialize, Deserialize)]
struct Machine {
    applied: Option<LogId<NodeId>>,
    membership: StoredMembership<NodeId, openraft::EmptyNode>,
    leases: BTreeMap<String, LeaseSlot>,
}

#[derive(Clone, Serialize, Deserialize)]
struct LeaseSlot {
    lease: rtk_store::SequencerLease,
    expires: rtk_types::Timestamp,
}

impl Machine {
    fn apply(&mut self, request: LeaseRequest) -> LeaseReply {
        use rtk_types::Outcome;
        let key = match rtk_codec::to_vec(&request.scope) {
            Ok(bytes) => data_encoding::HEXLOWER.encode(&bytes),
            Err(_) => return Err(Outcome::Malformed),
        };
        let old = self.leases.get(&key);
        let generation = if let Some(generation) = request.renew {
            let valid = old.is_some_and(|slot| {
                slot.lease.holder == request.holder
                    && slot.lease.generation == generation
                    && slot.expires > request.now
            });
            if !valid {
                return Err(Outcome::Fenced);
            }
            generation
        } else {
            if old.is_some_and(|slot| {
                slot.expires > request.now
                    && slot.lease.holder != request.holder
                    && !(request.expulsion
                        && matches!(request.scope, rtk_proto::Scope::Principal(_)))
            }) {
                return Err(Outcome::Fenced);
            }
            if old.is_none() && self.leases.len() >= MAX_SCOPES {
                return Err(Outcome::Overloaded);
            }
            match old
                .map_or(request.fenced, |slot| {
                    slot.lease.generation.max(request.fenced)
                })
                .next()
            {
                Some(next) => next,
                None => return Err(Outcome::Fenced),
            }
        };
        let lease = rtk_store::SequencerLease::new(generation, request.holder);
        self.leases.insert(
            key,
            LeaseSlot {
                lease,
                expires: request.now.saturating_add(request.ttl),
            },
        );
        Ok(lease)
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct SavedSnapshot {
    meta: SnapshotMeta<NodeId, openraft::EmptyNode>,
    data: Vec<u8>,
}

#[derive(Default, Serialize, Deserialize)]
struct State {
    vote: Option<Vote<NodeId>>,
    purged: Option<LogId<NodeId>>,
    entries: BTreeMap<u64, Entry>,
    machine: Machine,
    snapshot: Option<SavedSnapshot>,
}

#[derive(Clone)]
pub(crate) struct Storage {
    database: rtk_store::EndpointStore,
    compute: Arc<rtk_crypto::ComputePool>,
}

fn invalid(error: impl std::fmt::Display) -> rtk_store::StoreError {
    rtk_store::StoreError::Invalid(error.to_string())
}

fn io(error: impl std::fmt::Display) -> StorageError<NodeId> {
    StorageError::from_io_error(
        openraft::ErrorSubject::Store,
        openraft::ErrorVerb::Write,
        std::io::Error::other(error.to_string()),
    )
}

impl Storage {
    /// A possibly stale replica suffices to skip work still leased elsewhere.
    pub(crate) async fn available(
        &self,
        scopes: std::collections::BTreeSet<rtk_proto::Scope>,
        holder: rtk_proto::BrokerId,
        now: rtk_types::Timestamp,
    ) -> crate::error::BrokerResult<std::collections::BTreeSet<rtk_proto::Scope>> {
        self.access(false, move |state| {
            let mut available = std::collections::BTreeSet::new();
            for scope in scopes {
                let key =
                    data_encoding::HEXLOWER.encode(&rtk_codec::to_vec(&scope).map_err(invalid)?);
                if !state
                    .machine
                    .leases
                    .get(&key)
                    .is_some_and(|slot| slot.expires > now && slot.lease.holder != holder)
                {
                    available.insert(scope);
                }
            }
            Ok(available)
        })
        .await
        .map_err(|_| crate::error::BrokerError::refused(rtk_types::Outcome::TargetUnavailable))
    }

    /// Open the state at `path`. `None` when there is none and `create` does not allow a new one.
    // OpenRaft prescribes this error type; preserving the full pinned broker ID makes it large.
    #[allow(clippy::result_large_err)]
    pub(crate) async fn open(
        path: std::path::PathBuf,
        compute: Arc<rtk_crypto::ComputePool>,
        create: bool,
    ) -> Result<Option<Self>> {
        let database = compute
            .submit(move || {
                let database = rtk_store::EndpointStore::open(path)?;
                let initial = serde_json::to_vec(&State::default()).map_err(invalid)?;
                let there = database.with_txn(|tx| {
                    if create {
                        tx.execute(
                            "INSERT OR IGNORE INTO endpoint_kv(key,value) VALUES (?1,?2)",
                            (STATE_KEY, initial),
                        )
                        .map_err(invalid)?;
                    }
                    tx.query_row(
                        "SELECT EXISTS(SELECT 1 FROM endpoint_kv WHERE key=?1)",
                        [STATE_KEY],
                        |row| row.get::<_, bool>(0),
                    )
                    .map_err(invalid)
                })?;
                Ok::<_, rtk_store::StoreError>(there.then_some(database))
            })
            .map_err(io)?
            .await
            .map_err(io)?
            .map_err(io)?;
        Ok(database.map(|database| Self { database, compute }))
    }

    #[allow(clippy::result_large_err)] // Same prescribed error as the storage trait methods.
    async fn access<T: Send + 'static>(
        &self,
        write: bool,
        operation: impl FnOnce(&mut State) -> std::result::Result<T, rtk_store::StoreError>
        + Send
        + 'static,
    ) -> Result<T> {
        let database = self.database.clone();
        self.compute
            .submit(move || {
                database.with_txn(|tx| {
                    let bytes: Vec<u8> = tx
                        .query_row(
                            "SELECT value FROM endpoint_kv WHERE key=?1",
                            [STATE_KEY],
                            |row| row.get(0),
                        )
                        .map_err(invalid)?;
                    let mut state: State = serde_json::from_slice(&bytes).map_err(invalid)?;
                    let result = operation(&mut state)?;
                    if write {
                        let bytes = serde_json::to_vec(&state).map_err(invalid)?;
                        tx.execute(
                            "UPDATE endpoint_kv SET value=?1 WHERE key=?2",
                            (bytes, STATE_KEY),
                        )
                        .map_err(invalid)?;
                    }
                    Ok(result)
                })
            })
            .map_err(io)?
            .await
            .map_err(io)?
            .map_err(io)
    }
}

impl RaftLogReader<TypeConfig> for Storage {
    async fn try_get_log_entries<R: RangeBounds<u64> + Clone + Debug + Send>(
        &mut self,
        range: R,
    ) -> Result<Vec<Entry>> {
        let range = (range.start_bound().cloned(), range.end_bound().cloned());
        use std::ops::Bound::{Excluded, Included};
        if let (Included(start) | Excluded(start), Included(end) | Excluded(end)) = range
            && (start > end || (start == end && matches!(range, (Excluded(_), Excluded(_)))))
        {
            return Ok(Vec::new());
        }
        self.access(false, move |state| {
            Ok(state
                .entries
                .range(range)
                .map(|(_, entry)| entry.clone())
                .collect())
        })
        .await
    }

    async fn limited_get_log_entries(&mut self, start: u64, end: u64) -> Result<Vec<Entry>> {
        self.access(false, move |state| {
            // At least one entry, then as many as together carry no more than the largest single
            // entry may, so that an append always fits a peer message.
            let mut requests = 0;
            Ok(state
                .entries
                .range(start..end.max(start))
                .take(crate::raft::MAX_APPEND_ENTRIES)
                .enumerate()
                .take_while(|(position, (_, entry))| {
                    if let EntryPayload::Normal(batch) = &entry.payload {
                        requests += batch.len();
                    }
                    *position == 0 || requests <= crate::raft::MAX_BATCH
                })
                .map(|(_, (_, entry))| entry.clone())
                .collect())
        })
        .await
    }
}

impl RaftLogStorage<TypeConfig> for Storage {
    type LogReader = Self;

    async fn get_log_state(&mut self) -> Result<LogState<TypeConfig>> {
        self.access(false, |state| {
            Ok(LogState {
                last_purged_log_id: state.purged,
                last_log_id: state
                    .entries
                    .last_key_value()
                    .map(|(_, entry)| entry.log_id)
                    .or(state.purged),
            })
        })
        .await
    }

    async fn get_log_reader(&mut self) -> Self {
        self.clone()
    }

    async fn save_vote(&mut self, vote: &Vote<NodeId>) -> Result<()> {
        let vote = *vote;
        self.access(true, move |state| {
            state.vote = Some(vote);
            Ok(())
        })
        .await
    }

    async fn read_vote(&mut self) -> Result<Option<Vote<NodeId>>> {
        self.access(false, |state| Ok(state.vote)).await
    }

    async fn append<I>(&mut self, entries: I, callback: LogFlushed<TypeConfig>) -> Result<()>
    where
        I: IntoIterator<Item = Entry> + Send,
        I::IntoIter: Send,
    {
        let entries: Vec<_> = entries.into_iter().collect();
        let result = self
            .access(true, move |state| {
                for entry in entries {
                    state.entries.insert(entry.log_id.index, entry);
                }
                Ok(())
            })
            .await;
        callback.log_io_completed(
            result
                .as_ref()
                .map(|_| ())
                .map_err(|e| std::io::Error::other(e.to_string())),
        );
        result
    }

    async fn truncate(&mut self, log_id: LogId<NodeId>) -> Result<()> {
        self.access(true, move |state| {
            state.entries.retain(|index, _| *index < log_id.index);
            Ok(())
        })
        .await
    }

    async fn purge(&mut self, log_id: LogId<NodeId>) -> Result<()> {
        self.access(true, move |state| {
            state.entries.retain(|index, _| *index > log_id.index);
            state.purged = Some(log_id);
            Ok(())
        })
        .await
    }
}

impl RaftSnapshotBuilder<TypeConfig> for Storage {
    async fn build_snapshot(&mut self) -> Result<Snapshot<TypeConfig>> {
        self.access(true, |state| {
            let data = serde_json::to_vec(&state.machine).map_err(invalid)?;
            if data.len() > MAX_SNAPSHOT {
                return Err(invalid("Raft snapshot exceeds bound"));
            }
            let meta = SnapshotMeta {
                last_log_id: state.machine.applied,
                last_membership: state.machine.membership.clone(),
                snapshot_id: format!("{:?}", state.machine.applied),
            };
            state.snapshot = Some(SavedSnapshot {
                meta: meta.clone(),
                data: data.clone(),
            });
            Ok(Snapshot {
                meta,
                snapshot: Box::new(Cursor::new(data)),
            })
        })
        .await
    }
}

impl RaftStateMachine<TypeConfig> for Storage {
    type SnapshotBuilder = Self;

    async fn applied_state(
        &mut self,
    ) -> Result<(
        Option<LogId<NodeId>>,
        StoredMembership<NodeId, openraft::EmptyNode>,
    )> {
        self.access(false, |state| {
            Ok((state.machine.applied, state.machine.membership.clone()))
        })
        .await
    }

    async fn apply<I>(&mut self, entries: I) -> Result<Vec<Vec<LeaseReply>>>
    where
        I: IntoIterator<Item = Entry> + Send,
        I::IntoIter: Send,
    {
        let entries: Vec<_> = entries.into_iter().collect();
        self.access(true, move |state| {
            let mut replies = Vec::with_capacity(entries.len());
            for entry in entries {
                state.machine.applied = Some(entry.log_id);
                let reply = match entry.payload {
                    EntryPayload::Blank => Vec::new(),
                    EntryPayload::Membership(membership) => {
                        state.machine.membership =
                            StoredMembership::new(Some(entry.log_id), membership);
                        Vec::new()
                    }
                    EntryPayload::Normal(requests) => requests
                        .into_iter()
                        .map(|request| state.machine.apply(request))
                        .collect(),
                };
                replies.push(reply);
            }
            Ok(replies)
        })
        .await
    }

    async fn get_snapshot_builder(&mut self) -> Self {
        self.clone()
    }

    async fn begin_receiving_snapshot(&mut self) -> Result<Box<Cursor<Vec<u8>>>> {
        Ok(Box::new(Cursor::new(Vec::new())))
    }

    async fn install_snapshot(
        &mut self,
        meta: &SnapshotMeta<NodeId, openraft::EmptyNode>,
        snapshot: Box<Cursor<Vec<u8>>>,
    ) -> Result<()> {
        let data = snapshot.into_inner();
        if data.len() > MAX_SNAPSHOT {
            return Err(io("Raft snapshot exceeds bound"));
        }
        let meta = meta.clone();
        self.access(true, move |state| {
            let machine: Machine = serde_json::from_slice(&data).map_err(invalid)?;
            if machine.applied != meta.last_log_id
                || machine.membership != meta.last_membership
                || machine.leases.len() > MAX_SCOPES
            {
                return Err(invalid("Raft snapshot metadata mismatch"));
            }
            state.machine = machine;
            state.snapshot = Some(SavedSnapshot { meta, data });
            Ok(())
        })
        .await
    }

    async fn get_current_snapshot(&mut self) -> Result<Option<Snapshot<TypeConfig>>> {
        self.access(false, |state| {
            Ok(state.snapshot.as_ref().map(|snapshot| Snapshot {
                meta: snapshot.meta.clone(),
                snapshot: Box::new(Cursor::new(snapshot.data.clone())),
            }))
        })
        .await
    }
}
