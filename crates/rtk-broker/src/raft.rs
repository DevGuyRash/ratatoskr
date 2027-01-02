//! Majority-backed sequencer leases (§18.3), over the broker's authenticated peer transport.
//! The durable state machine only grants/renews leases after OpenRaft commits a quorum. Storage
//! fences remain authoritative for every sequenced write; lease timing is never the fence.

use std::collections::BTreeSet;
use std::io::Cursor;
use std::sync::{Arc, Weak};
use std::time::Duration;

use openraft::error::{InstallSnapshotError, RPCError, RaftError, RemoteError, Unreachable};
use openraft::network::{RPCOption, RaftNetwork, RaftNetworkFactory};
use openraft::raft::{
    AppendEntriesRequest, AppendEntriesResponse, InstallSnapshotRequest, InstallSnapshotResponse,
    VoteRequest, VoteResponse,
};
use rtk_env::log::{Step, note};
use rtk_proto::{BrokerId, Scope};
use rtk_types::{DurationMs, Generation, Outcome, Timestamp};
use serde::{Deserialize, Serialize};

use crate::federation::Federation;
use crate::{BrokerError, BrokerResult};

/// Node IDs are the already-pinned broker IDs, encoded as strings for adopted storage formats.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(try_from = "String", into = "String")]
pub(crate) struct NodeId([u8; 32]);

impl std::fmt::Display for NodeId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&data_encoding::HEXLOWER.encode(&self.0))
    }
}

impl From<NodeId> for String {
    fn from(id: NodeId) -> Self {
        id.to_string()
    }
}
impl From<BrokerId> for NodeId {
    fn from(id: BrokerId) -> Self {
        Self(id.0)
    }
}
impl From<NodeId> for BrokerId {
    fn from(id: NodeId) -> Self {
        Self(id.0)
    }
}
impl TryFrom<String> for NodeId {
    type Error = BrokerError;
    fn try_from(text: String) -> BrokerResult<Self> {
        let bytes = data_encoding::HEXLOWER
            .decode(text.as_bytes())
            .map_err(|_| BrokerError::refused(Outcome::Malformed))?;
        Ok(Self(
            bytes
                .try_into()
                .map_err(|_| BrokerError::refused(Outcome::Malformed))?,
        ))
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct LeaseRequest {
    pub(crate) scope: Scope,
    pub(crate) holder: BrokerId,
    pub(crate) fenced: Generation,
    pub(crate) renew: Option<Generation>,
    pub(crate) now: Timestamp,
    pub(crate) ttl: DurationMs,
    #[serde(default)]
    pub(crate) expulsion: bool,
}
pub(crate) type LeaseReply = Result<rtk_store::SequencerLease, Outcome>;
pub(crate) const MAX_BATCH: usize = 512;
/// The most log entries one append carries. A member that was away catches up in appends of this
/// many, not one entry per round trip and durable write: until it has caught up, a cluster of
/// three with another member down can grant no lease.
pub(crate) const MAX_APPEND_ENTRIES: usize = 64;
type BatchReply = Result<Vec<LeaseReply>, Outcome>;

openraft::declare_raft_types!(
    pub(crate) TypeConfig:
        D = Vec<LeaseRequest>,
        R = Vec<LeaseReply>,
        NodeId = NodeId,
        Node = openraft::EmptyNode,
        SnapshotData = Cursor<Vec<u8>>,
);

#[derive(Serialize, Deserialize)]
pub(crate) enum Rpc {
    Append(AppendEntriesRequest<TypeConfig>),
    Vote(VoteRequest<NodeId>),
    Snapshot(InstallSnapshotRequest<TypeConfig>),
    Write(Vec<LeaseRequest>),
}

#[derive(Serialize, Deserialize)]
pub(crate) enum Answer {
    Appended(Result<AppendEntriesResponse<NodeId>, RaftError<NodeId>>),
    Voted(Result<VoteResponse<NodeId>, RaftError<NodeId>>),
    Snapshotted(Result<InstallSnapshotResponse<NodeId>, RaftError<NodeId, InstallSnapshotError>>),
    Written(BatchReply),
}

fn requests_bounded(requests: &[LeaseRequest]) -> bool {
    !requests.is_empty()
        && requests.len() <= MAX_BATCH
        && requests.iter().all(|request| {
            request.fenced.0 < i64::MAX as u64
                && request
                    .renew
                    .is_none_or(|generation| generation.0 < i64::MAX as u64)
        })
}

fn log_bounded(log: Option<openraft::LogId<NodeId>>) -> bool {
    log.is_none_or(|log| log.index < i64::MAX as u64 && log.leader_id.term < i64::MAX as u64)
}

fn vote_bounded(vote: openraft::Vote<NodeId>) -> bool {
    vote.leader_id.term < i64::MAX as u64
}

impl Rpc {
    fn bounded(&self) -> bool {
        match self {
            Self::Vote(request) => vote_bounded(request.vote) && log_bounded(request.last_log_id),
            Self::Append(request) => {
                let mut next = request
                    .prev_log_id
                    .map_or(0, |log| log.index.saturating_add(1));
                vote_bounded(request.vote)
                    && log_bounded(request.prev_log_id)
                    && log_bounded(request.leader_commit)
                    && request.entries.len() <= MAX_APPEND_ENTRIES
                    && request.entries.iter().all(|entry| {
                        let valid = log_bounded(Some(entry.log_id))
                            && entry.log_id.index == next
                            && match &entry.payload {
                                openraft::EntryPayload::Normal(requests) => {
                                    requests_bounded(requests)
                                }
                                _ => true,
                            };
                        next = next.saturating_add(1);
                        valid
                    })
            }
            Self::Snapshot(request) => {
                vote_bounded(request.vote)
                    && log_bounded(request.meta.last_log_id)
                    && log_bounded(*request.meta.last_membership.log_id())
                    && request
                        .offset
                        .checked_add(request.data.len() as u64)
                        .is_some_and(|end| end <= crate::raft_store::MAX_SNAPSHOT as u64)
            }
            Self::Write(requests) => requests_bounded(requests),
        }
    }
}

impl Answer {
    fn bounded(&self) -> bool {
        match self {
            Self::Voted(Ok(response)) => {
                vote_bounded(response.vote) && log_bounded(response.last_log_id)
            }
            Self::Appended(Ok(AppendEntriesResponse::PartialSuccess(log))) => log_bounded(*log),
            Self::Appended(Ok(AppendEntriesResponse::HigherVote(vote))) => vote_bounded(*vote),
            Self::Snapshotted(Ok(response)) => vote_bounded(response.vote),
            Self::Written(Ok(replies)) => {
                replies.len() <= MAX_BATCH
                    && replies.iter().all(|reply| match reply {
                        Ok(lease) => lease.generation.0 > 0 && lease.generation.0 < i64::MAX as u64,
                        Err(_) => true,
                    })
            }
            _ => true,
        }
    }
}

/// The members this broker's configuration names.
#[derive(Clone)]
pub(crate) struct Members {
    pub(crate) now: BTreeSet<BrokerId>,
    /// Those that are gone for good. A member that lost its Raft state could vote twice in one
    /// term, so it comes back only as another one, in the place of the one it was.
    pub(crate) former: BTreeSet<BrokerId>,
}

impl Members {
    fn names(&self, id: &BrokerId) -> bool {
        self.now.contains(id) || self.former.contains(id)
    }

    /// Whether the configuration accounts for `membership`: it is the configured one, or an earlier
    /// one with a member that is gone now. So a majority changes only to what the operators of
    /// that majority configured.
    fn explain(&self, membership: &openraft::Membership<NodeId, openraft::EmptyNode>) -> bool {
        membership.get_joint_config().iter().all(|voters| {
            let voters: BTreeSet<BrokerId> = voters.iter().copied().map(BrokerId::from).collect();
            voters == self.now
                || !voters.is_disjoint(&self.former) && voters.iter().all(|id| self.names(id))
        }) && membership.learner_ids().all(|id| self.names(&id.into()))
    }

    fn reached(&self, membership: &openraft::Membership<NodeId, openraft::EmptyNode>) -> bool {
        membership.get_joint_config().len() == 1
            && membership
                .voter_ids()
                .map(BrokerId::from)
                .eq(self.now.iter().copied())
    }
}

/// Which members have had a Raft state, in the primary that they share.
fn known_key() -> rtk_proto::DedupKey {
    crate::wire::state_key("raft-members", &[])
}

pub(crate) async fn known(
    primary: &impl rtk_store::JournalApplier,
) -> BrokerResult<BTreeSet<BrokerId>> {
    Ok(primary
        .state(
            rtk_store::JournalKind::Evidence,
            Scope::Deployment,
            known_key(),
        )
        .await?
        .as_deref()
        .map(crate::wire::decode)
        .transpose()?
        .unwrap_or_default())
}

/// This member has its Raft state. Once the configured members are the `settled` ones, the others
/// are forgotten.
pub(crate) async fn remember(
    primary: &impl rtk_store::JournalApplier,
    holder: BrokerId,
    settled: Option<&BTreeSet<BrokerId>>,
) -> BrokerResult<()> {
    use rtk_store::ApplyTxn;
    let mut tx = primary
        .begin_apply(rtk_store::JournalKind::Evidence, Scope::Deployment, None)
        .await?;
    let old: BTreeSet<BrokerId> = tx
        .get(known_key())
        .await?
        .as_deref()
        .map(crate::wire::decode)
        .transpose()?
        .unwrap_or_default();
    let mut new = old.clone();
    if let Some(settled) = settled {
        new.retain(|id| settled.contains(id));
    }
    new.insert(holder);
    if new != old {
        tx.put(known_key(), crate::wire::encode(&new)?).await?;
        tx.commit().await?;
    }
    Ok(())
}

/// Bring the group to the configured members whenever this one leads it: whoever is new learns the
/// state first, and then the majority of the old members and that of the new ones agree.
async fn replace_members(raft: openraft::Raft<TypeConfig>, members: Members) {
    /// How many entries a new member may still be behind when it gets its vote.
    const BEHIND: u64 = 64;
    let goal: BTreeSet<NodeId> = members.now.iter().copied().map(NodeId::from).collect();
    loop {
        tokio::time::sleep(Duration::from_secs(1)).await;
        let metrics = raft.metrics().borrow().clone();
        let membership = metrics.membership_config.membership();
        if metrics.state != openraft::ServerState::Leader
            || membership.get_joint_config().is_empty()
        {
            continue;
        }
        if members.reached(membership) {
            return;
        }
        let nodes: BTreeSet<NodeId> = membership.nodes().map(|(id, _)| *id).collect();
        let voters: BTreeSet<NodeId> = membership.voter_ids().collect();
        let changed = async {
            if let Some(new) = goal.difference(&nodes).next() {
                return raft
                    .add_learner(*new, openraft::EmptyNode {}, false)
                    .await
                    .map(|_| ());
            }
            let last = metrics.last_log_index.unwrap_or(0);
            let ready = goal.difference(&voters).all(|id| {
                metrics
                    .replication
                    .as_ref()
                    .and_then(|all| all.get(id))
                    .and_then(|log| *log)
                    .is_some_and(|log| log.index.saturating_add(BEHIND) >= last)
            });
            if ready {
                raft.change_membership(goal.clone(), false).await?;
                note!(
                    Change,
                    Step::Broker,
                    "the majority gave the places of former members to others",
                    from = voters.len(),
                    to = goal.len()
                );
            }
            Ok(())
        };
        // Without a majority the change waits in the log, and a later round finds what became of it.
        if let Ok(Err(error)) = tokio::time::timeout(Duration::from_secs(30), changed).await {
            note!(
                Warn,
                Step::Broker,
                "the cluster's members did not change yet; tried again next round",
                goal = goal.len(),
                development_detail = rtk_env::log::causes(&error)
            );
        }
    }
}

pub(crate) struct Coordinator {
    pub(crate) storage: crate::raft_store::Storage,
    raft: openraft::Raft<TypeConfig>,
    id: NodeId,
    members: Members,
    federation: Weak<Federation>,
    ttl: DurationMs,
    admission: tokio::sync::Semaphore,
    _stop: Stop,
}

struct Stop(tokio_util::sync::CancellationToken);
impl Drop for Stop {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

impl Coordinator {
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn start(
        holder: BrokerId,
        members: Members,
        known: &BTreeSet<BrokerId>,
        path: std::path::PathBuf,
        ttl: DurationMs,
        federation: &Arc<Federation>,
        compute: Arc<rtk_crypto::ComputePool>,
        tracker: tokio_util::task::TaskTracker,
        cancel: tokio_util::sync::CancellationToken,
    ) -> BrokerResult<Self> {
        if members.now.len() < 3
            || members.now.len() > 9
            || !members.now.contains(&holder)
            || ttl.as_millis() < 1_500
        {
            return Err(BrokerError::Config("Raft needs 3 to 9 pinned members including this broker and a lease TTL of at least 1500 ms".into()));
        }
        let interval = (ttl.as_millis() / 10).clamp(100, 1_000);
        let config = openraft::Config {
            cluster_name: "ratatoskr-sequencer".into(),
            heartbeat_interval: interval,
            election_timeout_min: interval * 3,
            election_timeout_max: interval * 5,
            // Storage::limited_get_log_entries bounds what these entries may carry together.
            max_payload_entries: MAX_APPEND_ENTRIES as u64,
            snapshot_max_chunk_size: 32 * 1024,
            // The library's 200 ms is less than one durable write on a busy disk, or one round
            // trip on a slow link, and a chunk that never arrives in time is sent forever.
            install_snapshot_timeout: ttl.as_millis() / 3,
            snapshot_policy: openraft::SnapshotPolicy::LogsSinceLast(128),
            max_in_snapshot_log_to_keep: 64,
            ..Default::default()
        }
        .validate()
        .map_err(|_| BrokerError::Config("invalid Raft configuration".into()))?;
        let lost = known.contains(&holder);
        let unexplained = !known.iter().all(|id| members.names(id));
        let storage = crate::raft_store::Storage::open(path, compute, !lost && !unexplained)
            .await
            .map_err(|_| BrokerError::refused(Outcome::JournalUnavailable))?
            .ok_or_else(|| {
                BrokerError::Config(if lost {
                    "this member of the cluster lost its Raft state, and with it what it had voted for. \
                     Put its latest state back at `path` of [lease]. If that is gone, this member \
                     needs a new identity: see \"A member that lost its Raft state\" in the broker's README"
                        .into()
                } else {
                    "this member is new to a cluster that had others. Name those that are gone under \
                     `former` of [lease], on every member"
                        .into()
                })
            })?;
        let id = NodeId::from(holder);
        let raft = openraft::Raft::new(
            id,
            Arc::new(config),
            Factory(Arc::downgrade(federation)),
            storage.clone(),
            storage.clone(),
        )
        .await
        .map_err(|_| BrokerError::refused(Outcome::TargetUnavailable))?;
        let stop = Stop(cancel.child_token());
        let shutdown = raft.clone();
        let cancelled = stop.0.clone();
        tracker.spawn(async move {
            cancelled.cancelled().await;
            if let Err(error) = shutdown.shutdown().await {
                note!(
                    Warn,
                    Step::Broker,
                    "Raft coordinator shutdown failed",
                    development_detail = rtk_env::log::causes(&error)
                );
            }
        });
        if !members.explain(raft.metrics().borrow().membership_config.membership()) {
            return Err(BrokerError::Config(
                "configured Raft members differ from the durable membership. A member that is gone for good is named under `former` of [lease]".into(),
            ));
        }
        // Only the agreed first member bootstraps. All subsequent starts recover the persisted
        // vote/log and membership instead of inventing a new cluster.
        if members.former.is_empty() && members.now.first() == Some(&holder) {
            let initialized = raft
                .is_initialized()
                .await
                .map_err(|_| BrokerError::refused(Outcome::TargetUnavailable));
            match initialized {
                Ok(false) => {
                    let voters: BTreeSet<NodeId> =
                        members.now.iter().copied().map(NodeId::from).collect();
                    let count = voters.len();
                    if let Err(error) = raft.initialize(voters).await {
                        note!(
                            Error,
                            Step::Broker,
                            "the cluster was not started by its first member",
                            members = count,
                            outcome = Outcome::TargetUnavailable,
                            development_detail = rtk_env::log::causes(&error)
                        );
                        return Err(BrokerError::refused(Outcome::TargetUnavailable));
                    }
                    note!(
                        Info,
                        Step::Broker,
                        "the cluster was started by its first member",
                        members = count
                    );
                }
                Ok(true) => {}
                Err(error) => {
                    return Err(error);
                }
            }
        }
        if !members.former.is_empty() {
            let change = replace_members(raft.clone(), members.clone());
            let cancelled = stop.0.clone();
            tracker.spawn(async move {
                tokio::select! {
                    () = change => {}
                    () = cancelled.cancelled() => {}
                }
            });
        }
        Ok(Self {
            storage,
            raft,
            id,
            members,
            federation: Arc::downgrade(federation),
            ttl,
            admission: tokio::sync::Semaphore::new(64),
            _stop: stop,
        })
    }

    /// The configured members, when the group's durable state has the same.
    pub(crate) fn settled(&self) -> Option<&BTreeSet<BrokerId>> {
        self.members
            .reached(self.raft.metrics().borrow().membership_config.membership())
            .then_some(&self.members.now)
    }

    pub(crate) async fn write(
        &self,
        request: LeaseRequest,
    ) -> BrokerResult<rtk_store::SequencerLease> {
        self.write_batch(vec![request])
            .await?
            .into_iter()
            .next()
            .ok_or_else(|| BrokerError::refused(Outcome::Fenced))?
            .map_err(BrokerError::refused)
    }

    pub(crate) async fn write_batch(
        &self,
        requests: Vec<LeaseRequest>,
    ) -> BrokerResult<Vec<LeaseReply>> {
        if !requests_bounded(&requests) {
            return Err(BrokerError::refused(Outcome::Malformed));
        }
        let count = requests.len();
        let _permit = self.admission.try_acquire().map_err(|_| {
            note!(
                Refused,
                Step::Broker,
                "too many lease writes at once",
                requests = count,
                outcome = Outcome::Overloaded
            );
            BrokerError::refused(Outcome::Overloaded)
        })?;
        let deadline = Duration::from_millis(self.ttl.as_millis() / 3);
        let started = tokio::time::Instant::now();
        tokio::time::timeout(deadline, async {
            let leader = self.raft.metrics().borrow().current_leader.ok_or_else(|| {
                note!(
                    Refused,
                    Step::Broker,
                    "lease write has no cluster leader to go to",
                    requests = count,
                    outcome = Outcome::Fenced
                );
                BrokerError::refused(Outcome::Fenced)
            })?;
            let result = if leader == self.id {
                self.local_write(requests).await
            } else {
                match self.federation.upgrade() {
                    Some(federation) => match federation
                        .raft_call(leader.into(), Rpc::Write(requests))
                        .await
                    {
                        Some(Answer::Written(result)) => result,
                        _ => Err(Outcome::Fenced),
                    },
                    None => Err(Outcome::Fenced),
                }
            };
            let replies = result.map_err(BrokerError::refused)?;
            if replies.len() != count {
                return Err(BrokerError::refused(Outcome::Fenced));
            }
            Ok(replies)
        })
        .await
        .map_err(|_| {
            note!(
                Wait,
                Step::Broker,
                "lease write not agreed in time",
                limit = deadline,
                elapsed = started.elapsed(),
                requests = count,
                outcome = Outcome::Fenced
            );
            BrokerError::refused(Outcome::Fenced)
        })?
    }

    async fn local_write(&self, requests: Vec<LeaseRequest>) -> BatchReply {
        if !requests_bounded(&requests)
            || requests.iter().any(|request| {
                !self.members.now.contains(&request.holder) || request.ttl != self.ttl
            })
        {
            return Err(Outcome::PolicyDenied);
        }
        {
            let metrics = self.raft.metrics();
            let metrics = metrics.borrow();
            let applied = metrics.last_applied.as_ref().map_or(0, |log| log.index);
            if metrics.last_log_index.unwrap_or(0).saturating_sub(applied) >= 256 {
                return Err(Outcome::Overloaded);
            }
        }
        self.raft
            .client_write(requests)
            .await
            .map(|response| response.data)
            .map_err(|_| Outcome::Fenced)
    }

    pub(crate) async fn rpc(&self, peer: BrokerId, rpc: Rpc) -> Option<Answer> {
        if !self.members.now.contains(&peer)
            || !rpc.bounded()
            || rtk_env::failpoint!("raft.rpc").is_err()
        {
            return None;
        }
        match &rpc {
            Rpc::Append(request) if request.entries.iter().any(|entry| {
                matches!(&entry.payload, openraft::EntryPayload::Membership(membership) if !self.members.explain(membership))
            }) => {
                note!(Refused, Step::Broker, "a cluster member sent a membership that differs from the configured one", entries = request.entries.len());
                return None;
            }
            Rpc::Snapshot(request) if !self.members.explain(request.meta.last_membership.membership()) => {
                note!(Refused, Step::Broker, "a cluster member sent a snapshot whose membership differs from the configured one", offset = request.offset);
                return None;
            }
            _ => {}
        }
        match rpc {
            Rpc::Append(request) => {
                if request.entries.len() > MAX_APPEND_ENTRIES / 2
                    && rtk_env::failpoint!("raft.large_append").is_err()
                {
                    return None;
                }
                Some(Answer::Appended(self.raft.append_entries(request).await))
            }
            Rpc::Vote(request) => Some(Answer::Voted(self.raft.vote(request).await)),
            Rpc::Snapshot(request) => {
                let end = request.offset.checked_add(request.data.len() as u64)?;
                if end > crate::raft_store::MAX_SNAPSHOT as u64 {
                    return None;
                }
                Some(Answer::Snapshotted(
                    self.raft.install_snapshot(request).await,
                ))
            }
            Rpc::Write(requests) => {
                if requests.iter().any(|request| request.holder != peer) {
                    return None;
                }
                let _permit = self.admission.try_acquire().ok()?;
                Some(Answer::Written(self.local_write(requests).await))
            }
        }
    }

    pub(crate) fn stop(&self) {
        self._stop.0.cancel();
    }
}

struct Factory(Weak<Federation>);
struct Network {
    federation: Weak<Federation>,
    target: NodeId,
}

impl RaftNetworkFactory<TypeConfig> for Factory {
    type Network = Network;
    async fn new_client(&mut self, target: NodeId, _: &openraft::EmptyNode) -> Network {
        Network {
            federation: self.0.clone(),
            target,
        }
    }
}

fn unreachable() -> RPCError<NodeId, openraft::EmptyNode, RaftError<NodeId>> {
    RPCError::Unreachable(Unreachable::new(&std::io::Error::other(
        "Raft peer unavailable",
    )))
}

impl Network {
    async fn call(&self, rpc: Rpc, options: RPCOption) -> Option<Answer> {
        if rtk_env::failpoint!("raft.rpc").is_err() {
            return None;
        }
        let federation = self.federation.upgrade()?;
        tokio::time::timeout(
            options.hard_ttl(),
            federation.raft_call(self.target.into(), rpc),
        )
        .await
        .ok()
        .flatten()
        .filter(Answer::bounded)
    }
}

impl RaftNetwork<TypeConfig> for Network {
    async fn append_entries(
        &mut self,
        rpc: AppendEntriesRequest<TypeConfig>,
        options: RPCOption,
    ) -> Result<
        AppendEntriesResponse<NodeId>,
        RPCError<NodeId, openraft::EmptyNode, RaftError<NodeId>>,
    > {
        // OpenRaft cancels the whole call after one heartbeat even during
        // catch-up. Before then ask it to retry a smaller prefix of the
        // same range. Only a positive reply can advance replication.
        let count = rpc.entries.len();
        let soft = options.soft_ttl();
        let call = self.call(Rpc::Append(rpc), options);
        let reply = if count > 1 {
            tokio::time::timeout(soft, call).await.map_err(|_| {
                RPCError::PayloadTooLarge(openraft::error::PayloadTooLarge::new_entries_hint(
                    (count / 2) as u64,
                ))
            })?
        } else {
            call.await
        };
        match reply {
            Some(Answer::Appended(result)) => {
                result.map_err(|error| RPCError::RemoteError(RemoteError::new(self.target, error)))
            }
            _ => Err(unreachable()),
        }
    }

    async fn vote(
        &mut self,
        rpc: VoteRequest<NodeId>,
        options: RPCOption,
    ) -> Result<VoteResponse<NodeId>, RPCError<NodeId, openraft::EmptyNode, RaftError<NodeId>>>
    {
        match self.call(Rpc::Vote(rpc), options).await {
            Some(Answer::Voted(result)) => {
                result.map_err(|error| RPCError::RemoteError(RemoteError::new(self.target, error)))
            }
            _ => Err(unreachable()),
        }
    }

    async fn install_snapshot(
        &mut self,
        rpc: InstallSnapshotRequest<TypeConfig>,
        options: RPCOption,
    ) -> Result<
        InstallSnapshotResponse<NodeId>,
        RPCError<NodeId, openraft::EmptyNode, RaftError<NodeId, InstallSnapshotError>>,
    > {
        match self.call(Rpc::Snapshot(rpc), options).await {
            Some(Answer::Snapshotted(result)) => {
                result.map_err(|error| RPCError::RemoteError(RemoteError::new(self.target, error)))
            }
            _ => Err(RPCError::Unreachable(Unreachable::new(
                &std::io::Error::other("Raft peer unavailable"),
            ))),
        }
    }
}
