//! §7.11 E-INV: journaled epochs, fenced leases and one commitment per logical release.
//! V sees commitments only, never secret values, policies, destinations or observable bytes.
use crate::{
    Authority, Error, OperatorCommand, Result,
    error::{denied, missing},
    persistence::{Transaction, key},
};
use rtk_crypto::{KeyClass, KeyStore, StatementClass, VerifyingKey};
use rtk_proto::{Signed, Statement};
use rtk_store::{JournalApplier, JournalStore};
use rtk_types::{DeviceId, Generation, Outcome, Timestamp};
use serde::{Deserialize, Serialize};

use std::sync::Arc;

pub const VERIFIER_KEY: &str = "rtk-authority.verifier";
pub const VERIFIER_BOOTSTRAP_LABEL: &str =
    "operator-run V bootstrap exception: Q_L is not enforced against the operator";

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct VerifierConfigId(pub [u8; 32]);
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct VerifierEpoch {
    pub config: VerifierConfigId,
    pub counter: u64,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CellId(pub [u8; 32]);
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogicalReleaseId(pub [u8; 32]);

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifierDeclaration {
    pub key: VerifyingKey,
    pub independence: rtk_kt::IndependenceStatement,
    pub availability_commitment: String,
}
impl Statement for VerifierDeclaration {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new(
            "ratatoskr.authority.verifier-declaration",
            KeyClass::Verifier,
        )
    }
}
/// The org authenticates membership; member signatures authenticate independence facts.
/// `bootstrap` is an explicit, permanently visible exception, never an independence claim.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifierConfiguration {
    pub members: Vec<Signed<VerifierDeclaration>>,
    pub quorum: u8,
    pub witnesses: Vec<rtk_kt::WitnessRecord>,
    /// Pinned release log used to witness authority-journal handover heads.
    pub release_log: Option<rtk_kt::TransparencyPublicKey>,
    pub release_witness_quorum: u8,
    pub host: rtk_kt::IndependenceStatement,
    pub custodian: rtk_kt::IndependenceStatement,
    pub bootstrap: bool,
    pub trusted_clock: bool,
}
impl VerifierConfiguration {
    pub fn id(&self) -> Result<VerifierConfigId> {
        Ok(VerifierConfigId(rtk_proto::tagged_digest(
            "ratatoskr.authority.verifier-membership",
            self,
        )?))
    }
    pub fn validate(&self) -> Result<()> {
        if self.members.is_empty() || self.members.len() > 32 {
            return Err(denied());
        }
        let mut keys = std::collections::BTreeSet::new();
        for member in &self.members {
            member.verify(&member.statement.key)?;
            if !keys.insert(member.statement.key.to_bytes())
                || member.statement.availability_commitment.trim().is_empty()
            {
                return Err(denied());
            }
        }
        if self.bootstrap {
            if self.members.len() != 1 || self.quorum != 1 {
                return Err(denied());
            }
            return Ok(());
        }
        let mut facts: Vec<_> = self
            .members
            .iter()
            .map(|m| m.statement.independence.clone())
            .collect();
        for witness in &self.witnesses {
            witness.verify_declaration()?;
            facts.push(witness.independence.clone());
        }
        if rtk_kt::count_independent(&facts, &[self.host.clone(), self.custodian.clone()])
            != facts.len()
        {
            return Err(denied());
        }
        rtk_types::defaults::check_v_quorum(
            u64::from(self.quorum),
            self.members.len() as u64,
            false,
        )
        .map_err(Error::Refused)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EpochBeacon {
    pub epoch: VerifierEpoch,
    pub time: Option<Timestamp>,
    pub bootstrap: bool,
}
impl Statement for EpochBeacon {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.authority.epoch-beacon", KeyClass::Verifier)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustodianLease {
    pub cell: CellId,
    pub device: DeviceId,
    pub token: Generation,
    pub start: VerifierEpoch,
    pub ttl_epochs: u64,
    pub wall_expiry: Option<Timestamp>,
}
impl Statement for CustodianLease {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.authority.custodian-lease", KeyClass::Verifier)
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TakeoverCell {
    pub cell: CellId,
    pub device: DeviceId,
    pub expected_token: Generation,
    pub ttl_epochs: u64,
    pub wall_expiry: Option<Timestamp>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitAuthorization {
    pub epoch: VerifierEpoch,
    pub cell: CellId,
    pub device: DeviceId,
    pub token: Generation,
    pub release: LogicalReleaseId,
    pub predecessor: [u8; 32],
    pub commitment: [u8; 32],
}
impl Statement for CommitAuthorization {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new(
            "ratatoskr.authority.commit-authorization",
            KeyClass::Verifier,
        )
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitRequest {
    pub authorization: CommitAuthorization,
}
impl Statement for CommitRequest {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.authority.commit-request", KeyClass::Device)
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitReceipt {
    pub authorization: CommitAuthorization,
    pub anchor: u64,
    pub bootstrap: bool,
}
impl Statement for CommitReceipt {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.authority.commit-receipt", KeyClass::Verifier)
    }
}
/// A member's online redemption vote. It is distinct from the durable commit receipt: members
/// issue these only while their local old regime is live, and a finalizer counts a quorum of them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifierRedemptionReceipt {
    pub authorization: CommitAuthorization,
    pub anchor: u64,
}
impl Statement for VerifierRedemptionReceipt {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new(
            "ratatoskr.authority.verifier-redemption-receipt",
            KeyClass::Verifier,
        )
    }
}
#[derive(Clone, Serialize, Deserialize)]
struct VerifierState {
    configuration: VerifierConfiguration,
    epoch: VerifierEpoch,
    anchor: u64,
    last_time: Timestamp,
    frozen: Option<FrozenTransition>,
    halted: bool,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct VerifierCellState {
    lease: Signed<CustodianLease>,
    head: [u8; 32],
}

/// Check actual signatures, not the presence of configured names. Bootstrap results must
/// retain their label. This check is also used at the service's redemption boundary.
pub fn verify_commit_quorum(
    config: &VerifierConfiguration,
    expected: &CommitAuthorization,
    signatures: &[Signed<CommitAuthorization>],
) -> Result<Option<&'static str>> {
    config.validate()?;
    if expected.epoch.config != config.id()? || signatures.len() > 32 {
        return Err(denied());
    }
    let count = config
        .members
        .iter()
        .filter(|member| {
            signatures
                .iter()
                .any(|s| &s.statement == expected && s.verify(&member.statement.key).is_ok())
        })
        .count();
    if count < usize::from(config.quorum) {
        return Err(Error::Refused(Outcome::PolicyDenied));
    }
    Ok(config.bootstrap.then_some(VERIFIER_BOOTSTRAP_LABEL))
}

/// Count distinct member signatures over a live redemption vote. A member that has already
/// voted on a transition cannot issue a vote because `redemption_receipt` fails closed while its
/// local state is frozen; a quorum therefore cannot be assembled after a durable old-regime
/// freeze.
pub fn verify_redemption_quorum(
    config: &VerifierConfiguration,
    expected: &CommitAuthorization,
    receipts: &[Signed<VerifierRedemptionReceipt>],
) -> Result<()> {
    config.validate()?;
    if receipts.len() > 32 {
        return Err(denied());
    }
    let count = config
        .members
        .iter()
        .filter(|member| {
            receipts.iter().any(|receipt| {
                receipt.statement.authorization == *expected
                    && receipt.verify(&member.statement.key).is_ok()
            })
        })
        .count();
    if count < usize::from(config.quorum) {
        return Err(Error::Refused(Outcome::PolicyDenied));
    }
    Ok(())
}

impl<P: JournalApplier, J: JournalStore, K: KeyStore + 'static> Authority<P, J, K> {
    /// Bind the supervised verifier's dedicated signing key and rollback counter
    /// before serving. An unprovisioned role must never use another service's store.
    pub fn with_verifier_store(mut self, store: Option<Arc<K>>) -> Self {
        self.verifier_keys = store;
        self
    }

    fn verifier_store(&self) -> Result<&Arc<K>> {
        self.verifier_keys
            .as_ref()
            .ok_or(Error::Refused(Outcome::TargetUnavailable))
    }

    async fn verifier_sign<T: Statement + Send + 'static>(
        &self,
        statement: T,
    ) -> Result<Signed<T>> {
        let keys = self.verifier_store()?.clone();
        self.compute
            .submit(move || {
                let signer = keys.signing_key(VERIFIER_KEY)?.ok_or_else(missing)?;
                Ok(Signed::sign(statement, &signer)?)
            })?
            .await?
    }
    async fn verifier_state(&self) -> Result<VerifierState> {
        let state = self.load_verifier_state().await?;
        if state.halted || state.frozen.is_some() {
            return Err(Error::Refused(Outcome::Fenced));
        }
        // A signed vote can be counted by another member even if this member has
        // not seen transition-begin. Keep its snapshot binding until handover.
        Ok(state)
    }
    async fn load_verifier_state(&self) -> Result<VerifierState> {
        let state: VerifierState = self
            .db
            .read(key("verifier-state", &())?)
            .await?
            .ok_or_else(missing)?;
        if self.verifier_store()?.state_counter() > state.anchor
            || (state.configuration.trusted_clock && self.clock.now() < state.last_time)
        {
            return Err(Error::Refused(Outcome::BrokerRecordRegressed));
        }
        Ok(state)
    }
    async fn anchor_verifier(&self, mut state: VerifierState, mut tx: Transaction) -> Result<()> {
        state.anchor = state
            .anchor
            .checked_add(1)
            .ok_or(Error::Refused(Outcome::Fenced))?;
        state.last_time = self.clock.now();
        tx.changes
            .push(self.db.change(key("verifier-state", &())?, &state).await?);
        self.db.commit(tx).await?;
        // Journal is committed first. Cancellation before this step is repaired by the next
        // operation. A keystore counter ahead of replayed journal state is a rollback refusal.
        let keys = self.verifier_store()?.clone();
        self.compute
            .submit(move || -> Result<()> {
                while keys.state_counter() < state.anchor {
                    keys.advance_state_counter()?;
                }
                Ok(())
            })?
            .await?
    }
    /// Provision VERIFIER_KEY separately; this refuses to reset an existing epoch or config.
    /// Use a dedicated service keystore: its state counter is the verifier rollback floor.
    pub async fn configure_verifier(
        &self,
        command: Signed<OperatorCommand<VerifierConfiguration>>,
    ) -> Result<Signed<EpochBeacon>> {
        let _guard = self.verifier_guard.lock().await;
        let mut tx = self.begin_write().await?;
        let configuration = self.operator(&command, &mut tx).await?;
        configuration.validate()?;
        if self.db.raw(key("verifier-state", &())?).await?.is_some()
            || self.verifier_store()?.state_counter() != 0
        {
            return Err(denied());
        }
        let probe = self
            .verifier_sign(EpochBeacon {
                epoch: VerifierEpoch {
                    config: configuration.id()?,
                    counter: 0,
                },
                time: configuration.trusted_clock.then(|| self.clock.now()),
                bootstrap: configuration.bootstrap,
            })
            .await?;
        if !configuration
            .members
            .iter()
            .any(|m| probe.verify(&m.statement.key).is_ok())
        {
            return Err(denied());
        }
        self.anchor_verifier(
            VerifierState {
                epoch: probe.statement.epoch,
                configuration,
                anchor: 0,
                last_time: self.clock.now(),
                frozen: None,
                halted: false,
            },
            tx,
        )
        .await?;
        Ok(probe)
    }
    pub async fn verifier_epoch(&self) -> Result<Signed<EpochBeacon>> {
        let _guard = self.verifier_guard.lock().await;
        self.db.sync().await?;
        let state = self.verifier_state().await?;
        self.verifier_sign(EpochBeacon {
            epoch: state.epoch,
            time: state.configuration.trusted_clock.then(|| self.clock.now()),
            bootstrap: state.configuration.bootstrap,
        })
        .await
    }
    pub async fn advance_verifier_epoch(
        &self,
        command: Signed<OperatorCommand<VerifierEpoch>>,
    ) -> Result<Signed<EpochBeacon>> {
        let _guard = self.verifier_guard.lock().await;
        let mut tx = self.begin_write().await?;
        let expected = self.operator(&command, &mut tx).await?;
        let mut state = self.verifier_state().await?;
        if state.epoch != expected {
            return Err(Error::Refused(Outcome::CasConflict));
        }
        state.epoch.counter = state
            .epoch
            .counter
            .checked_add(1)
            .ok_or(Error::Refused(Outcome::Fenced))?;
        let beacon = self
            .verifier_sign(EpochBeacon {
                epoch: state.epoch,
                time: state.configuration.trusted_clock.then(|| self.clock.now()),
                bootstrap: state.configuration.bootstrap,
            })
            .await?;
        self.anchor_verifier(state, tx).await?;
        Ok(beacon)
    }
    /// The CAS installs the lease token into the cell head before returning it. No detached
    /// lease can be used to commit; a takeover immediately fences every prior token.
    pub async fn takeover_cell(
        &self,
        command: Signed<OperatorCommand<TakeoverCell>>,
    ) -> Result<Signed<CustodianLease>> {
        let _guard = self.verifier_guard.lock().await;
        let mut tx = self.begin_write().await?;
        let request = self.operator(&command, &mut tx).await?;
        let state = self.verifier_state().await?;
        self.active_device(request.device).await?;
        if request.ttl_epochs == 0
            || state
                .epoch
                .counter
                .checked_add(request.ttl_epochs)
                .is_none()
            || (state.configuration.trusted_clock
                && request.wall_expiry.is_none_or(|t| t <= self.clock.now()))
        {
            return Err(denied());
        }
        let ck = key("verifier-cell", &request.cell)?;
        let old: Option<VerifierCellState> = self.db.read(ck).await?;
        let token = old
            .as_ref()
            .map_or(Generation(0), |c| c.lease.statement.token);
        if token != request.expected_token {
            return Err(Error::Refused(Outcome::CasConflict));
        }
        if old.is_none() {
            let count: u64 = self
                .db
                .read(key("verifier-cell-count", &())?)
                .await?
                .unwrap_or(0);
            tx.changes.push(
                self.db
                    .change(key("verifier-cell-index", &count)?, &request.cell)
                    .await?,
            );
            tx.changes.push(
                self.db
                    .change(
                        key("verifier-cell-count", &())?,
                        &count.checked_add(1).ok_or_else(denied)?,
                    )
                    .await?,
            );
        }
        let lease = self
            .verifier_sign(CustodianLease {
                cell: request.cell,
                device: request.device,
                token: Generation(
                    token
                        .0
                        .checked_add(1)
                        .ok_or(Error::Refused(Outcome::Fenced))?,
                ),
                start: state.epoch,
                ttl_epochs: request.ttl_epochs,
                wall_expiry: request.wall_expiry,
            })
            .await?;
        tx.changes.push(
            self.db
                .change(
                    ck,
                    &VerifierCellState {
                        lease: lease.clone(),
                        head: old.map_or([0; 32], |c| c.head),
                    },
                )
                .await?,
        );
        self.anchor_verifier(state, tx).await?;
        Ok(lease)
    }
    async fn check_commit(
        &self,
        request: &Signed<CommitRequest>,
        state: &VerifierState,
    ) -> Result<VerifierCellState> {
        let a = &request.statement.authorization;
        request.verify(&self.active_device(a.device).await?)?;
        let cell: VerifierCellState = self
            .db
            .read(key("verifier-cell", &a.cell)?)
            .await?
            .ok_or_else(missing)?;
        let l = &cell.lease.statement;
        let end = l
            .start
            .counter
            .checked_add(l.ttl_epochs)
            .ok_or_else(denied)?;
        if a.epoch != state.epoch
            || l.start.config != state.epoch.config
            || state.epoch.counter < l.start.counter
            || state.epoch.counter >= end
            || l.token != a.token
            || l.device != a.device
            || cell.head != a.predecessor
            || (state.configuration.trusted_clock
                && l.wall_expiry.is_none_or(|t| self.clock.now() >= t))
        {
            return Err(Error::Refused(Outcome::Fenced));
        }
        Ok(cell)
    }
    pub async fn authorize_commit(
        &self,
        request: Signed<CommitRequest>,
    ) -> Result<Signed<CommitAuthorization>> {
        let _guard = self.verifier_guard.lock().await;
        let mut tx = self.begin_write().await?;
        let state = self.verifier_state().await?;
        self.check_commit(&request, &state).await?;
        let a = request.statement.authorization;
        let release = key("verifier-release", &a.release)?;
        if self.db.raw(release).await?.is_some() {
            return Err(Error::Refused(Outcome::CasConflict));
        }
        let ak = key("verifier-authorization", &a.release)?;
        if let Some(old) = self.db.read::<Signed<CommitAuthorization>>(ak).await? {
            if old.statement == a {
                return Ok(old);
            }
            if old.statement.commitment != a.commitment
                || old.statement.cell != a.cell
                || old.statement.predecessor != a.predecessor
            {
                return Err(Error::Refused(Outcome::CasConflict));
            }
        } else {
            let count: u64 = self
                .db
                .read(key("verifier-release-count", &())?)
                .await?
                .unwrap_or(0);
            tx.changes.push(
                self.db
                    .change(key("verifier-release-index", &count)?, &a.release)
                    .await?,
            );
            tx.changes.push(
                self.db
                    .change(
                        key("verifier-release-count", &())?,
                        &count.checked_add(1).ok_or_else(denied)?,
                    )
                    .await?,
            );
        }
        let signed = self.verifier_sign(a).await?;
        tx.changes.push(self.db.change(ak, &signed).await?);
        self.anchor_verifier(state, tx).await?;
        Ok(signed)
    }
    pub async fn redeem_commit(
        &self,
        request: Signed<CommitRequest>,
        quorum: Vec<Signed<CommitAuthorization>>,
    ) -> Result<Signed<CommitReceipt>> {
        let _guard = self.verifier_guard.lock().await;
        let mut tx = self.begin_write().await?;
        let state = self.verifier_state().await?;
        // Non-bootstrap V members use the two-step redemption-receipt protocol below. Accepting
        // old authorization grants here would let a non-voting member redeem one after another
        // quorum had durably frozen the old regime.
        if !state.configuration.bootstrap {
            return Err(Error::Refused(Outcome::PolicyDenied));
        }
        let a = &request.statement.authorization;
        request.verify(&self.active_device(a.device).await?)?;
        let configuration = state.configuration.clone();
        let expected = a.clone();
        let signatures = quorum.clone();
        self.compute
            .submit(move || verify_commit_quorum(&configuration, &expected, &signatures))?
            .await??;
        let rk = key("verifier-release", &a.release)?;
        if let Some(receipt) = self.db.read::<Signed<CommitReceipt>>(rk).await? {
            return if receipt.statement.authorization == *a {
                Ok(receipt)
            } else {
                Err(Error::Refused(Outcome::CasConflict))
            };
        }
        let mut cell = self.check_commit(&request, &state).await?;
        let granted: Signed<CommitAuthorization> = self
            .db
            .read(key("verifier-authorization", &a.release)?)
            .await?
            .ok_or_else(missing)?;
        if granted.statement != *a {
            return Err(denied());
        }
        cell.head = a.commitment;
        let receipt = self
            .verifier_sign(CommitReceipt {
                authorization: a.clone(),
                anchor: state.anchor.checked_add(1).ok_or_else(denied)?,
                bootstrap: state.configuration.bootstrap,
            })
            .await?;
        tx.changes.push(
            self.db
                .change(key("verifier-cell", &a.cell)?, &cell)
                .await?,
        );
        tx.changes.push(self.db.change(rk, &receipt).await?);
        tx.changes.push(
            self.db
                .change(key("verifier-redemption-proof", &a.release)?, &quorum)
                .await?,
        );
        self.anchor_verifier(state, tx).await?;
        Ok(receipt)
    }

    /// Commit one member's redemption and return its signed receipt. The caller must collect
    /// receipts from a quorum of members before treating the release as counted. A member with an
    /// uncommitted transition vote is already fenced by `verifier_state`.
    pub async fn redemption_receipt(
        &self,
        request: Signed<CommitRequest>,
    ) -> Result<Signed<VerifierRedemptionReceipt>> {
        let _guard = self.verifier_guard.lock().await;
        let mut tx = self.begin_write().await?;
        let state = self.verifier_state().await?;
        let a = &request.statement.authorization;
        request.verify(&self.active_device(a.device).await?)?;
        let mut cell = self.check_commit(&request, &state).await?;
        let rk = key("verifier-release", &a.release)?;
        if let Some(existing) = self.db.read::<Signed<CommitReceipt>>(rk).await? {
            if existing.statement.authorization != *a {
                return Err(Error::Refused(Outcome::CasConflict));
            }
            return self
                .verifier_sign(VerifierRedemptionReceipt {
                    authorization: a.clone(),
                    anchor: existing.statement.anchor,
                })
                .await;
        }
        let granted: Signed<CommitAuthorization> = self
            .db
            .read(key("verifier-authorization", &a.release)?)
            .await?
            .ok_or_else(missing)?;
        if granted.statement != *a {
            return Err(denied());
        }
        cell.head = a.commitment;
        let receipt = self
            .verifier_sign(CommitReceipt {
                authorization: a.clone(),
                anchor: state.anchor.checked_add(1).ok_or_else(denied)?,
                bootstrap: state.configuration.bootstrap,
            })
            .await?;
        tx.changes.push(
            self.db
                .change(key("verifier-cell", &a.cell)?, &cell)
                .await?,
        );
        tx.changes.push(self.db.change(rk, &receipt).await?);
        self.anchor_verifier(state, tx).await?;
        self.verifier_sign(VerifierRedemptionReceipt {
            authorization: a.clone(),
            anchor: receipt.statement.anchor,
        })
        .await
    }

    /// Count a quorum of member redemption receipts and durably consume the release. Every
    /// receipt is signed by a member that was live when it issued the vote; members that voted on
    /// a transition refuse to issue one, so a post-freeze quorum cannot be formed.
    pub async fn redeem_commit_with_receipts(
        &self,
        request: Signed<CommitRequest>,
        receipts: Vec<Signed<VerifierRedemptionReceipt>>,
    ) -> Result<Signed<CommitReceipt>> {
        let _guard = self.verifier_guard.lock().await;
        self.db.sync().await?;
        let state = self.load_verifier_state().await?;
        if state.halted {
            return Err(Error::Refused(Outcome::Fenced));
        }
        let a = &request.statement.authorization;
        request.verify(&self.active_device(a.device).await?)?;
        let configuration = state.configuration.clone();
        let expected = a.clone();
        let supplied = receipts.clone();
        self.compute
            .submit(move || verify_redemption_quorum(&configuration, &expected, &supplied))?
            .await??;
        let local: Signed<CommitReceipt> = self
            .db
            .read(key("verifier-release", &a.release)?)
            .await?
            .ok_or_else(missing)?;
        if local.statement.authorization != *a {
            return Err(Error::Refused(Outcome::CasConflict));
        }
        // Each receipt already represents a durable member-side commit. The finalizer only
        // counts the quorum and returns the local durable receipt; it does not append a second
        // state transition that would make independently imported members diverge.
        Ok(local)
    }
}

/// Complete authorization/redemption state at the handover boundary. Unredeemed grants
/// are explicitly expired by the freeze and cannot be honored in the successor regime.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum VerifierReleaseState {
    Expired(CommitAuthorization),
    Redeemed(CommitReceipt),
}
/// Canonical cell state excludes the individual member's signature so independent V members
/// can countersign one common state digest after checking their own authenticated records.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifierCellHead {
    pub lease: CustodianLease,
    pub head: [u8; 32],
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifierHandoverState {
    pub epoch: VerifierEpoch,
    pub anchor: u64,
    pub cells: Vec<VerifierCellHead>,
    pub releases: Vec<VerifierReleaseState>,
}
impl VerifierHandoverState {
    pub fn digest(&self) -> Result<[u8; 32]> {
        Ok(rtk_proto::tagged_digest(
            "ratatoskr.authority.verifier-handover-state",
            self,
        )?)
    }
}
/// The owning custodian commits its private ledger, revocation and policy state as hashes.
/// The service verifies the device, epoch, target and complete V-state commitment.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustodianTransitionDigest {
    pub device: DeviceId,
    pub epoch: VerifierEpoch,
    pub successor: VerifierConfigId,
    pub verifier_state: [u8; 32],
    pub leak_ledger: [u8; 32],
    pub revocations: [u8; 32],
    pub policy: [u8; 32],
}
impl Statement for CustodianTransitionDigest {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new(
            "ratatoskr.authority.custodian-transition-digest",
            KeyClass::Device,
        )
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifierTransition {
    pub successor: VerifierConfiguration,
    pub state: VerifierHandoverState,
    pub custodians: Vec<Signed<CustodianTransitionDigest>>,
}
impl Statement for VerifierTransition {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new(
            "ratatoskr.authority.verifier-transition",
            KeyClass::Verifier,
        )
    }
}
#[derive(Clone, Serialize, Deserialize)]
struct FrozenTransition {
    vote: Signed<VerifierTransition>,
    committed: bool,
    transition: VerifierTransition,
    approvals: Vec<Signed<VerifierTransition>>,
    position: u64,
}
/// A complete hash-chain suffix to an independently witnessed head, not a caller assertion
/// that a transition was anchored. The freeze entry contains the old quorum's exact decision.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchoredVerifierTransition {
    pub transition: VerifierTransition,
    pub approvals: Vec<Signed<VerifierTransition>>,
    pub entry: rtk_store::JournalEntry,
    pub suffix: Vec<rtk_store::JournalEntry>,
    pub witnessed: rtk_kt::WitnessedJournalHead,
}
fn transition_quorum(
    config: &VerifierConfiguration,
    transition: &VerifierTransition,
    signatures: &[Signed<VerifierTransition>],
) -> Result<()> {
    config.validate()?;
    if signatures.len() > 32
        || config
            .members
            .iter()
            .filter(|member| {
                signatures.iter().any(|signature| {
                    signature.statement == *transition
                        && signature.verify(&member.statement.key).is_ok()
                })
            })
            .count()
            < usize::from(config.quorum)
    {
        return Err(denied());
    }
    Ok(())
}
/// Joint A3 exclusions for a handover, also used by dedicated HTTPS verifiers.
pub fn transition_witness_policy(
    old: &VerifierConfiguration,
    successor: &VerifierConfiguration,
) -> Result<(rtk_kt::WitnessPolicy, rtk_kt::TransparencyPublicKey)> {
    let source = if old.release_log.is_some() {
        old
    } else {
        successor
    };
    let log = source.release_log.as_ref().ok_or_else(denied)?;
    let excluded: Vec<_> = old
        .members
        .iter()
        .chain(successor.members.iter())
        .map(|member| member.statement.independence.clone())
        .chain([old.host.clone(), old.custodian.clone()])
        .collect();
    let witness_facts: Vec<_> = source
        .witnesses
        .iter()
        .map(|w| w.independence.clone())
        .collect();
    if rtk_kt::count_independent(&witness_facts, &excluded) != witness_facts.len() {
        return Err(denied());
    }
    let mut policy = rtk_kt::WitnessPolicy::new(
        source.release_witness_quorum,
        source.witnesses.clone(),
        old.host.clone(),
    )?;
    policy.custodian_operator = Some(old.custodian.clone());
    Ok((policy, log.clone()))
}
/// Authenticates the anchor and detects a valid old-regime commit in its suffix.
fn verify_transition_anchor(
    old: &VerifierConfiguration,
    evidence: &AnchoredVerifierTransition,
    now: Timestamp,
) -> Result<bool> {
    transition_quorum(old, &evidence.transition, &evidence.approvals)?;
    evidence.transition.successor.validate()?;
    if evidence.transition.state.epoch.config != old.id()?
        || evidence.transition.successor.id()? == old.id()?
        || evidence.entry.position() == 0
    {
        return Err(denied());
    }
    let (policy, log) = transition_witness_policy(old, &evidence.transition.successor)?;
    let head = rtk_proto::verify_chain(&evidence.entry.head(), &evidence.suffix)?;
    if head != evidence.witnessed.journal_head {
        return Err(denied());
    }
    rtk_kt::check_journal_mirror(
        rtk_kt::JournalKind::Authority,
        &evidence.witnessed,
        &head,
        &policy,
        log.name(),
        &log,
        now,
    )?;
    if policy.count_independent(
        &evidence.witnessed.checkpoint,
        now,
        rtk_types::defaults::KT_MAX_STALENESS,
    ) < usize::from(policy.k)
    {
        return Err(Error::Refused(Outcome::PolicyInputStale));
    }
    let record: Transaction = crate::persistence::decode(evidence.entry.body())?;
    let state_key = key("verifier-state", &())?;
    let frozen_state: VerifierState = record
        .changes
        .iter()
        .find(|change| change.key == state_key)
        .and_then(|change| change.after.as_deref())
        .map(crate::persistence::decode)
        .transpose()?
        .ok_or_else(denied)?;
    let frozen = frozen_state.frozen.as_ref().ok_or_else(denied)?;
    if !frozen.committed
        || frozen_state.configuration != *old
        || frozen.transition != evidence.transition
        || frozen.approvals != evidence.approvals
        || frozen.position != evidence.entry.position()
        || frozen_state.epoch != evidence.transition.state.epoch
        || evidence.transition.state.anchor.checked_add(2) != Some(frozen_state.anchor)
    {
        return Err(denied());
    }
    for entry in &evidence.suffix {
        let record: Transaction = crate::persistence::decode(entry.body())?;
        for change in &record.changes {
            let Some(bytes) = &change.after else {
                continue;
            };
            if let Ok(next) = crate::persistence::decode::<VerifierState>(bytes)
                && change.key == state_key
                && next.epoch.config == old.id()?
                && let Some(next_frozen) = next.frozen
                && next_frozen.transition != evidence.transition
            {
                transition_quorum(old, &next_frozen.transition, &next_frozen.approvals)?;
                return Ok(true);
            }
            if let Ok(receipt) = crate::persistence::decode::<Signed<CommitReceipt>>(bytes) {
                let authorization = &receipt.statement.authorization;
                if authorization.epoch.config != old.id()?
                    || receipt.statement.anchor <= frozen_state.anchor
                    || change.key != key("verifier-release", &authorization.release)?
                    || !old
                        .members
                        .iter()
                        .any(|member| receipt.verify(&member.statement.key).is_ok())
                {
                    continue;
                }
                let proof_key = key("verifier-redemption-proof", &authorization.release)?;
                if let Some(proof) = record
                    .changes
                    .iter()
                    .find(|change| change.key == proof_key)
                    .and_then(|change| change.after.as_deref())
                {
                    if let Ok(receipts) =
                        crate::persistence::decode::<Vec<Signed<VerifierRedemptionReceipt>>>(proof)
                    {
                        verify_redemption_quorum(old, authorization, &receipts)?;
                    } else {
                        let signatures =
                            crate::persistence::decode::<Vec<Signed<CommitAuthorization>>>(proof)?;
                        verify_commit_quorum(old, authorization, &signatures)?;
                    }
                    return Ok(true);
                }
            }
        }
    }
    Ok(false)
}

impl<P: JournalApplier, J: JournalStore, K: KeyStore + 'static> Authority<P, J, K> {
    async fn handover_state(&self, state: &VerifierState) -> Result<VerifierHandoverState> {
        let mut cells = Vec::new();
        let count: u64 = self
            .db
            .read(key("verifier-cell-count", &())?)
            .await?
            .unwrap_or(0);
        for index in 0..count {
            let cell: CellId = self
                .db
                .read(key("verifier-cell-index", &index)?)
                .await?
                .ok_or_else(missing)?;
            let cell: VerifierCellState = self
                .db
                .read(key("verifier-cell", &cell)?)
                .await?
                .ok_or_else(missing)?;
            cells.push(VerifierCellHead {
                lease: cell.lease.statement,
                head: cell.head,
            });
        }
        let mut releases = Vec::new();
        let count: u64 = self
            .db
            .read(key("verifier-release-count", &())?)
            .await?
            .unwrap_or(0);
        for index in 0..count {
            let release: LogicalReleaseId = self
                .db
                .read(key("verifier-release-index", &index)?)
                .await?
                .ok_or_else(missing)?;
            releases.push(
                match self
                    .db
                    .read::<Signed<CommitReceipt>>(key("verifier-release", &release)?)
                    .await?
                {
                    Some(receipt) => VerifierReleaseState::Redeemed(receipt.statement),
                    None => {
                        let authorization: Signed<CommitAuthorization> = self
                            .db
                            .read(key("verifier-authorization", &release)?)
                            .await?
                            .ok_or_else(missing)?;
                        VerifierReleaseState::Expired(authorization.statement)
                    }
                },
            );
        }
        Ok(VerifierHandoverState {
            epoch: state.epoch,
            anchor: state.anchor,
            cells,
            releases,
        })
    }
    pub async fn verifier_handover_state(
        &self,
        query: Signed<OperatorCommand<()>>,
    ) -> Result<VerifierHandoverState> {
        let _guard = self.verifier_guard.lock().await;
        self.db.sync().await?;
        self.verify_operator(&query).await?;
        self.handover_state(&self.verifier_state().await?).await
    }
    async fn check_transition(
        &self,
        current: &VerifierState,
        transition: &VerifierTransition,
    ) -> Result<()> {
        let configuration = transition.successor.clone();
        let old = current.configuration.clone();
        self.compute
            .submit(move || -> Result<()> {
                configuration.validate()?;
                transition_witness_policy(&old, &configuration)?;
                Ok(())
            })?
            .await??;
        if transition.successor.id()? == current.epoch.config
            || self.handover_state(current).await? != transition.state
        {
            return Err(Error::Refused(Outcome::CasConflict));
        }
        let expected: std::collections::BTreeSet<_> = transition
            .state
            .cells
            .iter()
            .map(|cell| cell.lease.device)
            .collect();
        let mut signed = std::collections::BTreeSet::new();
        let digest = transition.state.digest()?;
        if transition.custodians.len() != expected.len() {
            return Err(denied());
        }
        for attestation in &transition.custodians {
            let value =
                attestation.verify(&self.active_device(attestation.statement.device).await?)?;
            if value.epoch != current.epoch
                || value.successor != transition.successor.id()?
                || value.verifier_state != digest
                || !expected.contains(&value.device)
                || !signed.insert(value.device)
            {
                return Err(denied());
            }
        }
        Ok(())
    }
    /// Record a binding vote over the exact operator/custodian-authorized snapshot.
    /// Old operations remain fenced until handover, including across restart.
    pub async fn propose_verifier_transition(
        &self,
        command: Signed<OperatorCommand<VerifierTransition>>,
    ) -> Result<Signed<VerifierTransition>> {
        let _guard = self.verifier_guard.lock().await;
        let mut tx = self.begin_write().await?;
        let transition = self.operator(&command, &mut tx).await?;
        let mut state = self.verifier_state().await?;
        self.check_transition(&state, &transition).await?;
        let vote = self.verifier_sign(transition.clone()).await?;
        state.frozen = Some(FrozenTransition {
            transition,
            vote: vote.clone(),
            approvals: vec![],
            committed: false,
            position: tx.predecessor.position.checked_add(1).ok_or_else(denied)?,
        });
        self.anchor_verifier(state, tx).await?;
        Ok(vote)
    }
    /// Recover a durable vote after a dropped reply.
    pub async fn verifier_transition_vote(
        &self,
        query: Signed<OperatorCommand<()>>,
    ) -> Result<Signed<VerifierTransition>> {
        let _guard = self.verifier_guard.lock().await;
        self.db.sync().await?;
        self.verify_operator(&query).await?;
        let state = self.load_verifier_state().await?;
        if state.halted {
            return Err(Error::Refused(Outcome::Fenced));
        }
        Ok(state.frozen.ok_or_else(missing)?.vote)
    }
    /// Abort an uncommitted vote only for a single-member V. No other member can have observed or
    /// counted that vote, so clearing the local frozen marker cannot create two old regimes.
    /// Multi-member configurations must complete the quorum-approved handover instead.
    pub async fn abort_verifier_transition(
        &self,
        command: Signed<OperatorCommand<VerifierTransition>>,
    ) -> Result<()> {
        let _guard = self.verifier_guard.lock().await;
        let mut tx = self.begin_write().await?;
        let transition = self.operator(&command, &mut tx).await?;
        let mut state = self.load_verifier_state().await?;
        let frozen = state.frozen.as_ref().ok_or_else(missing)?;
        if state.halted
            || state.configuration.members.len() != 1
            || state.configuration.quorum != 1
            || frozen.committed
            || frozen.transition != transition
        {
            return Err(Error::Refused(Outcome::Fenced));
        }
        state.frozen = None;
        self.anchor_verifier(state, tx).await
    }
    /// Durable old-quorum freeze. No old grant, redemption, epoch advance or lease follows it.
    pub async fn begin_verifier_transition(
        &self,
        command: Signed<OperatorCommand<VerifierTransition>>,
        approvals: Vec<Signed<VerifierTransition>>,
    ) -> Result<rtk_store::JournalHead> {
        let _guard = self.verifier_guard.lock().await;
        let mut tx = self.begin_write().await?;
        let transition = self.operator(&command, &mut tx).await?;
        let mut state = self.load_verifier_state().await?;
        let frozen = state.frozen.as_ref().ok_or_else(missing)?;
        if state.halted || frozen.committed || frozen.transition != transition {
            return Err(Error::Refused(Outcome::Fenced));
        }
        let vote = frozen.vote.clone();
        if transition.state.anchor.checked_add(1) != Some(state.anchor) {
            return Err(Error::Refused(Outcome::CasConflict));
        }
        let mut snapshot = state.clone();
        snapshot.anchor = transition.state.anchor;
        self.check_transition(&snapshot, &transition).await?;
        let configuration = state.configuration.clone();
        let proposal = transition.clone();
        let signatures = approvals.clone();
        self.compute
            .submit(move || transition_quorum(&configuration, &proposal, &signatures))?
            .await??;
        let position = tx.predecessor.position.checked_add(1).ok_or_else(denied)?;
        state.frozen = Some(FrozenTransition {
            transition,
            vote,
            committed: true,
            approvals,
            position,
        });
        self.anchor_verifier(state, tx).await?;
        self.db
            .journal
            .read_from(self.db.scope, position, 1)
            .await?
            .first()
            .map(|entry| entry.head())
            .ok_or_else(missing)
    }
    /// Export the exact freeze and its complete suffix to the supplied witnessed head.
    pub async fn anchored_verifier_transition(
        &self,
        query: Signed<OperatorCommand<rtk_kt::WitnessedJournalHead>>,
    ) -> Result<AnchoredVerifierTransition> {
        let _guard = self.verifier_guard.lock().await;
        self.db.sync().await?;
        self.verify_operator(&query).await?;
        let witnessed = query.statement.action;
        let state = self.load_verifier_state().await?;
        let frozen = state.frozen.as_ref().ok_or_else(missing)?;
        if !frozen.committed {
            return Err(Error::Refused(Outcome::Fenced));
        }
        if let Some(imported) = self
            .db
            .read::<AnchoredVerifierTransition>(key("verifier-handover", &state.epoch.config)?)
            .await?
        {
            return if imported.witnessed == witnessed {
                Ok(imported)
            } else {
                Err(denied())
            };
        }
        let entry = self
            .db
            .journal
            .read_from(self.db.scope, frozen.position, 1)
            .await?
            .into_iter()
            .next()
            .ok_or_else(missing)?;
        if witnessed.journal_head.scope != self.db.scope
            || witnessed.journal_head.position < entry.position()
        {
            return Err(denied());
        }
        let mut suffix = Vec::new();
        let mut cursor = entry.position().checked_add(1).ok_or_else(denied)?;
        while cursor <= witnessed.journal_head.position {
            let page = self
                .db
                .journal
                .read_from(self.db.scope, cursor, 128)
                .await?;
            let before = cursor;
            for entry in page
                .into_iter()
                .take_while(|entry| entry.position() <= witnessed.journal_head.position)
            {
                cursor = entry.position().checked_add(1).ok_or_else(denied)?;
                suffix.push(entry);
            }
            if cursor == before {
                return Err(missing());
            }
        }
        Ok(AnchoredVerifierTransition {
            transition: frozen.transition.clone(),
            approvals: frozen.approvals.clone(),
            entry,
            suffix,
            witnessed,
        })
    }
    async fn check_frozen_handover(&self, state: &VerifierState) -> Result<()> {
        let frozen = state.frozen.as_ref().ok_or_else(missing)?;
        let mut local = self.handover_state(state).await?;
        // Freeze/import advances the rollback counter beyond the signed snapshot.
        // All authority-bearing state must still match that snapshot exactly.
        local.anchor = frozen.transition.state.anchor;
        if !frozen.committed || local != frozen.transition.state {
            return Err(Error::Refused(Outcome::CasConflict));
        }
        Ok(())
    }
    /// Initialize a fresh successor member from the complete witnessed handover. The
    /// operator pins the old membership, as in initial configuration. This imports only
    /// verifier state; current device authentication remains the authority's responsibility.
    /// The member stays frozen until accept/adopt verifies the successor quorum.
    pub async fn import_verifier_handover(
        &self,
        command: Signed<OperatorCommand<VerifierConfiguration>>,
        evidence: AnchoredVerifierTransition,
        handover: VerifierHandoverState,
    ) -> Result<()> {
        let _guard = self.verifier_guard.lock().await;
        let mut tx = self.begin_write().await?;
        let configuration = self.operator(&command, &mut tx).await?;
        if self.db.raw(key("verifier-state", &())?).await?.is_some()
            || self.verifier_store()?.state_counter() != 0
            || evidence.entry.scope() != self.db.scope
            || handover != evidence.transition.state
        {
            return Err(denied());
        }
        let old = configuration.clone();
        let now = self.clock.now();
        let (evidence, conflict) = self
            .compute
            .submit(move || -> Result<_> {
                let conflict = verify_transition_anchor(&old, &evidence, now)?;
                Ok((evidence, conflict))
            })?
            .await??;
        let vote = self.verifier_sign(evidence.transition.clone()).await?;
        if !evidence
            .transition
            .successor
            .members
            .iter()
            .any(|m| vote.verify(&m.statement.key).is_ok())
        {
            return Err(denied());
        }
        let state = VerifierState {
            configuration,
            epoch: handover.epoch,
            // anchor_verifier advances once more to the witnessed freeze's anchor, so
            // independently imported members can later agree on another handover.
            anchor: handover.anchor.checked_add(1).ok_or_else(denied)?,
            last_time: now,
            frozen: Some(FrozenTransition {
                vote,
                committed: true,
                transition: evidence.transition.clone(),
                approvals: evidence.approvals.clone(),
                position: evidence.entry.position(),
            }),
            halted: conflict,
        };
        tx.changes.push(
            self.db
                .change(key("verifier-handover", &state.epoch.config)?, &evidence)
                .await?,
        );
        if conflict {
            tx.changes.push(
                self.db
                    .change(
                        key("verifier-equivocation", &state.epoch.config)?,
                        &evidence,
                    )
                    .await?,
            );
            self.anchor_verifier(state, tx).await?;
            return Err(Error::Refused(Outcome::Fenced));
        }
        let mut seen = std::collections::BTreeSet::new();
        for (index, cell) in handover.cells.iter().enumerate() {
            if !seen.insert(cell.lease.cell.0) {
                return Err(denied());
            }
            // These signatures attest the local imported copies. Their old epochs remain
            // unusable after adoption; the witnessed digest authenticates their history.
            let imported = VerifierCellState {
                lease: self.verifier_sign(cell.lease.clone()).await?,
                head: cell.head,
            };
            tx.changes.push(
                self.db
                    .change(
                        key("verifier-cell-index", &(index as u64))?,
                        &cell.lease.cell,
                    )
                    .await?,
            );
            tx.changes.push(
                self.db
                    .change(key("verifier-cell", &cell.lease.cell)?, &imported)
                    .await?,
            );
        }
        tx.changes.push(
            self.db
                .change(
                    key("verifier-cell-count", &())?,
                    &(handover.cells.len() as u64),
                )
                .await?,
        );
        seen.clear();
        for (index, release) in handover.releases.iter().enumerate() {
            let authorization = match release {
                VerifierReleaseState::Expired(authorization) => authorization,
                VerifierReleaseState::Redeemed(receipt) => &receipt.authorization,
            };
            if !seen.insert(authorization.release.0) {
                return Err(denied());
            }
            tx.changes.push(
                self.db
                    .change(
                        key("verifier-release-index", &(index as u64))?,
                        &authorization.release,
                    )
                    .await?,
            );
            let signed = self.verifier_sign(authorization.clone()).await?;
            tx.changes.push(
                self.db
                    .change(
                        key("verifier-authorization", &authorization.release)?,
                        &signed,
                    )
                    .await?,
            );
            if let VerifierReleaseState::Redeemed(receipt) = release {
                let signed = self.verifier_sign(receipt.clone()).await?;
                tx.changes.push(
                    self.db
                        .change(key("verifier-release", &authorization.release)?, &signed)
                        .await?,
                );
            }
        }
        tx.changes.push(
            self.db
                .change(
                    key("verifier-release-count", &())?,
                    &(handover.releases.len() as u64),
                )
                .await?,
        );
        self.anchor_verifier(state, tx).await
    }
    /// A successor member verifies the independent anchor before countersigning the digest.
    pub async fn accept_verifier_transition(
        &self,
        evidence: AnchoredVerifierTransition,
    ) -> Result<Signed<VerifierTransition>> {
        let _guard = self.verifier_guard.lock().await;
        let mut tx = self.begin_write().await?;
        let mut state = self.load_verifier_state().await?;
        let frozen = state.frozen.as_ref().ok_or_else(missing)?;
        if state.halted
            || !frozen.committed
            || evidence.entry.scope() != self.db.scope
            || frozen.transition != evidence.transition
        {
            return Err(Error::Refused(Outcome::Fenced));
        }
        self.check_frozen_handover(&state).await?;
        let configuration = state.configuration.clone();
        let now = self.clock.now();
        let (evidence, conflict) = self
            .compute
            .submit(move || -> Result<_> {
                let conflict = verify_transition_anchor(&configuration, &evidence, now)?;
                Ok((evidence, conflict))
            })?
            .await??;
        if conflict {
            state.halted = true;
            tx.changes.push(
                self.db
                    .change(
                        key("verifier-equivocation", &state.epoch.config)?,
                        &evidence,
                    )
                    .await?,
            );
            self.anchor_verifier(state, tx).await?;
            return Err(Error::Refused(Outcome::Fenced));
        }
        let vote = self.verifier_sign(evidence.transition).await?;
        if !vote
            .statement
            .successor
            .members
            .iter()
            .any(|member| vote.verify(&member.statement.key).is_ok())
        {
            return Err(denied());
        }
        Ok(vote)
    }
    /// New members countersign the same witnessed digest before the new epoch can serve.
    pub async fn adopt_verifier_transition(
        &self,
        evidence: AnchoredVerifierTransition,
        acceptances: Vec<Signed<VerifierTransition>>,
    ) -> Result<Signed<EpochBeacon>> {
        let _guard = self.verifier_guard.lock().await;
        let mut tx = self.begin_write().await?;
        let mut state = self.load_verifier_state().await?;
        if state.halted || evidence.entry.scope() != self.db.scope {
            return Err(Error::Refused(Outcome::Fenced));
        }
        let frozen = state.frozen.as_ref().ok_or_else(missing)?;
        if frozen.transition != evidence.transition || frozen.position != evidence.entry.position()
        {
            return Err(denied());
        }
        self.check_frozen_handover(&state).await?;
        let configuration = state.configuration.clone();
        let now = self.clock.now();
        let (evidence, conflict) = self
            .compute
            .submit(move || -> Result<_> {
                let conflict = verify_transition_anchor(&configuration, &evidence, now)?;
                Ok((evidence, conflict))
            })?
            .await??;
        if conflict {
            state.halted = true;
            tx.changes.push(
                self.db
                    .change(
                        key("verifier-equivocation", &state.epoch.config)?,
                        &evidence,
                    )
                    .await?,
            );
            self.anchor_verifier(state, tx).await?;
            return Err(Error::Refused(Outcome::Fenced));
        }
        let proposal = evidence.transition.clone();
        self.compute
            .submit(move || transition_quorum(&proposal.successor, &proposal, &acceptances))?
            .await??;
        tx.changes.push(
            self.db
                .change(
                    key("verifier-previous-config", &state.epoch.config)?,
                    &state.configuration,
                )
                .await?,
        );
        tx.changes.push(
            self.db
                .change(key("verifier-handover", &state.epoch.config)?, &evidence)
                .await?,
        );
        state.configuration = evidence.transition.successor;
        state.epoch = VerifierEpoch {
            config: state.configuration.id()?,
            counter: 0,
        };
        state.frozen = None;
        let beacon = self
            .verifier_sign(EpochBeacon {
                epoch: state.epoch,
                time: state.configuration.trusted_clock.then(|| self.clock.now()),
                bootstrap: state.configuration.bootstrap,
            })
            .await?;
        if !state
            .configuration
            .members
            .iter()
            .any(|member| beacon.verify(&member.statement.key).is_ok())
        {
            return Err(denied());
        }
        self.anchor_verifier(state, tx).await?;
        Ok(beacon)
    }
    /// Two witnessed freezes, or a witnessed old-regime commit after a freeze, halt this V.
    pub async fn observe_verifier_equivocation(
        &self,
        first: AnchoredVerifierTransition,
        second: AnchoredVerifierTransition,
    ) -> Result<()> {
        let _guard = self.verifier_guard.lock().await;
        let mut tx = self.begin_write().await?;
        let mut state = self.load_verifier_state().await?;
        let old_id = first.transition.state.epoch.config;
        if first.entry.scope() != self.db.scope
            || second.entry.scope() != self.db.scope
            || second.transition.state.epoch.config != old_id
        {
            return Err(denied());
        }
        let old = if state.configuration.id()? == old_id {
            state.configuration.clone()
        } else {
            self.db
                .read(key("verifier-previous-config", &old_id)?)
                .await?
                .ok_or_else(missing)?
        };
        let now = self.clock.now();
        let (first, second, first_conflict, second_conflict) = self
            .compute
            .submit(move || -> Result<_> {
                let first_conflict = verify_transition_anchor(&old, &first, now)?;
                let second_conflict = verify_transition_anchor(&old, &second, now)?;
                Ok((first, second, first_conflict, second_conflict))
            })?
            .await??;
        if first.transition == second.transition && !first_conflict && !second_conflict {
            return Err(denied());
        }
        state.halted = true;
        tx.changes.push(
            self.db
                .change(key("verifier-equivocation", &old_id)?, &(first, second))
                .await?,
        );
        self.anchor_verifier(state, tx).await
    }
}
