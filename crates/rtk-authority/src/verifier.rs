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
#[derive(Clone, Serialize, Deserialize)]
struct VerifierState {
    configuration: VerifierConfiguration,
    epoch: VerifierEpoch,
    anchor: u64,
    last_time: Timestamp,
}
#[derive(Clone, Serialize, Deserialize)]
struct Cell {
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

impl<P: JournalApplier, J: JournalStore, K: KeyStore + 'static> Authority<P, J, K> {
    async fn verifier_sign<T: Statement + Send + 'static>(
        &self,
        statement: T,
    ) -> Result<Signed<T>> {
        let keys = self.keys.clone();
        self.compute
            .submit(move || {
                let signer = keys.signing_key(VERIFIER_KEY)?.ok_or_else(missing)?;
                Ok(Signed::sign(statement, &signer)?)
            })?
            .await?
    }
    async fn verifier_state(&self) -> Result<VerifierState> {
        let state: VerifierState = self
            .db
            .read(key("verifier-state", &())?)
            .await?
            .ok_or_else(missing)?;
        if self.keys.state_counter() > state.anchor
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
        let keys = self.keys.clone();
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
        let mut tx = self.db.begin().await?;
        let configuration = self.operator(&command, &mut tx).await?;
        configuration.validate()?;
        if self.db.raw(key("verifier-state", &())?).await?.is_some()
            || self.keys.state_counter() != 0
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
        let mut tx = self.db.begin().await?;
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
        let mut tx = self.db.begin().await?;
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
        let old: Option<Cell> = self.db.read(ck).await?;
        let token = old
            .as_ref()
            .map_or(Generation(0), |c| c.lease.statement.token);
        if token != request.expected_token {
            return Err(Error::Refused(Outcome::CasConflict));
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
                    &Cell {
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
    ) -> Result<Cell> {
        let a = &request.statement.authorization;
        request.verify(&self.active_device(a.device).await?)?;
        let cell: Cell = self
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
        let mut tx = self.db.begin().await?;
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
        let mut tx = self.db.begin().await?;
        let state = self.verifier_state().await?;
        let a = &request.statement.authorization;
        request.verify(&self.active_device(a.device).await?)?;
        verify_commit_quorum(&state.configuration, a, &quorum)?;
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
        self.anchor_verifier(state, tx).await?;
        Ok(receipt)
    }
}
