//! Cells (§7.11 T-CELL, CI-1′, CI-2, CI-4′, CI-5).
//!
//! An **E cell** runs an unchanged tool or the agent under the sandbox launcher, holding only
//! placeholders; the launcher registers its passport key here and the custodian attests it. An
//! **L cell** runs code that needs the value locally: one run, no network device, no persistent
//! writes, one channel to the custodian (the value in, a declassification symbol out), destroyed
//! at the end of its run budget and never reused across lineage sets.
//!
//! T-CELL needs a hardware-virtualized cell. The `cell-hypervisor` feature builds one on Linux
//! KVM hosts (`crate::hypervisor`); a host that cannot construct it, or a build without it,
//! reports T-CELL unavailable and every veiled use is refused with `capability-absent`. The
//! `cell-test-backend` feature adds an in-process stand-in that enforces the same channel
//! contract for tests; it is not T-CELL and rtkd never enables it.
//!
//! Every value-dependent observation leaves through `Custodian::charged_release`: reserve the
//! full worst-case charge against every lineage in Λ, persist the reservation and the delivery
//! barrier, compute, commit the debit and the fixed-length observable under a one-shot V
//! authorization, persist, and only then emit it at its scheduled bucket boundary.
use crate::custodian::Custodian;
use crate::error::{Error, Result};
use crate::state::{CellAttestationRecord, CellKind, CellRecord, OpenRelease};
use crate::value::SecretValue;
use rtk_crypto::VerifyingKey;
use rtk_env::log::{Step, note};
use rtk_secrets::ledger::Charge;
use rtk_secrets::machine::AdmittedUse;
use rtk_secrets::release::{Admission, Channel, ChargeSource};
use rtk_secrets::{CellId, CustodianId, ReleaseId, SliceId};
use rtk_types::{LineageId, Outcome, PrincipalId, Timestamp};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::time::Instant;

/// A veiled program the test backend runs: the value and its argument list in, one symbol of
/// the declared alphabet out. It is given nothing else.
#[cfg(feature = "cell-test-backend")]
pub type VeiledProgram = Arc<dyn Fn(&[u8], &[String]) -> u64 + Send + Sync>;

/// Where a veiled program finds the value (§7.11 veiled uses): an environment variable, a file
/// or its standard input.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum Placement {
    /// In this environment variable.
    Env(String),
    /// In the file at this absolute path.
    File(String),
    /// On its standard input.
    Stdin,
}

impl Placement {
    /// Where the clause's form puts the value; `None` for a veiled form that names no place.
    pub(crate) fn of(form: &rtk_secrets::policy::UseForm) -> Option<Self> {
        use rtk_secrets::policy::{ContainedForm, UseForm};
        match form {
            UseForm::VeiledAt {
                form: ContainedForm::Env,
                position,
            } => Some(Self::Env(position.clone())),
            UseForm::VeiledAt {
                form: ContainedForm::File,
                position,
            } => Some(Self::File(position.clone())),
            UseForm::VeiledAt {
                form: ContainedForm::Stdin,
                ..
            }
            | UseForm::Veiled {
                form: ContainedForm::Stdin,
            } => Some(Self::Stdin),
            _ => None,
        }
    }
}

/// The veiled-use cell backend.
#[derive(Clone, Default)]
pub enum CellBackend {
    /// No hypervisor backend this host can construct.
    #[default]
    Unavailable,
    /// T-CELL was not constructed here, for the reason given: a host without what it needs,
    /// or a cell init that no release channel or conformance record accepted.
    Unconstructed(String),
    /// T-CELL: a fresh KVM virtual machine per run.
    #[cfg(all(feature = "cell-hypervisor", target_os = "linux"))]
    Hypervisor(Arc<crate::hypervisor::Hypervisor>),
    /// The in-process test stand-in, with programs by executable digest.
    #[cfg(feature = "cell-test-backend")]
    Test(Arc<BTreeMap<[u8; 32], VeiledProgram>>),
    /// Exercise the real start and run deadlines with simulated guest delays.
    #[cfg(feature = "cell-test-backend")]
    TimedTest {
        /// Delay before readiness.
        start: Duration,
        /// Delay before the program answers.
        run: Duration,
        /// Answer if the program finishes.
        symbol: u64,
    },
}

/// Whether veiled use is available, as the custodian reports it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TCellStatus {
    /// T-CELL is unavailable: veiled uses are refused with `capability-absent`.
    Unavailable {
        /// Why, in words.
        reason: String,
    },
    /// The in-process test stand-in (not T-CELL).
    TestBackend,
    /// T-CELL is constructed, as described.
    Hypervisor {
        /// The construction, in words.
        construction: String,
    },
}

impl CellBackend {
    /// What this host offers for veiled use.
    pub fn status(&self) -> TCellStatus {
        match self {
            Self::Unavailable => TCellStatus::Unavailable {
                reason: "T-CELL unavailable: no supported hypervisor backend on this host; veiled use is refused".to_owned(),
            },
            Self::Unconstructed(reason) => TCellStatus::Unavailable {
                reason: format!("T-CELL unavailable: {reason}; veiled use is refused"),
            },
            #[cfg(feature = "cell-test-backend")]
            Self::Test(_) | Self::TimedTest { .. } => TCellStatus::TestBackend,
            #[cfg(all(feature = "cell-hypervisor", target_os = "linux"))]
            Self::Hypervisor(hypervisor) => TCellStatus::Hypervisor {
                construction: hypervisor.construction(),
            },
        }
    }

    /// The KVM backend this host can construct, or `Unavailable` with the reason logged.
    /// `init` is the `rtk-cell-init` binary; `programs` holds the veiled programs by digest.
    #[cfg(all(feature = "cell-hypervisor", target_os = "linux"))]
    pub fn hypervisor(init: &std::path::Path, programs: &std::path::Path) -> Self {
        Self::detect(init, programs, None)
    }

    /// As [`CellBackend::hypervisor`], for a cell init whose bytes must hash to `digest`, the
    /// one the release channel or the conformance record names; any other init constructs no T-CELL.
    #[cfg(all(feature = "cell-hypervisor", target_os = "linux"))]
    pub fn hypervisor_signed(
        init: &std::path::Path,
        programs: &std::path::Path,
        digest: [u8; 32],
    ) -> Self {
        Self::detect(init, programs, Some(digest))
    }

    #[cfg(all(feature = "cell-hypervisor", target_os = "linux"))]
    fn detect(
        init: &std::path::Path,
        programs: &std::path::Path,
        digest: Option<[u8; 32]>,
    ) -> Self {
        match crate::hypervisor::Hypervisor::detect(init, programs, digest) {
            Ok(hypervisor) => Self::Hypervisor(Arc::new(hypervisor)),
            Err(reason) => {
                note!(
                    Info,
                    Step::CellPrepare,
                    "T-CELL unavailable; veiled uses are refused"
                );
                Self::Unconstructed(reason.to_owned())
            }
        }
    }

    /// The CPUs L cells run on, every hardware thread of their physical core, none of which an
    /// E cell may run on (§7.11 T-CELL); none without T-CELL.
    pub fn cores(&self) -> Vec<usize> {
        match self {
            #[cfg(all(feature = "cell-hypervisor", target_os = "linux"))]
            Self::Hypervisor(hypervisor) => hypervisor.core().to_vec(),
            _ => Vec::new(),
        }
    }

    pub(crate) fn veiled_available(&self) -> bool {
        !matches!(self, Self::Unavailable | Self::Unconstructed(_))
    }

    /// Start only trusted init. A failure here precedes any delivery or observation.
    pub(crate) async fn start(
        &self,
        digest: &[u8; 32],
        core: &VeiledCore,
        deadline: Instant,
    ) -> Option<(ReadyCell, CorePermit)> {
        let before_delivery =
            |action: fn()| rtk_env::log::Context::cell_preparation().enter(action);
        let start = async {
            let permit = Arc::new(core.exclusive.clone().lock_owned().await);
            if Instant::now() >= deadline {
                before_delivery(|| {
                    note!(
                        Warn,
                        Step::CellPrepare,
                        "the veiled core was busy until the startup deadline"
                    )
                });
                return None;
            }
            Some(self.boot(digest, &permit).await.map(|cell| (cell, permit)))
        };
        match tokio::time::timeout_at(deadline, start).await {
            Ok(Some(Ok(started))) => Some(started),
            Ok(None) => None,
            Ok(Some(Err(_))) => {
                before_delivery(|| note!(Warn, Step::CellPrepare, "veiled cell unavailable"));
                None
            }
            Err(_) => {
                before_delivery(|| note!(Warn, Step::CellPrepare, "veiled cell startup timed out"));
                None
            }
        }
    }

    async fn boot(
        &self,
        _digest: &[u8; 32],
        _permit: &CorePermit,
    ) -> std::result::Result<ReadyCell, &'static str> {
        match self {
            Self::Unavailable | Self::Unconstructed(_) => Err("no cell backend"),
            #[cfg(all(feature = "cell-hypervisor", target_os = "linux"))]
            Self::Hypervisor(vm) => {
                let guest = vm.clone().start(*_digest, _permit).await?;
                Ok(ReadyCell::new(
                    RUN_BUDGET_MS,
                    Machine::Guest(Box::new(guest)),
                ))
            }
            #[cfg(feature = "cell-test-backend")]
            Self::Test(programs) => {
                let program = programs.get(_digest).ok_or("no program")?;
                Ok(ReadyCell::new(
                    VEILED_RUN_BUDGET_MS,
                    Machine::Test(program.clone()),
                ))
            }
            #[cfg(feature = "cell-test-backend")]
            Self::TimedTest { start, run, symbol } => {
                tokio::time::sleep(*start).await;
                Ok(ReadyCell::new(RUN_BUDGET_MS, Machine::Timed(*run, *symbol)))
            }
        }
    }
}

/// One physical core per custodian. Bound the line before even waiting on the
/// caller's own release channel, leaving connections for other operations.
pub(crate) struct VeiledCore {
    pub places: tokio::sync::Semaphore,
    exclusive: Arc<tokio::sync::Mutex<()>>,
}

impl Default for VeiledCore {
    fn default() -> Self {
        Self {
            places: tokio::sync::Semaphore::new(1 + 2),
            exclusive: Default::default(),
        }
    }
}

pub(crate) type CorePermit = Arc<tokio::sync::OwnedMutexGuard<()>>;

/// The in-process stand-in's short run budget.
pub const VEILED_RUN_BUDGET_MS: u64 = 300;
pub(crate) const START_BUDGET: Duration = Duration::from_secs(40);
pub(crate) const RUN_BUDGET_MS: u64 = 15_000;
/// Caller allowance for one veiled use, including five seconds for the surrounding work.
pub const VEILED_USE_WAIT: Duration = START_BUDGET
    .saturating_add(Duration::from_millis(RUN_BUDGET_MS))
    .saturating_add(Duration::from_secs(5));

enum Machine {
    #[cfg(all(feature = "cell-hypervisor", target_os = "linux"))]
    Guest(Box<crate::hypervisor::Guest>),
    #[cfg(feature = "cell-test-backend")]
    Test(VeiledProgram),
    #[cfg(feature = "cell-test-backend")]
    Timed(Duration, u64),
}

/// One decision from the gate, requested only after this use's guest is ready.
pub type GateReply =
    tokio::sync::oneshot::Sender<std::result::Result<crate::protocol::GateFacts, Outcome>>;

pub(crate) struct ReadyCell {
    machine: Machine,
    deadline: Instant,
    pub(crate) budget_ms: u64,
}

impl ReadyCell {
    pub(crate) async fn refresh(
        &self,
        gate: tokio::sync::oneshot::Sender<GateReply>,
    ) -> std::result::Result<crate::protocol::GateFacts, Outcome> {
        let (reply, receive) = tokio::sync::oneshot::channel();
        gate.send(reply).map_err(|_| Outcome::TargetUnavailable)?;
        let decision = tokio::time::timeout_at(self.deadline, receive)
            .await
            .map_err(|_| Outcome::TimedOut)?
            .map_err(|_| Outcome::TargetUnavailable)?;
        if Instant::now() >= self.deadline {
            return Err(Outcome::TimedOut);
        }
        decision
    }

    #[cfg(any(
        feature = "cell-test-backend",
        all(feature = "cell-hypervisor", target_os = "linux")
    ))]
    fn new(budget_ms: u64, machine: Machine) -> Self {
        Self {
            machine,
            deadline: Instant::now() + Duration::from_millis(budget_ms),
            budget_ms,
        }
    }

    /// Commit at the same boundary for a quick answer, bad output, crash or timeout.
    pub(crate) async fn run(
        self,
        value: &SecretValue,
        placement: Option<Placement>,
        args: &[String],
        symbols: u64,
    ) -> u64 {
        let deadline = self.deadline;
        let slot = tokio::time::sleep_until(deadline);
        tokio::pin!(slot);
        let symbol = tokio::select! {
            biased;
            () = &mut slot => return 1,
            answer = self.execute(value, placement, args, symbols) => answer,
        };
        slot.await;
        if (2..symbols).contains(&symbol) {
            symbol
        } else {
            1
        }
    }

    async fn execute(
        self,
        _value: &SecretValue,
        _placement: Option<Placement>,
        _args: &[String],
        _symbols: u64,
    ) -> u64 {
        match self.machine {
            #[cfg(all(feature = "cell-hypervisor", target_os = "linux"))]
            Machine::Guest(guest) => match _placement {
                Some(placement) => guest
                    .run(_value, placement, _args, _symbols)
                    .await
                    .unwrap_or(1),
                None => 1,
            },
            #[cfg(feature = "cell-test-backend")]
            Machine::Test(program) => program(_value.expose(), _args),
            #[cfg(feature = "cell-test-backend")]
            Machine::Timed(delay, symbol) => {
                tokio::time::sleep(delay).await;
                symbol
            }
        }
    }
}

impl Custodian {
    /// Register an E cell the launcher started, or an L cell, and attest its passport key.
    pub async fn register_cell(
        &self,
        kind: CellKind,
        principal: PrincipalId,
        key: VerifyingKey,
        valid_until: Timestamp,
        need_bits: u32,
    ) -> Result<(CellId, Vec<u8>)> {
        self.register_cell_inner(kind, principal, key, valid_until, need_bits, false)
            .await
    }

    /// Driver-only registration after its platform classifier has observed a live SC-2/X2
    /// launch. This method is not exposed on the ordinary use socket.
    pub async fn register_isolated_execution(
        &self,
        principal: PrincipalId,
        key: VerifyingKey,
        valid_until: Timestamp,
        need_bits: u32,
    ) -> Result<(CellId, Vec<u8>)> {
        self.register_cell_inner(
            CellKind::Execution,
            principal,
            key,
            valid_until,
            need_bits,
            true,
        )
        .await
    }

    async fn register_cell_inner(
        &self,
        kind: CellKind,
        principal: PrincipalId,
        key: VerifyingKey,
        valid_until: Timestamp,
        need_bits: u32,
        isolated: bool,
    ) -> Result<(CellId, Vec<u8>)> {
        let now = self.now();
        if valid_until <= now {
            return Err(Error::malformed("cell attestation already lapsed"));
        }
        let need = Charge::bits(need_bits)?;
        let cell = CellId(self.random());
        let attestation = rtk_codec::to_vec(&CellAttestationRecord {
            cell,
            kind,
            principal,
            key,
            valid_until,
            custodian: self.inner.keys.custodian_key(),
        })?;
        let bytes = attestation.clone();
        self.transact(|txn, _| {
            txn.releases_mut().create_cell(cell, need, 1)?;
            txn.put_cell(
                cell,
                CellRecord {
                    kind,
                    principal,
                    key,
                    attestation: bytes.clone(),
                    valid_until,
                    fence: 1,
                    destroyed: false,
                    isolated,
                },
            );
            Ok(())
        })
        .await?;
        Ok((cell, attestation))
    }

    /// Destroy a cell at the end of its run budget; Λ clears only here (CI-2).
    pub async fn destroy_cell(&self, cell: CellId) -> Result<()> {
        self.transact(|txn, _| {
            let fence = txn
                .cell(&cell)
                .ok_or_else(|| Error::new(Outcome::NotFound, "unknown cell"))?
                .fence;
            txn.releases_mut().destroy(cell, fence)?;
            if let Some(record) = txn.cell_mut(&cell) {
                record.destroyed = true;
            }
            Ok(())
        })
        .await
    }

    /// A veiled use: a fresh L cell for exactly this run, the value delivered into it as Λ's
    /// only lineage, one charged C1 symbol out, and the cell destroyed (CI-2).
    pub(crate) async fn veiled_run<F>(
        &self,
        record: &crate::state::HandleRecord,
        admitted: &AdmittedUse,
        channel: Channel,
        compute: F,
    ) -> Result<[u8; 16]>
    where
        F: std::future::Future<Output = u64>,
    {
        let cell = CellId(self.random());
        let lineage = record.lineage;
        let owner = self.inner.keys.statement_key();
        let me = self.inner.keys.ledger_owner();
        self.transact(|txn, _| {
            // Its only release is the admitted one, already reserved: no further need.
            txn.releases_mut().create_cell(cell, Charge::bits(0)?, 1)?;
            let (releases, ledgers) = txn.releases_and_ledgers();
            let sources = charge_sources(releases, cell, lineage, me)?;
            releases.deliver(
                cell,
                1,
                lineage,
                rtk_secrets::release::Provenance::Veiled,
                ledgers,
                &sources,
            )?;
            txn.put_cell(
                cell,
                CellRecord {
                    kind: CellKind::Veiled,
                    principal: record.bundle.policy.creator,
                    key: owner,
                    attestation: Vec::new(),
                    valid_until: channel.first_at,
                    fence: 1,
                    destroyed: false,
                    isolated: false,
                },
            );
            Ok(())
        })
        .await?;
        let observable = self
            .charged_release(cell, admitted, channel, lineage, compute)
            .await;
        self.destroy_cell(cell).await?;
        observable
    }

    /// One CI-4′ charged release for an admitted charged use. `compute` runs only if every
    /// lineage in Λ can bear the full charge; otherwise the constant `sealed` symbol (0) is
    /// committed and emitted. Returns the fixed-length observable, emitted at its slot.
    pub(crate) async fn charged_release<F>(
        &self,
        cell: CellId,
        admitted: &AdmittedUse,
        channel: Channel,
        lineage: LineageId,
        compute: F,
    ) -> Result<[u8; 16]>
    where
        F: std::future::Future<Output = u64>,
    {
        let release = admitted.release();
        let handle = admitted.handle();
        let me = self.inner.keys.ledger_owner();
        let (admission, fence) = self
            .transact(|txn, _| {
                let fence = txn
                    .cell(&cell)
                    .ok_or_else(|| Error::new(Outcome::NotFound, "unknown cell"))?
                    .fence;
                let (releases, ledgers) = txn.releases_and_ledgers();
                // The full charge is reserved against every lineage in the cell's label Λ and
                // the use's own lineage, each from this custodian's slice.
                let sources = charge_sources(releases, cell, lineage, me)?;
                let admission = releases.reserve_use(
                    cell,
                    fence,
                    admitted,
                    channel.clone(),
                    &sources,
                    ledgers,
                )?;
                txn.put_open_release(
                    release,
                    OpenRelease {
                        cell,
                        fence,
                        handle,
                        channel: channel.clone(),
                    },
                );
                Ok((admission, fence))
            })
            .await?;
        let result = async {
            rtk_env::failpoint!("custodian.release.after_reserve")?;
            let (symbol, waited) = match admission {
                Admission::Compute | Admission::Adopt => (
                    compute.await,
                    admitted.class() == rtk_types::UseClass::Veiled,
                ),
                Admission::Sealed => (0, false),
            };
            self.commit_release(release, fence, symbol).await?;
            rtk_env::failpoint!("custodian.release.after_commit")?;
            // A live veiled run waited on its monotonic deadline before committing.
            // Sealed slots and recovery still use the persisted schedule.
            if waited {
                self.emit_stored(release, fence, channel.emits_at(0)?).await
            } else {
                self.emit_release(release, fence, &channel).await
            }
        }
        .await;
        if result.is_err() {
            // Resolve only this call's reservation, never another live member's.
            // An uncommitted observation becomes sealed with its charge retained.
            self.settle_release(release, fence, &channel).await?;
        }
        result
    }

    async fn settle_release(
        &self,
        release: ReleaseId,
        fence: u64,
        channel: &Channel,
    ) -> Result<()> {
        let committed = self
            .read(|state, _| Ok(state.releases.stored(release).is_some()))
            .await?;
        if !committed {
            self.commit_release(release, fence, 0).await?;
        }
        // A cell may be destroyed after the committed debit clears its barrier but before the
        // scheduled bytes are emitted. Keep the charge and retire the open record even when
        // its stored bytes can no longer be delivered.
        let _ = self.emit_release(release, fence, channel).await;
        self.transact(|txn, _| {
            txn.remove_open_release(release);
            Ok(())
        })
        .await
    }

    /// Commit the debit and the observable for `release` in one anchored write.
    pub(crate) async fn commit_release(
        &self,
        release: ReleaseId,
        fence: u64,
        symbol: u64,
    ) -> Result<()> {
        self.transact_v(
            |state, _| {
                Ok(vec![(
                    state.releases.commit_command(release, symbol, 0)?,
                    Some(release),
                )])
            },
            |txn, durable, grants| {
                let mut verifier = txn
                    .verifier
                    .take()
                    .unwrap_or_else(|| durable.verifier.clone());
                let (authorization, proof) = crate::verifier::next_grant(grants)?;
                let (releases, ledgers) = txn.releases_and_ledgers();
                releases.commit(
                    release,
                    fence,
                    symbol,
                    0,
                    ledgers,
                    &mut verifier,
                    &authorization,
                    Some(&proof),
                )?;
                txn.verifier = Some(verifier);
                Ok(())
            },
        )
        .await
    }

    /// Wait for the scheduled bucket boundary, then hand out exactly the stored bytes.
    pub(crate) async fn emit_release(
        &self,
        release: ReleaseId,
        fence: u64,
        channel: &Channel,
    ) -> Result<[u8; 16]> {
        let at = channel.emits_at(0)?;
        let now = self.now();
        if at > now {
            tokio::time::sleep(std::time::Duration::from_millis(
                at.saturating_since(now).as_millis(),
            ))
            .await;
        }
        self.emit_stored(release, fence, at).await
    }

    async fn emit_stored(&self, release: ReleaseId, fence: u64, at: Timestamp) -> Result<[u8; 16]> {
        self.transact(|txn, _| {
            let bytes = txn.releases_mut().emit(release, fence, at)?;
            txn.remove_open_release(release);
            Ok(bytes)
        })
        .await
    }

    /// After a restart, settle every release reserved before the crash: commit the constant
    /// `sealed` symbol for one never committed (its reservation stays charged: over-charge,
    /// never under-charge), then emit the stored bytes, so no cell keeps a stale barrier.
    pub(crate) async fn settle_open_releases(&self) -> Result<()> {
        let open: Vec<(ReleaseId, OpenRelease)> = self
            .read(|state, _| {
                Ok(state
                    .open_releases
                    .iter()
                    .map(|(k, v)| (*k, v.clone()))
                    .collect())
            })
            .await?;
        for (release, record) in open {
            self.settle_release(release, record.fence, &record.channel)
                .await?;
        }
        Ok(())
    }
}

/// The release identity of a use: one per passport, stable across retries of that passport.
pub(crate) fn release_id(cell_key: &VerifyingKey, nonce: &[u8; 32]) -> Result<ReleaseId> {
    let digest = rtk_proto::tagged_digest("ratatoskr.secret.release-id", &(cell_key, nonce))?;
    let mut id = [0u8; 16];
    id.copy_from_slice(&digest[..16]);
    Ok(ReleaseId(id))
}

/// This custodian's slice of a lineage's leakage budget.
pub(crate) fn leak_slice(lineage: LineageId, custodian: CustodianId) -> SliceId {
    let digest = rtk_proto::tagged_digest("ratatoskr.secret.leak-slice", &(lineage, custodian))
        .unwrap_or([0; 32]);
    let mut id = [0u8; 16];
    id.copy_from_slice(&digest[..16]);
    SliceId(id)
}

/// The charge sources of a release or delivery into `cell`: this custodian's slice of every
/// lineage in the cell's label Λ and of `lineage`.
pub(crate) fn charge_sources(
    releases: &rtk_secrets::release::ReleaseBook,
    cell: CellId,
    lineage: LineageId,
    me: CustodianId,
) -> Result<BTreeMap<LineageId, ChargeSource>> {
    Ok(releases
        .lineages(cell)?
        .iter()
        .copied()
        .chain([lineage])
        .map(|l| {
            (
                l,
                ChargeSource {
                    slice: leak_slice(l, me),
                    custodian: me,
                },
            )
        })
        .collect())
}

/// A channel of `symbols` values in one bucket, emitted `delay_ms` after `at`.
pub(crate) fn channel(
    class: rtk_secrets::release::ObservationClass,
    symbols: u64,
    at: Timestamp,
    delay_ms: u64,
) -> Result<Channel> {
    let first_at = at
        .checked_add(rtk_types::DurationMs::from_millis(delay_ms))
        .ok_or_else(|| Error::malformed("release time"))?;
    Ok(Channel {
        class,
        symbols,
        buckets: 1,
        first_at,
        bucket_width: rtk_types::DurationMs::from_millis(1),
    })
}

/// The symbol a veiled run released, of the declared alphabet (0 `sealed`, 1 the error symbol). The
/// one timing bucket of its fixed-length observable carries nothing.
pub fn released_symbol(observable: &[u8]) -> Result<u64> {
    observable
        .get(..8)
        .and_then(|symbol| symbol.try_into().ok())
        .map(u64::from_be_bytes)
        .filter(|_| observable.len() == 16)
        .ok_or_else(|| Error::malformed("veiled observable"))
}
