//! Deterministic result ingestion for §21.4 and §23.2. The build driver reads actual artifacts
//! and supplies their bytes; this layer performs no I/O and never accepts evidence statuses as
//! inputs. Collectors, including the independent-review collector, must be authenticated by the
//! release pipeline. An artifact hash binds the exact supplied result, not the truth of a run.
use super::{EvidenceManifest, EvidenceStatus};
use crate::Error;
use rtk_types::{CapabilityId, Outcome, Timestamp};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RunOutcome {
    Passed,
    Failed,
    Skipped,
    /// This platform excludes the exercise. Like a skip, this grants no credit.
    NotApplicable,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum EvidenceKind {
    /// Build/ordinary behavior tests are not real-runtime fault-injection evidence.
    Implementation,
    Rehearsal,
    RuntimeFaultInjectionAndTrace,
    Interoperability {
        implementations: BTreeSet<String>,
        required_implementations: BTreeSet<String>,
    },
    IndependentReview {
        reviewer: String,
        scope: String,
        usability_record: Option<String>,
    },
    OperationalDrill,
}
impl EvidenceKind {
    fn status(&self) -> EvidenceStatus {
        match self {
            Self::Implementation => EvidenceStatus::ImplementedUnproven,
            Self::Rehearsal => EvidenceStatus::Rehearsed,
            Self::RuntimeFaultInjectionAndTrace => EvidenceStatus::ImplementationTested,
            Self::Interoperability { .. } => EvidenceStatus::InteropTested,
            Self::IndependentReview { .. } => EvidenceStatus::Reviewed,
            Self::OperationalDrill => EvidenceStatus::OperationallyTested,
        }
    }
    fn well_formed(&self) -> bool {
        match self {
            Self::IndependentReview {
                reviewer, scope, ..
            } => valid_reference(reviewer) && valid_reference(scope),
            _ => true,
        }
    }
    /// §23.2: whether a passed run of this kind is the exercise its status asks for. An adapter's
    /// canonical-scenario rehearsal or definition-of-done review (§23.5) is good evidence that
    /// shows nothing about reflection, so it neither earns the status nor takes it away.
    fn establishes(&self, capability: &CapabilityId, case: &str) -> bool {
        let adapter = capability.as_str().starts_with("secret.adapter.");
        match self {
            Self::IndependentReview {
                scope,
                usability_record,
                ..
            } => {
                (!adapter
                    || scope
                        .strip_prefix("adapter-and-reflection:")
                        .is_some_and(valid_reference))
                    && (!matches!(
                        capability.as_str(),
                        "ceremony.cli" | "ceremony.frontend" | "identity.device-code"
                    ) || usability_record
                        .as_ref()
                        .is_some_and(|r| valid_reference(r)))
            }
            Self::Rehearsal if adapter => case
                .strip_prefix("reflecting-fake:")
                .is_some_and(valid_reference),
            _ => true,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum ResultTarget {
    Capability(CapabilityId),
    Pair {
        first: CapabilityId,
        first_class: String,
        second: CapabilityId,
        second_class: String,
    },
    Group(String),
    /// The selected engine, scoped by the run's build and configuration.
    /// Suite observations confer no negotiated wire capabilities.
    ExtensionRuntime(String),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceRun {
    pub build_hash: [u8; 32],
    pub configuration: String,
    pub case: String,
    pub completed_at: Timestamp,
    pub target: ResultTarget,
    pub kind: EvidenceKind,
    pub outcome: RunOutcome,
}

/// The provenance and canonical content of one actual collector artifact.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResultRecord {
    source: String,
    artifact_hash: [u8; 32],
    run: EvidenceRun,
}
impl ResultRecord {
    /// One RCE-encoded `EvidenceRun` per artifact, bounded before allocation. Conversion from
    /// Cargo/JUnit, harness, drill, and committed independent-review records belongs to xtask.
    pub fn from_artifact(source: impl Into<String>, bytes: &[u8]) -> Result<Self, Error> {
        let source = source.into();
        if !valid_reference(&source) {
            return Err(Error::invalid("invalid evidence artifact reference"));
        }
        let run: EvidenceRun = rtk_codec::from_slice_with_limits(
            bytes,
            rtk_codec::Limits {
                max_size: 64 * 1024,
                max_depth: 16,
                max_seq_len: 256,
            },
        )
        .map_err(|_| Error::invalid("malformed evidence result artifact"))?;
        let record = Self {
            source,
            artifact_hash: rtk_crypto::sha256(bytes),
            run,
        };
        record.check()?;
        Ok(record)
    }
    /// A test runner may report an observed peer, never set its own obligations.
    pub fn requires_review_authority(&self) -> bool {
        matches!(self.run.kind, EvidenceKind::IndependentReview { .. })
            || matches!(&self.run.kind, EvidenceKind::Interoperability {required_implementations, ..}
                if matches!(self.run.target, ResultTarget::Capability(_)) && !required_implementations.is_empty())
    }
    pub fn source(&self) -> &str {
        &self.source
    }
    pub fn artifact_hash(&self) -> &[u8; 32] {
        &self.artifact_hash
    }
    pub fn run(&self) -> &EvidenceRun {
        &self.run
    }
    fn check(&self) -> Result<(), Error> {
        if !valid_reference(&self.source)
            || !valid_reference(&self.run.case)
            || !valid_reference(&self.run.configuration)
        {
            return Err(Error::invalid("invalid evidence result context"));
        }
        let canonical =
            rtk_codec::to_vec(&self.run).map_err(|_| Error::invalid("evidence result encoding"))?;
        if canonical.len() > 64 * 1024 {
            return Err(Error::invalid(
                "evidence result artifact exceeds its size limit",
            ));
        }
        if rtk_crypto::sha256(&canonical) != self.artifact_hash {
            return Err(Error::invalid("evidence artifact digest mismatch"));
        }
        Ok(())
    }
}
fn valid_reference(value: &str) -> bool {
    !value.trim().is_empty() && value.len() <= 1024 && !value.chars().any(char::is_control)
}

/// NG-21 is a matrix, unlike the single-scenario groups. An incomplete
/// export must not give credit for the cells the collector never saw.
pub fn platform_cases() -> BTreeSet<String> {
    let mut cells = BTreeSet::new();
    for row in crate::platform::PLATFORM_TABLE
        .iter()
        .filter(|row| row.tier_one)
    {
        for arch in ["x86-64", "AArch64"] {
            for sc in 1..=3 {
                for x in 0..=2 {
                    for cc in 1..=3 {
                        let case = format!(
                            "{:?}/{arch}/{:?}/SC-{sc}/X{x}/CC-{cc}",
                            row.platform, row.install
                        );
                        cells.insert(case);
                    }
                }
            }
        }
    }
    cells
}

fn platform_matrix_complete(results: &[ResultRecord]) -> bool {
    let mut missing = platform_cases();
    for record in results {
        let run = record.run();
        if matches!(&run.target, ResultTarget::Group(id) if id == "NG-21")
            && run.kind == EvidenceKind::Rehearsal
            && let Some((_, cell)) = run.case.split_once("/simulated/")
        {
            missing.remove(cell);
        }
    }
    missing.is_empty()
}

impl EvidenceManifest {
    /// Generate the complete obligation set, retaining all uncovered pairs/groups and every
    /// failed/skipped result. Failure or skip of any case in an evidence category prevents that
    /// category's status; a passing subset can never hide a skipped backend or failed test.
    pub fn from_results(
        build_hash: [u8; 32],
        configuration: impl Into<String>,
        mut results: Vec<ResultRecord>,
    ) -> Result<Self, Error> {
        let configuration = configuration.into();
        let mut manifest = Self::new(build_hash, configuration.clone());
        results.sort_by(|a, b| a.source.cmp(&b.source));
        let mut sources = BTreeSet::new();
        // Every run of a kind passed, and one of them is the exercise the status asks for.
        let mut statuses = BTreeMap::<(CapabilityId, EvidenceStatus), (bool, bool)>::new();
        let mut required = BTreeMap::new();
        let mut observed = BTreeMap::<CapabilityId, BTreeSet<String>>::new();
        let mut coverage = BTreeMap::<ResultTarget, bool>::new();
        for record in &results {
            record.check()?;
            if record.run.build_hash != build_hash || record.run.configuration != configuration {
                return Err(Error::new(
                    Outcome::PolicyDenied,
                    "evidence result belongs to another build or configuration",
                ));
            }
            if !sources.insert(&record.source) {
                return Err(Error::invalid("duplicate evidence artifact reference"));
            }
            let passed = record.run.outcome == RunOutcome::Passed;
            match &record.run.target {
                ResultTarget::Capability(id) => {
                    if !manifest.capabilities.contains_key(id) {
                        return Err(Error::new(
                            Outcome::UnsupportedRequirement { id: id.clone() },
                            "result names an unregistered capability",
                        ));
                    }
                    if let EvidenceKind::Interoperability {
                        implementations,
                        required_implementations,
                    } = &record.run.kind
                    {
                        let valid = if record.requires_review_authority() {
                            implementations.is_empty()
                                && required_implementations
                                    .iter()
                                    .all(|name| valid_reference(name))
                                && required
                                    .insert(id.clone(), required_implementations)
                                    .is_none()
                        } else {
                            observed
                                .entry(id.clone())
                                .or_default()
                                .extend(implementations.iter().cloned());
                            implementations.len() == 1
                                && implementations.iter().all(|name| valid_reference(name))
                        };
                        let (all_passed, established) = statuses
                            .entry((id.clone(), EvidenceStatus::InteropTested))
                            .or_insert((true, false));
                        *all_passed &= passed && valid;
                        *established = true;
                        continue;
                    }
                    let (all_passed, established) = statuses
                        .entry((id.clone(), record.run.kind.status()))
                        .or_insert((true, false));
                    *all_passed &= passed && record.run.kind.well_formed();
                    *established |= record.run.kind.establishes(id, &record.run.case);
                }
                ResultTarget::Pair {
                    first,
                    first_class,
                    second,
                    second_class,
                } => {
                    if !manifest.pairs.iter().any(|p| {
                        &p.first == first
                            && &p.second == second
                            && &p.first_class == first_class
                            && &p.second_class == second_class
                    }) {
                        return Err(Error::invalid(
                            "result names an undeclared capability pair or parameter class",
                        ));
                    }
                    if matches!(record.run.kind, EvidenceKind::IndependentReview { .. }) {
                        return Err(Error::invalid(
                            "a review is not an execution of a combination",
                        ));
                    }
                    *coverage.entry(record.run.target.clone()).or_insert(true) &= passed;
                }
                ResultTarget::ExtensionRuntime(engine) => {
                    if !matches!(engine.as_str(), "wasmi" | "wasmtime")
                        || !matches!(
                            record.run.kind,
                            EvidenceKind::Implementation | EvidenceKind::Interoperability { .. }
                        )
                    {
                        return Err(Error::invalid("unknown extension engine or evidence kind"));
                    }
                }
                ResultTarget::Group(id) => {
                    if !manifest.groups.iter().any(|g| &g.id == id) {
                        return Err(Error::invalid("result names an undeclared high-risk group"));
                    }
                    if matches!(record.run.kind, EvidenceKind::IndependentReview { .. }) {
                        return Err(Error::invalid(
                            "a review is not an execution of a combination",
                        ));
                    }
                    *coverage.entry(record.run.target.clone()).or_insert(true) &= passed;
                }
            }
        }
        // An ordinary implementation-test failure also prevents stronger runtime evidence.
        let failed_implementation: Vec<_> = statuses
            .iter()
            .filter_map(|((id, status), (passed, _))| {
                (*status == EvidenceStatus::ImplementedUnproven && !passed).then_some(id.clone())
            })
            .collect();
        for id in failed_implementation {
            statuses.insert((id, EvidenceStatus::ImplementationTested), (false, false));
        }
        for ((id, status), (passed, established)) in statuses {
            if status == EvidenceStatus::InteropTested
                && (required.get(&id).copied() != observed.get(&id) || !required.contains_key(&id))
            {
                continue;
            }
            if passed && established {
                manifest.set_status(&id, status)?;
            }
        }
        for pair in &mut manifest.pairs {
            pair.covered = coverage
                .get(&ResultTarget::Pair {
                    first: pair.first.clone(),
                    first_class: pair.first_class.clone(),
                    second: pair.second.clone(),
                    second_class: pair.second_class.clone(),
                })
                .copied()
                .unwrap_or(false);
        }
        for group in &mut manifest.groups {
            group.covered = coverage
                .get(&ResultTarget::Group(group.id.clone()))
                .copied()
                .unwrap_or(false)
                && (group.id != "NG-21" || platform_matrix_complete(&results));
        }
        manifest.results = results;
        Ok(manifest)
    }
    pub(super) fn check_result_derivation(&self) -> Result<(), Error> {
        let expected = Self::from_results(
            self.build_hash,
            self.configuration.clone(),
            self.results.clone(),
        )?;
        if !valid_reference(&self.configuration)
            || self.bound_parameters != expected.bound_parameters
            || self.security_relevant_set != expected.security_relevant_set
            || self.outside_security_relevant_set != expected.outside_security_relevant_set
            || self.parameter_partitions != expected.parameter_partitions
        {
            return Err(Error::invalid(
                "manifest differs from the build's obligation set",
            ));
        }
        if self.capabilities != expected.capabilities
            || self.pairs != expected.pairs
            || self.groups != expected.groups
        {
            return Err(Error::invalid(
                "manifest statuses or coverage are not supported by result artifacts",
            ));
        }
        Ok(())
    }
}

/// §16.7 has a distinct question from independent sandbox review and
/// runtime fault injection. Only a verified release can attest that the
/// full suites and both comparisons ran for this exact build and engine.
pub fn extension_runtime_label(
    manifest: Option<&super::VerifiedManifest>,
    engine: &str,
) -> &'static str {
    const UNPROVEN: &str = "unproven in this build";
    let Some(verified) = manifest else {
        return UNPROVEN;
    };
    let both = BTreeSet::from(["wasmi".to_owned(), "wasmtime".to_owned()]);
    let mut required = BTreeSet::from([
        "rtk-wasm",
        "rtk-e2e/extensions",
        "differential_numeric_results_and_traps",
        "differential_structural_and_resource_corpus",
    ]);
    for record in &verified.manifest().results {
        let run = record.run();
        if !matches!(&run.target, ResultTarget::ExtensionRuntime(name) if name == engine) {
            continue;
        }
        if run.outcome != RunOutcome::Passed {
            return UNPROVEN;
        }
        let valid = match &run.kind {
            EvidenceKind::Implementation => !run.case.starts_with("differential_"),
            EvidenceKind::Interoperability {
                implementations,
                required_implementations,
            } => {
                run.case.starts_with("differential_")
                    && implementations == &both
                    && required_implementations == &both
            }
            _ => false,
        };
        if !valid {
            return UNPROVEN;
        }
        required.remove(run.case.as_str());
    }
    if required.is_empty() {
        "extension suite passed"
    } else {
        UNPROVEN
    }
}
