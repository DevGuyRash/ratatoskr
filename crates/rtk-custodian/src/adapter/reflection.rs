//! PRD §7.11, "Baseline control gates adapter-wide escalation". A twin mismatch costs the one
//! secret it happened to. What it says about the adapter for everybody is a person's judgement:
//! they compare the field across independent principals, or rotate the value alone, and the
//! custodian's operator records the verdict. A verdict only takes something away, a field or the
//! adapter, so it needs no release signature.
use rtk_env::log::{Step, note};
use rtk_secrets::twin::{Baseline, Escalation};
use rtk_types::PrincipalId;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::Path;

/// The verdicts an operator keeps in the custodian's directory.
pub const FILE: &str = "reflection-verdicts.json";

/// What a person found out about one suspected field of one adapter.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Verdict {
    pub adapter: String,
    pub field: String,
    /// The principals the reviewer knows to be independent of each other. The custodian must have
    /// seen the mismatch with at least two of them.
    pub principals: BTreeSet<PrincipalId>,
    pub baseline: Baseline,
    pub reviewer: String,
    pub date: String,
}

/// Read the verdicts in `directory`; none without the file.
fn load(directory: &Path) -> crate::Result<Vec<Verdict>> {
    match std::fs::read(directory.join(FILE)) {
        Ok(bytes) => serde_json::from_slice(&bytes).map_err(|_| crate::Error::malformed(FILE)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(_) => Err(crate::Error::failed("cannot read reflection-verdicts.json")),
    }
}

impl crate::Custodian {
    /// Take on the operator's verdicts, for good: like every quarantine they are ledger state.
    /// Returns what each did, in the order of the file. `explain` names what still waits for one.
    pub async fn judge_reflection(&self, directory: &Path) -> crate::Result<Vec<Escalation>> {
        let verdicts = load(directory)?;
        let judged = if verdicts.is_empty() {
            Vec::new()
        } else {
            self.transact(|txn, _| {
                let mut book = txn.reflection().clone();
                let judged = verdicts
                    .iter()
                    .map(|verdict| {
                        let reviewed =
                            !verdict.reviewer.trim().is_empty() && !verdict.date.trim().is_empty();
                        book.review(
                            &verdict.adapter,
                            &verdict.field,
                            verdict.baseline,
                            reviewed,
                            &verdict.principals,
                        )
                    })
                    .collect::<Vec<_>>();
                *txn.reflection_mut() = book;
                Ok(judged)
            })
            .await?
        };
        for (index, judged) in judged.iter().enumerate() {
            note!(
                Info,
                Step::Custodian,
                "reflection verdict checked",
                record = index,
                drops_field = *judged == Escalation::BenignDrop,
                quarantines_adapter = *judged == Escalation::AdapterQuarantined
            );
        }
        let open = self
            .read(|state, _| Ok(state.reflection.unjudged().len()))
            .await?;
        if open > 0 {
            note!(
                Warn,
                Step::Custodian,
                "fields that differed between twins need an adapter review",
                fields = open
            );
        }
        Ok(judged)
    }
}
