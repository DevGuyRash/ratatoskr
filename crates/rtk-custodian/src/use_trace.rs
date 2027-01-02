//! What this custodian decides about a use, a relay or a reveal, for a test that asks for it (PRD
//! §15.4). A record holds the policy and the state of the secret, never its value.
use crate::custodian::Custodian;
use crate::error::Result;
use rtk_secrets::{ledger::LeakageLedger, machine::UseState, trace};
use rtk_types::Timestamp;

impl Custodian {
    /// The inputs of the next decision, where somebody listens.
    pub(crate) fn asked(&self, input: impl FnOnce() -> trace::Input) -> Option<trace::Input> {
        self.inner.trace.get().map(|_| input())
    }

    pub(crate) fn answered<T: serde::Serialize>(
        &self,
        asked: Option<trace::Input>,
        decided: &rtk_secrets::Result<T>,
        state: &UseState,
        ledger: Option<&LeakageLedger>,
        at: Timestamp,
    ) -> Result<()> {
        if let (Some(input), Some(sink)) = (asked, self.inner.trace.get()) {
            sink.record(rtk_env::TraceRecord::new(
                trace::MACHINE,
                rtk_codec::to_vec(&input)?,
                trace::encode(decided, state, ledger)?,
                at,
            ));
        }
        Ok(())
    }
}
