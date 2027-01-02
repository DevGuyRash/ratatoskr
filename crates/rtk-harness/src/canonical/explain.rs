//! PRD §21.1 and §21.3. Gather authorized endpoint metadata after recovery.
use super::*;
use rtk_explain::{
    SnapshotId, diagram,
    explain::{
        AttemptTrace, AuthorityTrace, Item, LifecycleEvent, RequestReport, Stage, Trace,
        Visibility, assemble,
    },
};

impl<B: PrimaryFixture> World<B> {
    pub(super) fn explain_requests(&mut self) -> Result<(), Error> {
        let head = self.store.applied_head(JournalKind::Authority)?;
        let mut authority = Vec::new();
        for entry in self.store.applied(JournalKind::Authority)? {
            let event = AuthorityEvent::from_body(entry.body())?;
            if let AuthorityEvent::Revocation { at, .. } = event {
                authority.push(AuthorityTrace::from_event(
                    &event,
                    Seq(entry.position()),
                    entry.generation(),
                    at,
                ));
            }
        }
        let evidence = self.store.applied(JournalKind::Evidence)?;
        let mut outcomes = BTreeMap::new();
        for entry in &evidence {
            if let EvidenceEvent::Outcome(outcome) = EvidenceEvent::from_body(entry.body())? {
                outcomes.insert(outcome.statement.attempt_id, outcome.statement);
            }
        }
        let requests = [
            self.fixtures.e1_request,
            self.fixtures.effects[0].request,
            self.fixtures.effects[1].request,
        ];
        for id in requests {
            let mut trace = Trace {
                authority: authority.clone(),
                ..Trace::default()
            };
            let mut recovery = None;
            let mut duplicates = 0;
            if let Some(index) = self.fixtures.effects.iter().position(|e| e.request == id) {
                // The endpoint keeps the acknowledged positions even when the broker
                // loses its journal. It cannot infer a successful outcome from them.
                for (position, signed) in &self.local_attempts {
                    let record = &signed.statement;
                    if record.request_id != id {
                        continue;
                    }
                    trace.attempts.push(AttemptTrace {
                        position: *position,
                        record: record.clone(),
                        stance: self.schedule.stance,
                        outcome: outcomes.remove(&record.attempt_id),
                        recovery: None,
                        reconciliation: None,
                        duplicates: 0,
                    });
                }
                let last = trace.attempts.last_mut().ok_or(Error::Malformed)?;
                let gap = self.store.evidence_gap(id)?;
                let done = last.outcome.as_ref().is_some_and(|o| {
                    o.request_id == id
                        && o.effect_id == last.record.effect_id
                        && o.status == OutcomeStatus::Done
                });
                recovery = (gap || !done).then(|| unknown(gap));
                last.recovery.clone_from(&recovery);
                duplicates = self.observed[index];
                last.duplicates = duplicates;
                self.check(
                    "explain agrees with recovered effect",
                    recovery
                        .as_ref()
                        .map_or_else(|| "confirmed-done".into(), ToString::to_string)
                        == self.terminal[index]
                        && duplicates
                            == self.external[index].effects.len().saturating_sub(1) as u64,
                );
            } else {
                trace.lifecycle.push(LifecycleEvent {
                    stage: Stage::Acknowledged,
                    at: self.store.e1_committed_at(id)?,
                    outcome: None,
                });
                self.check(
                    "explain E1 has one durable commit",
                    self.store.e1_count()? == 1,
                );
            }
            let item = Item::Request(RequestReport {
                reconciliations: Vec::new(),
                possible_duplicates: duplicates,
                id,
                state: if recovery.is_some() {
                    rtk_delivery::RequestState::Submitted
                } else {
                    rtk_delivery::RequestState::OperationallyClosed
                },
                final_outcome: recovery.clone(),
            });
            let report = assemble(
                SnapshotId(head.hash.0),
                self.clock.now(),
                Visibility::Object,
                &item,
                &trace,
            )?;
            let json = serde_json::to_value(&report).map_err(|_| Error::Malformed)?;
            let text = serde_json::to_string_pretty(&json).map_err(|_| Error::Malformed)?;
            let diagram = diagram::mermaid(&report)?;
            self.check(
                "explain renders request, duplicates and revocation position",
                json["detail"]["request"]["id"] == serde_json::json!(id)
                    && json["detail"]["request"]["final_outcome"] == serde_json::json!(recovery)
                    && json["trace"]["authority"][0]["position"]
                        == authority.first().ok_or(Error::Malformed)?.position.0
                    && json["trace"]["authority"][0]["category"] == "revocation"
                    && report
                        .trace()
                        .attempts
                        .iter()
                        .map(|a| a.duplicates)
                        .sum::<u64>()
                        == duplicates
                    && diagram.contains("revocation")
                    && !diagram.contains("Additional metadata omitted"),
            );
            for (sink, bytes) in [
                ("explain-json", json.to_string().into_bytes()),
                ("explain-text", text.into_bytes()),
                ("explain-diagram", diagram.into_bytes()),
            ] {
                self.capture_bytes(sink, bytes);
            }
        }
        Ok(())
    }
}
