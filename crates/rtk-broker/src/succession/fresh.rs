//! Fresh appointments after loss or equivocation (PRD §§7.7, 18.4, 19).
//! A history is evidence, never a vote. The serving policy and devices
//! must come from the original stores or the member's own MLS state.

use super::{Appointment, Devices, MAX_ITEMS, Proposal, denied, fenced};
use crate::{BrokerResult, SpacePolicy};
use rtk_crypto::{KeyClass, StatementClass};
use rtk_delivery::{SuccessionStatement, SuccessionVote};
use rtk_proto::{BrokerId, Signed, SignedAnnotation, Statement, tagged_digest};
use rtk_types::{DeviceId, Outcome, PrincipalId, Seq, SpaceId};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Everything the signer has checked since admission. Only metadata travels.
/// A separately observed signed conflict can predate the end of this copy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct History {
    pub device: DeviceId,
    pub inspection: [u8; 32],
    pub settings: [u8; 32],
    pub records: Vec<SignedAnnotation>,
    pub conflict: Option<(SignedAnnotation, SignedAnnotation)>,
}

impl Statement for History {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.succession.history/1", KeyClass::Device)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Comparison {
    pub reports: BTreeMap<DeviceId, Signed<History>>,
    pub through: Seq,
    pub end: Seq,
    pub fork: Option<Seq>,
    pub members: BTreeSet<PrincipalId>,
    pub settings: [u8; 32],
}

/// The same plan on every device, independent of the order of file import.
/// The MLS checkpoint is calculated independently by each voter at through.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Plan {
    pub previous: BrokerId,
    pub destination: SpaceId,
    pub statement: SuccessionStatement,
    pub members: BTreeSet<PrincipalId>,
    pub settings: [u8; 32],
    pub checkpoint: [u8; 32],
    pub end: Seq,
    pub fork: Option<Seq>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Ballot {
    pub report: Signed<History>,
    pub vote: SuccessionVote,
    pub checkpoint: [u8; 32],
}

fn earlier(first: &mut Option<Seq>, seq: Seq) {
    *first = Some(first.map_or(seq, |known| known.min(seq)));
}

impl Proposal {
    /// Compare all of exactly the people who will sign. An operator may
    /// supply neither a cutoff nor an electorate. In particular the server's
    /// own shorter history cannot lower the common end.
    pub fn compare_histories(
        &self,
        policy: &SpacePolicy,
        devices: &Devices,
        reports: Vec<Signed<History>>,
    ) -> BrokerResult<Comparison> {
        let inspected = self.statement(policy, devices)?;
        let rule = policy.succession.as_ref().ok_or_else(denied)?;
        let (eligible, required) = rule.quorum(&policy.lock)?.required()?;
        if reports.len() != required {
            return Err(denied());
        }
        // A second move needs the independently held earlier signer intervals.
        if BrokerId::from_key(&rule.origin) != self.previous {
            return Err(crate::BrokerError::refused(Outcome::CapabilityAbsent));
        }
        let mut voters = BTreeSet::new();
        let mut ordered = BTreeMap::new();
        let mut records = BTreeMap::new();
        let mut settings = None;
        let mut through = Seq(MAX_ITEMS as u64);
        let mut end = inspected.anchor.seq;
        let mut start = Seq(1);
        let mut fork = None;
        let mut different = None;
        for signed in reports {
            let device = signed.statement.device;
            let (principal, key) = devices.get(&device).ok_or_else(denied)?;
            let history = signed.verify(key)?;
            if !eligible.contains(principal)
                || !voters.insert(*principal)
                || history.inspection != inspected.anchor.hash
                || settings
                    .replace(history.settings)
                    .is_some_and(|old| old != history.settings)
            {
                return Err(denied());
            }
            let mut expected = history.records.first().ok_or_else(fenced)?.statement.seq;
            start = start.max(expected);
            for annotation in &history.records {
                let at = annotation.verify(&rule.origin)?;
                if at.space != self.space
                    || at.seq != expected
                    || at.seq.0 == 0
                    || at.seq.0 > MAX_ITEMS as u64
                    || at.generation > self.authority.generation
                {
                    return Err(fenced());
                }
                expected = Seq(at.seq.0 + 1);
                if at.seq <= inspected.anchor.seq && !self.contains(at)? {
                    earlier(&mut different, at.seq);
                }
                if let Some(old) = records.insert(at.seq, at.clone())
                    && !old.same_item(at)
                {
                    earlier(&mut fork, at.seq);
                }
            }
            let last = Seq(expected.0 - 1);
            through = through.min(last);
            end = end.max(last);
            if let Some((first, second)) = &history.conflict {
                let a = first.verify(&rule.origin)?;
                let b = second.verify(&rule.origin)?;
                if a.space != self.space
                    || b.space != self.space
                    || a.seq.0 == 0
                    || a.seq > b.seq
                    || b.seq.0 > MAX_ITEMS as u64
                    || a.generation > self.authority.generation
                    || b.generation > self.authority.generation
                {
                    return Err(fenced());
                }
                if a.seq == b.seq && !a.same_item(b) {
                    earlier(&mut fork, a.seq);
                } else if a.seq.0 + 1 == b.seq.0 && a.delivered_at > b.delivered_at {
                    earlier(&mut fork, b.seq);
                } else {
                    return Err(denied());
                }
                end = end.max(b.seq);
            }
            ordered.insert(device, signed);
        }
        if let Some(position) = fork {
            through = through.min(Seq(position.0 - 1));
        }
        if through < start
            || different.is_some_and(|seq| seq <= through)
            || (1..=through.0).any(|n| !records.contains_key(&Seq(n)))
        {
            return Err(fenced());
        }
        if fork.is_none() && through == end && through == inspected.anchor.seq {
            // Nothing was lost. Use the ordinary same-space appointment.
            return Err(crate::BrokerError::refused(Outcome::CasConflict));
        }
        Ok(Comparison {
            reports: ordered,
            through,
            end,
            fork,
            members: devices.values().map(|(p, _)| *p).collect(),
            settings: settings.ok_or_else(denied)?,
        })
    }

    /// Reconstruct the signed decision, also on a nonvoting member or the
    /// candidate. Never accept the description of the group from the courier.
    pub fn verify_fresh(
        &self,
        policy: &SpacePolicy,
        devices: &Devices,
        ballots: &[Ballot],
    ) -> BrokerResult<Plan> {
        let checkpoint = ballots.first().ok_or_else(denied)?.checkpoint;
        if ballots
            .iter()
            .any(|b| b.vote.device != b.report.statement.device || b.checkpoint != checkpoint)
        {
            return Err(denied());
        }
        let reports = ballots.iter().map(|b| b.report.clone()).collect();
        let comparison = self.compare_histories(policy, devices, reports)?;
        let plan = comparison.plan(self, policy, devices, checkpoint)?;
        let decision = Appointment {
            statement: plan.statement.clone(),
            votes: ballots.iter().map(|b| b.vote.clone()).collect(),
        };
        self.verify_decision(policy, devices, &decision, plan.statement.clone())?;
        Ok(plan)
    }
}

impl Comparison {
    pub fn plan(
        &self,
        proposal: &Proposal,
        policy: &SpacePolicy,
        devices: &Devices,
        checkpoint: [u8; 32],
    ) -> BrokerResult<Plan> {
        let mut statement = proposal.statement(policy, devices)?;
        let binding = tagged_digest(
            "ratatoskr.succession.fresh/1",
            &(&statement, self, checkpoint),
        )?;
        let mut id = [0; 16];
        id.copy_from_slice(&binding[..16]);
        let destination = SpaceId::from_bytes(id);
        if destination == statement.space {
            return Err(fenced());
        }
        statement.anchor.seq = self.through;
        statement.anchor.hash = tagged_digest(
            "ratatoskr.succession.destination/1",
            &(binding, destination),
        )?;
        Ok(Plan {
            previous: proposal.previous,
            destination,
            statement,
            members: self.members.clone(),
            settings: self.settings,
            checkpoint,
            end: self.end,
            fork: self.fork,
        })
    }
}

/// The original, signed inspection and the quorum. Always verify against
/// independently known devices and policy, including on restart.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Certificate {
    pub offer: Signed<super::Offer>,
    pub ballots: Vec<Ballot>,
}

impl Certificate {
    pub fn verify(&self, policy: &SpacePolicy, devices: &Devices) -> BrokerResult<Plan> {
        let offer = self
            .offer
            .verify(&self.offer.statement.proposal.successor)?;
        offer.proposal.verify_fresh(policy, devices, &self.ballots)
    }
}
