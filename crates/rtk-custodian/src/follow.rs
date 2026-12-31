//! A space's server replaced by a successor (PRD §18.4). The custodian accepts the new one by what
//! members accept it by, the signed votes of the quorum that the space's policy names. Who votes,
//! with which keys, and for which servers is read from the last page that the former server signed,
//! never from whoever brings the votes. From then on the former server is refused.

use crate::{Custodian, Error, Result, protocol::GateAnswer};
use rtk_broker::succession::{Appointment, Installed, Proposal};
use rtk_crypto::VerifyingKey;
use rtk_proto::{BrokerId, Signed, custody::UseGrants, endpoint_feeds::FeedSnapshot};
use rtk_types::{Generation, Outcome, Seq, SpaceId};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// One move of a space from a server to its successor, as an endpoint that took part shows it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Moved {
    /// A page of the space's signed evidence from the former server.
    #[serde(with = "serde_bytes")]
    pub page: Vec<u8>,
    /// What the grants named in it stand for.
    pub grants: UseGrants,
    pub proposal: Proposal,
    pub policy: rtk_broker::SpacePolicy,
    pub decision: Appointment,
    pub installed: Signed<Installed>,
}

/// The server a space moved to, and those before it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Followed {
    pub key: VerifyingKey,
    generation: Generation,
    /// Who signed the space's log up to and including which position.
    pub former: Vec<(Seq, VerifyingKey)>,
}
pub(crate) type Spaces = BTreeMap<SpaceId, Followed>;

impl Followed {
    /// Where `step` leads from here. One that was already taken leads nowhere.
    fn step(self, space: SpaceId, step: &Moved) -> Result<Self> {
        let refused = |reason| Error::new(Outcome::SignatureInvalid, reason);
        let statement = &step.decision.statement;
        let successor = step.proposal.successor;
        if statement.generation <= self.generation {
            // Two successors of one server, or one that was already left.
            return if statement.generation < self.generation || successor == self.key {
                Ok(self)
            } else {
                Err(Outcome::Fenced.into())
            };
        }
        let signed: Signed<FeedSnapshot> = rtk_codec::from_slice(&step.page)?;
        let page = signed
            .verify(&self.key)
            .map_err(|_| refused("the page is not from the space's server"))?;
        let head = page
            .custody
            .as_ref()
            .filter(|_| page.spaces == [space])
            .ok_or_else(|| refused("the page is not about this space"))?;
        let anchor = &head.anchor.statement;
        let issuer = head
            .members
            .get(&anchor.issuer)
            .ok_or_else(|| refused("grants of a former member"))?;
        head.anchor
            .verify(&issuer.key)
            .map_err(|_| refused("grants signature"))?;
        if anchor.space != space
            || anchor.through > statement.anchor.seq
            || step.grants.digest().map_err(|_| Outcome::Malformed)? != anchor.grants
        {
            return Err(refused("grants opening"));
        }
        let plan = step
            .policy
            .succession
            .as_ref()
            .ok_or_else(|| Error::policy("the space names no successor"))?;
        if step.grants.succession
            != Some(
                plan.custody_commitment(&step.policy.lock)
                    .map_err(|_| refused("succession rule"))?,
            )
            || step.proposal.space != space
            || step.proposal.previous != BrokerId::from_key(&self.key)
        {
            return Err(refused("the proposal does not continue this space"));
        }
        if successor == self.key || self.former.iter().any(|(_, key)| *key == successor) {
            return Err(Outcome::Fenced.into());
        }
        let installed = step
            .installed
            .verify(&successor)
            .map_err(|_| refused("installation signature"))?;
        if &installed.0 != statement || installed.2 != successor {
            return Err(refused("the successor installed another appointment"));
        }
        let devices = head
            .members
            .iter()
            .map(|(&device, member)| (device, (member.principal, member.key)))
            .collect();
        // Use the member verifier, including the exact electorate, vote count, history
        // commitment, retirement evidence and (for a bridged pair) the bridge's continuity.
        plan.check_administrators(&step.policy, &devices, installed.1)
            .and_then(|()| step.proposal.verify(&step.policy, &devices, &step.decision))
            .map_err(|_| refused("the votes for the successor"))?;
        let mut former = self.former;
        former.push((statement.anchor.seq, self.key));
        Ok(Self {
            key: successor,
            generation: statement.generation,
            former,
        })
    }
}

impl Custodian {
    /// The successor of `space`'s first server, once this custodian followed the space to it.
    pub(crate) fn followed(&self, space: &SpaceId) -> Option<Followed> {
        self.inner
            .followed
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(space)
            .cloned()
    }

    /// Follow `space` through `moves`, the first of them away from this organization's server.
    /// The space's secrets then wait for the successor's word, as they do after a start.
    pub(crate) async fn follow(&self, space: SpaceId, moves: Vec<Moved>) -> Result<GateAnswer> {
        let home = self.feed_key()?.ok_or(Outcome::PolicyInputStale)?;
        let held = self.followed(&space);
        let from = held.clone().unwrap_or(Followed {
            key: home,
            generation: Generation(0),
            former: Vec::new(),
        });
        let now = self
            .compute(move || moves.iter().try_fold(from, |at, step| at.step(space, step)))
            .await??;
        let Some((end, _)) = now.former.last().copied() else {
            return Ok(GateAnswer::Done);
        };
        self.transact(|txn, durable| {
            // Another caller may have followed further.
            if durable.state.meta.followed.get(&space) != held.as_ref() {
                return Err(Outcome::PolicyInputStale.into());
            }
            if held.as_ref() != Some(&now) {
                txn.meta_mut().followed.insert(space, now.clone());
            }
            let behind: Vec<_> = durable
                .state
                .handles
                .iter()
                .filter(|(_, record)| record.space == space && record.sequencer != Some(now.key))
                .map(|(id, _)| *id)
                .collect();
            for id in behind {
                let nonce = self.random();
                let record = txn.handle_mut(&id).ok_or(Outcome::NotFound)?;
                record.sequencer = Some(now.key);
                // What came after the last common position is not part of the space's history.
                if record.spend.as_ref().is_some_and(|log| log.through() > end) {
                    record.spend = None;
                }
                let feed = record.feed.take();
                record.feed = feed.map(|progress| progress.moved(now.key, end, nonce));
            }
            Ok(())
        })
        .await?;
        if held.as_ref() == Some(&now) {
            return Ok(GateAnswer::Done);
        }
        self.inner
            .followed
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(space, now);
        rtk_env::log::note!(
            Info,
            rtk_env::log::Step::Custodian,
            "a space's secrets follow it to the server its members appointed"
        );
        Ok(GateAnswer::Done)
    }
}
