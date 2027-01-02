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
    /// Where the members opened the space again as another one, because the end of its log was lost
    /// or its server signed two: what the new space is named by ([`rtk_delivery::opened_space`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub opening: Option<[u8; 32]>,
}

/// The server a space moved to, and those before it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Followed {
    pub key: VerifyingKey,
    /// What the present one signed of its log when it took over. Its later key changes stand there.
    pub log: Option<rtk_broker::ServerLog>,
    generation: Generation,
    /// Who signed the space's log up to and including which position.
    pub former: Vec<(Seq, VerifyingKey)>,
}
pub(crate) type Spaces = BTreeMap<SpaceId, Followed>;

impl Followed {
    /// The server the space began at, by the key it had when the space left it.
    pub(crate) fn first(&self) -> VerifyingKey {
        self.former.first().map_or(self.key, |(_, key)| *key)
    }

    /// Where `step` leads from here. One that was already taken leads nowhere.
    fn step(self, space: SpaceId, step: &Moved, custodian: &Custodian) -> Result<Self> {
        let refused = |reason| Error::new(Outcome::SignatureInvalid, reason);
        let statement = &step.decision.statement;
        let successor = step.proposal.successor;
        let current = custodian.newest_key(successor);
        if statement.generation <= self.generation {
            // Two successors of one server, or one that was already left.
            return if statement.generation < self.generation || current == self.key {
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
        Installed::verify(&step.installed).map_err(|_| refused("installation signature"))?;
        let installed = &step.installed.statement;
        // The successor can have replaced the key that it was voted for under. Then the
        // installation shows how. A rotation preserves an installed appointment. A retired key
        // cannot sign a new installation or let a former server return under a new key.
        let signer = installed.2;
        if (current != successor && current != signer)
            || [successor, signer].contains(&self.key)
            || self.former.iter().any(|(_, key)| {
                let former = custodian.newest_key(*key);
                former == successor || former == signer
            })
        {
            return Err(Outcome::Fenced.into());
        }
        if &installed.0 != statement || installed.voted_key() != successor {
            return Err(refused("the successor installed another appointment"));
        }
        let devices = head
            .members
            .iter()
            .map(|(&device, member)| (device, (member.principal, member.key)))
            .collect();
        // The courier cannot grant votes. Use only live administrators from the
        // signed grants who still have a device on this page. Keep the published k.
        let mut policy = step.policy.clone();
        let plan = policy.succession.as_mut().ok_or(Outcome::PolicyDenied)?;
        if plan.group.is_some() {
            let administrators = head
                .members
                .values()
                .map(|member| member.principal)
                .filter(|p| rtk_proto::custody::holds(&step.grants.administrators, *p, installed.1))
                .collect();
            plan.electorate(administrators)
                .map_err(|_| refused("the current electorate"))?;
        }
        // Use the member verifier for the projected rights, votes, history and bridge continuity.
        policy
            .succession
            .as_ref()
            .ok_or(Outcome::PolicyDenied)?
            .check_administrators(&policy, &devices, installed.1)
            .and_then(|()| match step.opening {
                Some(binding) => {
                    step.proposal
                        .verify_opening(&policy, &devices, &step.decision, &binding)
                }
                None => step.proposal.verify(&policy, &devices, &step.decision),
            })
            .map_err(|_| refused("the votes for the successor"))?;
        let mut former = self.former;
        former.push((statement.anchor.seq, self.key));
        Ok(Self {
            key: signer,
            log: Some(installed.4.clone()),
            generation: statement.generation,
            former,
        })
    }
}

impl Custodian {
    /// The first of `moves` can leave from a key that this custodian had not heard of, because the
    /// server changed it and was lost before anybody could show the change here. The proposal
    /// carries the change then. With independent witnesses it isn't enough, because only their
    /// word tells two changes of one key apart (see [`Custodian::follow_keys`]).
    async fn follow_proposed(&self, space: SpaceId, moves: &[Moved]) -> Result<()> {
        let Some(line) = moves
            .first()
            .and_then(|step| step.proposal.previous_changes())
        else {
            return Ok(());
        };
        let (known, first) = match self.followed(&space) {
            Some(at) => (at.key, self.newest_key(at.first())),
            None => {
                let first = self.first_server(space).await?;
                (first, first)
            }
        };
        let steps = line.since(&known).map_err(|_| Outcome::SignatureInvalid)?;
        if !steps.is_empty()
            && self
                .pins_of(&first)?
                .is_some_and(|pins| !pins.witnesses.is_member_operated())
        {
            return Err(Error::new(
                Outcome::PolicyInputStale,
                "the space's server changed its key, and no witness has confirmed that here",
            ));
        }
        self.adopt_keys(steps).await
    }

    /// The successor of `space`'s first server, once this custodian followed the space to it.
    pub(crate) fn followed(&self, space: &SpaceId) -> Option<Followed> {
        self.inner
            .followed
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(space)
            .cloned()
    }

    /// The server that `space` had before any move: the one that its secrets were given under, which
    /// can be a partner's, and this organization's own otherwise. The device that handed a secret
    /// over names that server, and nobody signed the name. So secrets that disagree move nowhere:
    /// one of them would let another server take the rest along.
    async fn first_server(&self, space: SpaceId) -> Result<VerifyingKey> {
        let home = self.feed_key()?;
        let named = self
            .read(|state, _| {
                let records = state.handles.values();
                let given = records.filter(|record| record.space == space);
                Ok(given
                    .filter_map(|record| record.sequencer.or(home))
                    .collect::<Vec<_>>())
            })
            .await?;
        let mut named = named.into_iter().map(|key| self.newest_key(key));
        let first = named.next().or(home).ok_or(Outcome::PolicyInputStale)?;
        if named.any(|key| key != first) {
            rtk_env::log::note!(
                Refused,
                rtk_env::log::Step::Custodian,
                "the secrets of a space name different servers, so none of them follows a move",
                space
            );
            return Err(Outcome::PolicyInputStale.into());
        }
        Ok(first)
    }

    /// Follow `space` through `moves`, the first of them away from the server it began at.
    /// The space's secrets then wait for the successor's word, as they do after a start.
    pub(crate) async fn follow(&self, space: SpaceId, moves: Vec<Moved>) -> Result<GateAnswer> {
        // Skip a prefix already installed, even when its destination has since moved.
        let mut start = 0;
        let mut source = moves.first().map_or(space, |step| step.proposal.space);
        for (index, step) in moves.iter().enumerate() {
            let Some(binding) = step.opening.as_ref() else {
                continue;
            };
            let (opened, hash) =
                rtk_delivery::opened_space(binding).map_err(|_| Outcome::Malformed)?;
            if hash != step.decision.statement.anchor.hash {
                return Err(Outcome::SignatureInvalid.into());
            }
            if let Some(at) = self.followed(&opened) {
                if self.newest_key(at.first()) != self.newest_key(step.proposal.successor) {
                    return Err(Outcome::Fenced.into());
                }
                start = index + 1;
                source = opened;
            }
        }
        self.follow_proposed(source, &moves[start..]).await?;
        let first = self.first_server(source).await?;
        let held = self.followed(&source);
        let from = held.clone().unwrap_or(Followed {
            key: first,
            log: None,
            generation: Generation(0),
            former: Vec::new(),
        });
        // Check all ballots before changing even the first handle. A fresh
        // space starts a new log, while an intact move keeps the old intervals.
        let custodian = self.clone();
        let mut appointed = Vec::new();
        for line in moves[start..]
            .iter()
            .flat_map(|step| {
                let installed = &step.installed.statement;
                [step.proposal.successor_changes(), installed.changes()]
            })
            .flatten()
        {
            let first = line.first().ok_or(Outcome::Malformed)?;
            let steps = line.since(&first).map_err(|_| Outcome::SignatureInvalid)?;
            appointed.push(steps.to_vec());
        }
        let (retired, now) = self
            .compute(move || {
                let mut current = source;
                let mut at = from;
                let mut retired = Spaces::new();
                for step in &moves[start..] {
                    if step.proposal.space != current {
                        return Err(Outcome::SignatureInvalid.into());
                    }
                    if let Some(binding) = &step.opening {
                        let (opened, _) =
                            rtk_delivery::opened_space(binding).map_err(|_| Outcome::Malformed)?;
                        if step.decision.statement.generation <= at.generation
                            || opened == current
                            || retired.contains_key(&opened)
                        {
                            return Err(Outcome::Fenced.into());
                        }
                        let left = at.step(current, step, &custodian)?;
                        at = Followed {
                            key: left.key,
                            log: left.log.clone(),
                            generation: left.generation,
                            former: Vec::new(),
                        };
                        retired.insert(current, left);
                        current = opened;
                    } else {
                        at = at.step(current, step, &custodian)?;
                    }
                }
                if current != space {
                    return Err(Outcome::SignatureInvalid.into());
                }
                Ok::<_, Error>((retired, at))
            })
            .await??;
        if retired.is_empty() && now.former.is_empty() {
            return Ok(GateAnswer::Done);
        }
        // The votes counted, so the successors' own key changes count from now on. One that
        // contradicts a change taken earlier is refused here, before any secret moves.
        for steps in appointed {
            self.adopt_keys(&steps).await?;
        }
        self.transact(|txn, durable| {
            let followed = &durable.state.meta.followed;
            if followed.get(&source) != held.as_ref()
                || retired
                    .keys()
                    .chain([&space])
                    .any(|id| *id != source && followed.contains_key(id))
            {
                return Err(Outcome::PolicyInputStale.into());
            }
            if !retired.is_empty() || held.as_ref() != Some(&now) {
                txn.meta_mut().followed.extend(retired.clone());
                txn.meta_mut().followed.insert(space, now.clone());
            }
            // A sequenced budget belongs to the creating log. It cannot follow an opening.
            let moving: Vec<_> = durable
                .state
                .handles
                .iter()
                .filter(|(_, record)| {
                    retired.contains_key(&record.space)
                        && record.bundle.policy.budget.mode
                            != rtk_secrets::budget::BudgetMode::Sequenced
                })
                .map(|(id, _)| *id)
                .collect();
            for id in moving {
                let record = txn.handle_mut(&id).ok_or(Outcome::NotFound)?;
                record.space = space;
                record.sequencer = Some(now.key);
                record.spend = None;
                record.feed = None;
            }
            let Some((end, _)) = now.former.last().copied() else {
                return Ok(());
            };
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
        if retired.is_empty() && held.as_ref() == Some(&now) {
            return Ok(GateAnswer::Done);
        }
        let mut followed = self
            .inner
            .followed
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        followed.extend(retired);
        followed.insert(space, now);
        drop(followed);
        rtk_env::log::note!(
            Info,
            rtk_env::log::Step::Custodian,
            "a space's secrets follow it to the server its members appointed"
        );
        Ok(GateAnswer::Done)
    }
}
