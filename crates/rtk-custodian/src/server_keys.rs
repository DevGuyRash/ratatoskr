//! Servers that replaced their keys (PRD §7.6). A custodian keeps the key that was installed and the
//! signed changes that lead on from it. Its caller brings the changes and decides nothing: each one
//! carries the signatures of the key before it and of its own, and where the installation names
//! independent witnesses, enough of them have to have signed the log under its new key.

use crate::{Custodian, Error, Result, protocol::GateAnswer};
use rtk_broker::{KeyNews, ServerKeyRotation};
use rtk_crypto::VerifyingKey;
use rtk_kt::TransparencyPublicKey;
use rtk_types::Outcome;

fn lock_failed<T>(poisoned: std::sync::PoisonError<T>) -> T {
    poisoned.into_inner()
}

impl Custodian {
    /// The key in use now by the server that once signed with `key`.
    pub(crate) fn newest_key(&self, key: VerifyingKey) -> VerifyingKey {
        let steps = self.inner.server_keys.read().unwrap_or_else(lock_failed);
        newest(&steps, key)
    }

    /// The key that signs now the log which once was signed with `key`.
    pub(crate) fn newest_log(&self, key: &TransparencyPublicKey) -> TransparencyPublicKey {
        let steps = self.inner.server_keys.read().unwrap_or_else(lock_failed);
        let mut key = key.clone();
        for _ in 0..steps.len() {
            let mut changes = steps.iter().map(ServerKeyRotation::verified);
            if let Some(step) = changes.find(|step| step.previous_log == key) {
                key = step.log.clone();
            }
        }
        key
    }

    /// Where the endpoint itself named the broker whose feed counts ([`Custodian::pin_own_feed`]), a
    /// secret comes in only with its space's server named, and as the one known for that space.
    pub(crate) fn check_named_server(
        &self,
        state: &crate::state::State,
        facts: &crate::protocol::AcceptFacts,
    ) -> Result<()> {
        if !self.feed_is_own() {
            return Ok(());
        }
        let named = facts.sequencer.ok_or_else(|| {
            Error::new(
                Outcome::PolicyInputStale,
                "nobody named the server of the secret's space",
            )
        })?;
        let named = self.newest_key(named);
        let mut held = state.handles.values();
        if held.any(|record| {
            record.space == facts.space
                && record
                    .sequencer
                    .is_some_and(|known| self.newest_key(known) != named)
        }) {
            return Err(Error::policy(
                "the secret's space is known here with another server",
            ));
        }
        Ok(())
    }

    /// Follow a server this custodian knows to the key it uses now. What its old key signs from
    /// here on is refused like anybody else's.
    pub(crate) async fn follow_keys(&self, news: &[u8]) -> Result<GateAnswer> {
        let refused = |reason| Error::new(Outcome::SignatureInvalid, reason);
        let news = KeyNews::decode(news).map_err(|_| Outcome::Malformed)?;
        let mut known: Vec<_> = self.feed_key()?.into_iter().collect();
        if let Some(partners) = self.inner.partners.get() {
            known.extend(partners.listed.iter().map(|(key, _)| self.newest_key(*key)));
        }
        known.extend(
            self.inner
                .followed
                .read()
                .unwrap_or_else(lock_failed)
                .values()
                .map(|at| at.key),
        );
        let home = self.feed_key()?;
        let pins = self.pins();
        let staleness = self.inner.bounds.kt_max_staleness();
        let now = self.now();
        let steps = self
            .compute(move || -> Result<Vec<ServerKeyRotation>> {
                let key = known
                    .into_iter()
                    .find(|key| news.line.since(key).is_ok())
                    .ok_or_else(|| refused("the change leads away from no server known here"))?;
                let steps = match pins.filter(|_| Some(key) == home) {
                    Some(pins) => news.follow(&key, &pins.origin, &pins.witnesses, now, staleness),
                    None => news.line.since(&key),
                }
                .map_err(|_| {
                    refused("the witnesses did not confirm the change of the server's key")
                })?;
                Ok(steps.to_vec())
            })
            .await??;
        self.adopt_keys(&steps).await?;
        Ok(GateAnswer::Done)
    }

    /// Record verified changes and carry over what was saved under the earlier keys, also what an
    /// older backup brought back. The same log goes on: cursors, stops and spends stay, and a
    /// delivery needs a fresh page under the new key before its next use.
    pub(crate) async fn adopt_keys(&self, steps: &[ServerKeyRotation]) -> Result<()> {
        if steps.is_empty() {
            return Ok(());
        }
        let steps = steps.to_vec();
        let all = self
            .transact(|txn, durable| {
                let mut all = durable.state.meta.server_keys.clone();
                for step in &steps {
                    let change = step.verified();
                    // A change back to a key that was left would make a circle of the line.
                    if newest(&all, change.broker) == change.previous {
                        return Err(Outcome::Fenced.into());
                    }
                    match all
                        .iter()
                        .find(|held| held.verified().previous == change.previous)
                    {
                        Some(held) if held == step => {}
                        // The old key's second change comes from whoever else holds it.
                        Some(_) => return Err(Outcome::Fenced.into()),
                        None => all.push(step.clone()),
                    }
                }
                for at in txn.meta_mut().followed.values_mut() {
                    at.key = newest(&all, at.key);
                }
                let handles: Vec<_> = durable.state.handles.keys().copied().collect();
                for id in handles {
                    let held = durable.state.handles.get(&id).ok_or(Outcome::NotFound)?;
                    let sequencer = held.sequencer.map(|key| newest(&all, key));
                    let reads = held.feed.as_ref().map(crate::feed::Progress::key);
                    let feed = reads.map(|key| newest(&all, key));
                    if sequencer == held.sequencer && feed == reads {
                        continue;
                    }
                    let record = txn.handle_mut(&id).ok_or(Outcome::NotFound)?;
                    record.sequencer = sequencer;
                    if let (Some(progress), Some(key)) = (record.feed.as_mut(), feed) {
                        progress.go_on_under(key, self.random());
                    }
                }
                txn.meta_mut().server_keys.clone_from(&all);
                Ok(all)
            })
            .await?;
        for at in self
            .inner
            .followed
            .write()
            .unwrap_or_else(lock_failed)
            .values_mut()
        {
            at.key = newest(&all, at.key);
        }
        *self.inner.server_keys.write().unwrap_or_else(lock_failed) = all;
        rtk_env::log::note!(
            Info,
            rtk_env::log::Step::Custodian,
            "follows a server under its new key, by changes that both keys signed, and asks for fresh pages for earlier deliveries"
        );
        Ok(())
    }
}

fn newest(steps: &[ServerKeyRotation], key: VerifyingKey) -> VerifyingKey {
    let changes = || steps.iter().map(ServerKeyRotation::verified);
    // Each key is left once. The count stops a line that leads back into itself.
    changes().fold(key, |key, _| {
        changes()
            .find(|change| change.previous == key)
            .map_or(key, |change| change.broker)
    })
}
