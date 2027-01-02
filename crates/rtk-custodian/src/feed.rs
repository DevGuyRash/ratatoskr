//! The custodian's authority-journal reader (§3.9, §7.11, §19). The carrier
//! signs the transport request as a member. It supplies neither the challenge,
//! the journal prefix, the space, the verifying key nor the time of the read.
use crate::{
    Custodian,
    error::{Error, Result},
    protocol::GateAnswer,
    state::{HandleRecord, LedgerEvent},
};
use rtk_crypto::VerifyingKey;
use rtk_proto::{
    Signed,
    endpoint_feeds::{FeedQuery, FeedSnapshot, verified},
};
use rtk_types::{Outcome, Received, SecretHandleId, Seq, Timestamp, Uptime};
use serde::{Deserialize, Serialize};

/// Per delivery, so a later arrival always starts at the beginning, even
/// when another device or generation has already read this space.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct Progress {
    key: VerifyingKey,
    next: FeedQuery,
    log: Seq,
    read: Option<Received>,
    complete: bool,
    /// Who may do what in the space, and what is stopped, as far as it was read (§7.11 step 3).
    #[serde(default)]
    evidence: crate::evidence::Step,
}
impl Progress {
    /// Who signs the pages of it.
    pub(crate) fn key(&self) -> VerifyingKey {
        self.key
    }

    /// The same log goes on under `key`: what was read stays read, and the next page is asked for
    /// anew.
    pub(crate) fn go_on_under(&mut self, key: VerifyingKey, nonce: [u8; 32]) {
        if self.key != key {
            self.key = key;
            self.complete = false;
            self.next.nonce = nonce;
        }
    }

    /// The last complete read, including the uptime needed to judge its age.
    pub(crate) fn complete_read(&self) -> Option<Received> {
        self.read.filter(|_| self.complete)
    }

    pub(crate) fn authority(&self) -> Option<&crate::evidence::Authority> {
        self.evidence.authority.as_ref().filter(|_| self.complete)
    }

    /// The same delivery at the successor `key`, whose log goes on after `end`. The stops seen so
    /// far stay. Everything else is asked anew.
    pub(crate) fn moved(self, key: VerifyingKey, end: Seq, nonce: [u8; 32]) -> Self {
        let watch = self.evidence.watch.map(|watch| watch.until(end));
        let evidence = crate::evidence::Step::new(watch);
        Self {
            key,
            next: FeedQuery {
                control_after: Some(evidence.after),
                nonce,
                cursors: vec![],
                ..self.next
            },
            log: self.log.min(end),
            read: None,
            complete: false,
            evidence,
        }
    }
}

/// Only the maker can advance this clock. The exact policy names the
/// recipient, device and original custodian even across key replacement.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Carried {
    pub gift: rtk_proto::SecretGift,
    pub binding: [u8; 32],
    pub read: Option<Received>,
    pub ended: bool,
}

impl Carried {
    pub fn observe(
        &mut self,
        policy: &rtk_secrets::policy::UsePolicy,
        signed: &Signed<rtk_proto::SecretProof>,
        (now, up): (Timestamp, Uptime),
    ) -> Result<()> {
        let key = policy
            .carry_key
            .as_deref()
            .ok_or(Outcome::SignatureInvalid)?;
        let proof = signed.verify(key).map_err(|_| Outcome::SignatureInvalid)?;
        // Whoever carries it, this is the maker's own word on this very gift, and as old as it says.
        if proof.gift != self.gift || proof.binding != self.binding {
            return Err(Outcome::SignatureInvalid.into());
        }
        if proof.end.is_some() {
            self.ended = true;
            return Ok(());
        }
        if self.ended {
            return Err(Outcome::SecretUseDenied { reason: None }.into());
        }
        rtk_secrets::budget::check_freshness(proof.as_of, now, policy.revocation_freshness)?;
        if self.read.is_none_or(|prior| prior.at() < proof.as_of) {
            self.read = Some(Received::new(proof.as_of, now, up));
        }
        Ok(())
    }
}

pub(crate) struct Partners {
    pub home: rtk_types::OrgId,
    pub listed: Vec<(VerifyingKey, crate::KeyPins)>,
}

impl Custodian {
    /// Report the host's decision about the signed list (§18.1). No gate call
    /// can change this judgment or install trust.
    pub fn partner_refusal(&self, outcome: Option<Outcome>) {
        *self
            .inner
            .partner_refusal
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = outcome;
    }

    /// Only the custodian host installs these, after checking its organization's
    /// signed list. A change or withdrawal takes effect at the next start.
    pub fn pin_partners(
        &self,
        home: rtk_types::OrgId,
        listed: Vec<(VerifyingKey, crate::KeyPins)>,
    ) -> Result<()> {
        let own = self.feed_key()?.ok_or(Outcome::PolicyInputStale)?;
        for (i, (key, pins)) in listed.iter().enumerate() {
            if *key == own
                || pins.root.org() == home
                || listed[..i]
                    .iter()
                    .any(|(k, p)| k == key || p.root.org() == pins.root.org())
            {
                return Err(Error::denied("ambiguous partner broker or organization"));
            }
        }
        self.inner
            .partners
            .set(Partners { home, listed })
            .map_err(|_| Error::denied("partner list already installed"))
    }

    // The delivery's asserted sequencer is only a selector. A partner cannot
    // advance even the first cursor without the completed admission below.
    fn reader_key(&self, record: &HandleRecord, home: VerifyingKey) -> Result<VerifyingKey> {
        if record.sequencer.is_none() && self.feed_is_own() {
            return Err(Outcome::PolicyInputStale.into());
        }
        let key = self.newest_key(record.sequencer.unwrap_or(home));
        // Of a space that moved, only the successor speaks, and nobody else for the successor.
        if let Some(followed) = self.followed(&record.space) {
            return if key == followed.key {
                Ok(key)
            } else {
                Err(Outcome::NotAdmitted.into())
            };
        }
        if key != home
            && !self
                .inner
                .partners
                .get()
                .is_some_and(|p| p.listed.iter().any(|(k, _)| self.newest_key(*k) == key))
        {
            return Err(Outcome::NotAdmitted.into());
        }
        Ok(key)
    }

    /// Pin the installed server at startup and carry saved deliveries, including
    /// those restored from an older backup, through its signed changes (§7.6).
    /// This is the same log. Keep cursors, stops and spends, but require a fresh
    /// response signed by the new key before allowing another use.
    pub async fn pin_feed_history(
        &self,
        key: VerifyingKey,
        history: &[rtk_broker::ServerKeyRotation],
    ) -> Result<()> {
        self.follow_history(key, history).await?;
        self.pin_feed(key)
    }

    /// Take the signed changes that lead to `key`, this organization's server or a partner's, from
    /// a file or list that the installation trusts. At process setup only.
    pub async fn follow_history(
        &self,
        key: VerifyingKey,
        history: &[rtk_broker::ServerKeyRotation],
    ) -> Result<()> {
        if history.is_empty() {
            return Ok(());
        }
        let steps = history.to_vec();
        let history = steps.clone();
        self.compute(move || {
            rtk_broker::ServerKeyRotation::predecessors(key, None, history.iter())
        })
        .await?
        .map_err(|_| Error::new(Outcome::SignatureInvalid, "server rotation history"))?;
        self.adopt_keys(&steps).await
    }

    /// Pin at process setup only. There is no gate request for changing trust.
    pub fn pin_feed(&self, key: VerifyingKey) -> Result<()> {
        // After a key change either end of it may be what is installed.
        if self.newest_key(*self.inner.feed_key.get_or_init(|| key)) != self.newest_key(key) {
            return Err(Error::denied("conflicting authority feed keys"));
        }
        Ok(())
    }

    /// As [`Self::pin_feed`], on the word of the endpoint, for the broker that the endpoint runs
    /// itself. It speaks only for spaces named as its own when their secrets came in.
    pub fn pin_own_feed(&self, key: VerifyingKey) -> Result<()> {
        self.pin_feed(key)?;
        self.inner
            .feed_is_own
            .store(true, std::sync::atomic::Ordering::Release);
        Ok(())
    }

    pub(crate) fn feed_is_own(&self) -> bool {
        self.inner
            .feed_is_own
            .load(std::sync::atomic::Ordering::Acquire)
    }

    pub(crate) fn feed_key(&self) -> Result<Option<VerifyingKey>> {
        if let Some(key) = self.inner.feed_key.get() {
            return Ok(Some(self.newest_key(*key)));
        }
        // An isolated installation never falls back to gate timestamps,
        // even if its conformance class is temporarily withheld.
        if self.inner.apart.load(std::sync::atomic::Ordering::Acquire) && !self.takes_named_keys() {
            return Err(Outcome::PolicyInputStale.into());
        }
        Ok(None)
    }

    pub(crate) async fn standing(
        &self,
        proof: &Signed<rtk_proto::SecretProof>,
    ) -> Result<GateAnswer> {
        self.transact(|txn, _| {
            let handle = proof.statement.gift.handle;
            let record = txn.handle(&handle).ok_or(Outcome::NotFound)?;
            let prior = record.carried.as_ref().ok_or(Outcome::SignatureInvalid)?;
            let mut carried = prior.clone();
            carried.observe(&record.bundle.policy, proof, (self.now(), self.uptime()))?;
            if &carried != prior {
                txn.handle_mut(&handle).ok_or(Outcome::NotFound)?.carried = Some(carried);
            }
            Ok(GateAnswer::Done)
        })
        .await
    }

    pub(crate) fn check_feed(&self, record: &HandleRecord, now: Timestamp) -> Result<()> {
        if record.bundle.policy.carry_key.is_some() {
            let carried = record.carried.as_ref().ok_or(Outcome::PolicyInputStale)?;
            if carried.ended {
                return Err(Outcome::SecretUseDenied { reason: None }.into());
            }
            self.check_age(carried.read, record, now)?;
        }
        let Some(key) = self.feed_key()? else {
            return if record.feed.is_none() && record.carried.is_none() {
                Ok(())
            } else {
                Err(Outcome::PolicyInputStale.into())
            };
        };
        let key = self.reader_key(record, key)?;
        let at = record
            .feed
            .as_ref()
            .filter(|p| p.key == key)
            .and_then(Progress::complete_read);
        self.check_age(at, record, now)
    }

    /// Whether what was read of a secret's end is recent enough for a use of it. Neither a clock that
    /// was set back nor a restart makes it younger.
    fn check_age(
        &self,
        read: Option<Received>,
        record: &HandleRecord,
        now: Timestamp,
    ) -> Result<()> {
        let bound = record.bundle.policy.revocation_freshness;
        let read = read.ok_or(Outcome::PolicyInputStale)?;
        rtk_secrets::budget::check_freshness(read.at(), now, bound)?;
        if !read.is_fresh(now, self.uptime(), bound) {
            return Err(Outcome::PolicyInputStale.into());
        }
        Ok(())
    }

    pub(crate) async fn feed_query(
        &self,
        handle: SecretHandleId,
        scheduled: bool,
    ) -> Result<GateAnswer> {
        let Some(key) = self.feed_key()? else {
            return Ok(GateAnswer::Done);
        };
        self.transact(|txn, durable| {
            let record = txn.handle(&handle).ok_or(Outcome::NotFound)?;
            if record
                .bundle
                .pair
                .as_ref()
                .is_some_and(|p| p.proof.statement.second == handle)
            {
                return Ok(GateAnswer::Done);
            }
            let Some(envelope) = record.envelope.as_ref().filter(|_| !record.revoked) else {
                return Ok(GateAnswer::Done);
            };
            let key = self.reader_key(record, key)?;
            if let Some(progress) = &record.feed {
                if progress.key != key {
                    return Err(Outcome::PolicyInputStale.into());
                }
                // Only a complete, verified pair of heads starts the clock.
                // Foreground callers and partial pages never wait for a round.
                let now = self.now();
                if scheduled
                    && progress.complete
                    && let Some(read) = progress.read
                    && read.is_fresh(
                        now,
                        self.uptime(),
                        rtk_types::DurationMs::from_millis(
                            record.bundle.policy.revocation_freshness.as_millis() / 2,
                        ),
                    )
                {
                    return Ok(GateAnswer::Done);
                }
                return Ok(GateAnswer::Feed(progress.next.clone()));
            }
            // What was seen of the space for another of its secrets holds for this one.
            let watch = durable
                .state
                .handles
                .values()
                .filter(|other| other.space == record.space)
                .filter_map(|other| other.feed.as_ref())
                .filter(|progress| progress.key == key)
                .filter_map(|progress| progress.evidence.watch.as_ref())
                .max_by_key(|watch| watch.through)
                .cloned();
            let evidence = crate::evidence::Step::new(watch);
            let next = FeedQuery {
                control_after: Some(evidence.after),
                device: envelope.device,
                spaces: vec![record.space],
                nonce: self.random(),
                cursors: vec![],
            };
            let log = record
                .authority
                .as_ref()
                .filter(|a| a.statement.space == record.space)
                .map_or(Seq(0), |a| a.statement.after);
            txn.handle_mut(&handle).ok_or(Outcome::NotFound)?.feed = Some(Progress {
                key,
                next: next.clone(),
                log,
                read: None,
                complete: false,
                evidence,
            });
            Ok(GateAnswer::Feed(next))
        })
        .await
    }

    pub(crate) async fn apply_feed(
        &self,
        handle: SecretHandleId,
        bytes: Vec<u8>,
        admission: Option<Box<Signed<rtk_proto::admission::AdmissionReceipt>>>,
        openings: Option<Box<rtk_proto::custody::Openings>>,
    ) -> Result<GateAnswer> {
        let home = self.feed_key()?.ok_or(Outcome::PolicyInputStale)?;
        let (key, partner, query, recipient, before) = self
            .read(|state, _| {
                let record = state.handles.get(&handle).ok_or(Outcome::NotFound)?;
                let key = self.reader_key(record, home)?;
                let progress = record
                    .feed
                    .as_ref()
                    .filter(|p| p.key == key)
                    .ok_or(Outcome::PolicyInputStale)?;
                let recipient = self
                    .inner
                    .keys
                    .local_recipient(&record.bundle.policy)?
                    .principal;
                Ok((
                    key,
                    key != home && self.followed(&record.space).is_none(),
                    progress.next.clone(),
                    recipient,
                    progress.evidence.clone(),
                ))
            })
            .await?;
        let org = self.inner.partners.get().map(|p| p.home);
        let at = self.now();
        let (page, evidence) = self
            .compute(move || -> Result<_> {
                if partner {
                    let receipt = admission.as_ref().ok_or(Outcome::NotAdmitted)?;
                    let [space] = query.spaces.as_slice() else {
                        return Err(Outcome::NotAdmitted.into());
                    };
                    let permission =
                        rtk_proto::admission::verified(receipt, &home, &key, recipient, *space)?
                            .ok_or(Outcome::NotAdmitted)?;
                    if Some(permission.org) != org || permission.device != query.device {
                        return Err(Outcome::NotAdmitted.into());
                    }
                } else if admission.is_some() {
                    return Err(Outcome::NotAdmitted.into());
                }
                let signed: Signed<FeedSnapshot> = rtk_codec::from_slice(&bytes)?;
                // A competing reader may have advanced the challenge before
                // we read it above. As in the commit check below, refuse the
                // old page as stale so the carrier can ask once more. Only
                // the pinned sequencer can give that answer for this reader.
                if signed.statement.nonce != query.nonce
                    && signed.statement.device == query.device
                    && signed.statement.spaces == query.spaces
                {
                    signed.verify(&key).map_err(|_| Outcome::SignatureInvalid)?;
                    return Err(Outcome::PolicyInputStale.into());
                }
                let page = verified(&signed, &query, &key)?;
                // This reader needs both heads over the entire requested
                // prefix. The SDK can also ingest a single head separately.
                if let Some(feeds) = &page.feeds {
                    let heads = &feeds.statement;
                    let position = page
                        .cursors
                        .iter()
                        .try_fold(0u64, |sum, c| sum.checked_add(c.position))
                        .ok_or(Outcome::SignatureInvalid)?;
                    if heads
                        .revocation_head
                        .is_none_or(|(head, _)| head.position != position)
                        || heads.revocation_head != heads.burn_head
                    {
                        return Err(Outcome::SignatureInvalid.into());
                    }
                }
                let page = signed.statement;
                // Without it no use is admitted. Revocations on the same page count all the same.
                let kept = before.clone().unproven();
                let evidence = match (&page.custody, openings, page.spaces.first()) {
                    (Some(head), Some(shown), Some(space)) if page.feeds.is_some() => {
                        match crate::evidence::Authority::read(
                            *space,
                            query.device,
                            head,
                            *shown,
                            before,
                            query.control_after.unwrap_or_default(),
                            at,
                        ) {
                            Ok(evidence) => evidence,
                            Err(error) => {
                                rtk_env::log::note!(
                                    Refused,
                                    rtk_env::log::Step::Custodian,
                                    "the space's signed grants and stops do not hold; its secrets wait",
                                    outcome = error.outcome
                                );
                                kept
                            }
                        }
                    }
                    _ => kept,
                };
                Ok((page, evidence))
            })
            .await??;
        let read = page
            .feeds
            .as_ref()
            .and_then(|s| s.statement.revocation_head.map(|(_, at)| at));
        let now = self.now();
        let (answer, ended) = self
            .transact(|txn, durable| {
                let record = txn.handle_mut(&handle).ok_or(Outcome::NotFound)?;
                let policy = &record.bundle.policy;
                let progress = record.feed.as_mut().ok_or(Outcome::PolicyInputStale)?;
                // Another delivery, page or refresh may have won during verification.
                if progress.key != key || progress.next.nonce != page.nonce {
                    return Err(Outcome::PolicyInputStale.into());
                }
                // A closed space still supplies a complete revocation journal.
                // Only a log length can renew the time of the last proven read.
                if let (Some(at), Some(&(_, log))) = (read, page.logs.first()) {
                    if log < progress.log
                        || progress.read.is_some_and(|old| at < old.at())
                        || at.is_ahead_of(now)
                    {
                        return Err(Outcome::PolicyInputStale.into());
                    }
                    progress.read = Some(Received::new(at.min(now), now, self.uptime()));
                    progress.log = log;
                }
                progress.complete = read.is_some() && !evidence.more;
                progress.next.control_after = Some(evidence.after);
                progress.evidence.clone_from(&evidence);
                progress.next.nonce = self.random();
                progress.next.cursors.clone_from(&page.cursors);
                let mut end = None;
                for r in &page.revoked_secrets {
                    if (r.handle == handle || record.twin == Some(r.handle))
                        && r.issuer == policy.creator
                        && r.space == record.space
                    {
                        match r.through {
                            None => {
                                end = Some(LedgerEvent::Revocation);
                                break;
                            }
                            Some(g) if g >= policy.generation => end = Some(LedgerEvent::Rotation),
                            Some(_) => {}
                        }
                    }
                }
                if let Some(event) = end {
                    let through = if matches!(event, LedgerEvent::Rotation) {
                        policy.generation
                    } else {
                        rtk_types::Generation(u64::MAX)
                    };
                    if txn
                        .pending(&handle)
                        .is_some_and(|p| p.bundle.policy.generation <= through)
                    {
                        txn.remove_pending(handle);
                    }
                    self.end_held(txn, &durable.state, handle, event, now)?;
                    return Ok((GateAnswer::Done, Some(through)));
                }
                // Both envelopes have the same recipients, device, creator and space.
                // This very journal prefix was checked for both handles above.
                let progress = progress.clone();
                if let Some(other) = record.twin {
                    let pair = record.bundle.pair.clone();
                    let companion = txn.handle_mut(&other).ok_or(Outcome::PolicyInputStale)?;
                    if pair.is_none() || companion.bundle.pair != pair {
                        return Err(Outcome::PolicyInputStale.into());
                    }
                    companion.feed = Some(progress.clone());
                }
                Ok((
                    if progress.complete {
                        GateAnswer::Done
                    } else {
                        GateAnswer::Feed(progress.next.clone())
                    },
                    None,
                ))
            })
            .await?;
        #[cfg(feature = "remote-custodian")]
        if let Some(through) = ended {
            self.cancel_entries(handle, |g| g <= through).await;
        }
        #[cfg(feature = "adapter-platform")]
        if let Some(through) = ended {
            self.retire_platform(handle, through).await?;
        }
        #[cfg(not(feature = "adapter-platform"))]
        let _ = ended;
        Ok(answer)
    }
}
