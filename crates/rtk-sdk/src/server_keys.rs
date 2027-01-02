//! Servers that replaced their keys (§7.6, §7.7). One place decides, for every server this endpoint
//! deals with, which key is in use now and what an older one's signature still counts for.
//!
//! A change is taken by the one rule of [`KeyNews::follow`], which partner servers and custodians
//! go by too, and it is taken once: a second one from the same key comes from whoever else holds
//! that key and moves nobody. From then on a
//! signature of the old key counts in two cases only. This endpoint had already taken the thing in
//! before the change, or the change itself says that the key had vouched for it
//! ([`rtk_broker::cut`]). For everything else the server has to answer again under its present key.

use rtk_broker::cut::{CutItem, CutProof, CutQuery, Vouched};
use rtk_broker::{
    KeyChange, KeyNews, PinnedLog, ServerKeyRotation, ServerLog, succession::Installed,
};
use rtk_crypto::VerifyingKey;
use rtk_proto::{Signed, SignedAnnotation, Statement};
use rtk_types::{HasOutcome, Outcome, Seq, SpaceId};
use std::sync::OnceLock;

use crate::endpoint::{Ctx, TrustAnchors};
use crate::store::{Tx, seq_key};
use crate::{Endpoint, Result, SdkError};

/// A verified change, by the key it retired.
const CHANGES: &str = "server-key-change";
/// A position that a retired key had vouched for, as its change says.
const VOUCHED: &str = "server-key-vouched";
/// What the server showed for a position it was asked about, to hand on to another server. Empty
/// where no replaced key had vouched for it.
const PATHS: &str = "server-key-vouched-path";
/// What the home server last showed of its key changes, for the custodians this endpoint feeds.
const NEWS: &str = "server-key-news";
/// The log of a server that members appointed, by the key it installed itself with (§18.4).
const LOGS: &str = "appointed-server-log";
/// A position to ask the server about, because a retired key signed what was shown for it.
const ASKED: &str = "server-key-asked";

/// What the endpoint trusts. It follows its server's signed changes while it runs: each one adds
/// the anchors that hold from then on, and nobody has to start the endpoint again.
pub(crate) struct Trust {
    pinned: TrustAnchors,
    next: OnceLock<Box<Trust>>,
}

impl Trust {
    pub(crate) fn new(pinned: TrustAnchors) -> Self {
        Self {
            pinned,
            next: OnceLock::new(),
        }
    }

    fn follow(&self, change: &KeyChange) {
        let mut last = self;
        while let Some(next) = last.next.get() {
            last = next;
        }
        if last.pinned.broker != change.previous || last.pinned.kt.vrf != change.vrf {
            return;
        }
        let mut pinned = last.pinned.clone();
        pinned.broker = change.broker;
        // The log may have been pinned after its own change already.
        if pinned.kt.log_key == change.previous_log {
            pinned.kt.log_key = change.log.clone();
        }
        // A second caller lost to the same change.
        let _ = last.next.set(Box::new(Self::new(pinned)));
    }
}

impl std::ops::Deref for Trust {
    type Target = TrustAnchors;

    fn deref(&self) -> &TrustAnchors {
        let mut last = self;
        while let Some(next) = last.next.get() {
            last = next;
        }
        &last.pinned
    }
}

/// What a server's changes are held against: the home's log as it is pinned, and for a server that
/// members appointed (§18.4) the one it signed when it took over. The same witnesses count for both.
fn pinned_log<'a>(kt: &'a crate::KtTrust, appointed: Option<&'a Appointed>) -> PinnedLog<'a> {
    let (origin, key) = match appointed {
        None => (kt.origin.as_str(), Some(&kt.log_key)),
        Some(Appointed(None)) => ("", None),
        Some(Appointed(Some(log))) => (log.origin.as_str(), Some(&log.key)),
    };
    PinnedLog {
        origin,
        key,
        witnesses: &kt.witnesses,
    }
}

/// What an appointed server signed of its log, where this endpoint holds that.
struct Appointed(Option<ServerLog>);

impl Appointed {
    /// The one that is known by `key` now.
    fn known_by(tx: &Tx<'_>, key: VerifyingKey) -> Result<Self> {
        let earlier = led_to(tx, key)?.into_iter().map(|change| change.previous);
        for key in earlier.chain([key]) {
            if let Some(log) = tx.get(LOGS, &key.to_bytes())? {
                return Ok(Self(Some(log)));
            }
        }
        Ok(Self(None))
    }
}

fn change_from(tx: &Tx<'_>, key: &VerifyingKey) -> Result<Option<KeyChange>> {
    Ok(tx
        .get::<ServerKeyRotation>(CHANGES, &key.to_bytes())?
        .map(|step| step.verified().clone()))
}

/// The key in use now by the server that once signed with `key`.
pub(crate) fn newest(tx: &Tx<'_>, key: VerifyingKey) -> Result<VerifyingKey> {
    let mut key = key;
    while let Some(change) = change_from(tx, &key)? {
        key = change.broker;
    }
    Ok(key)
}

/// A connection file's pins, as the server's signed changes moved them since it was written.
pub(crate) fn present(
    tx: &Tx<'_>,
    mut listed: crate::provision::Connection,
) -> Result<crate::provision::Connection> {
    while let Some(change) = change_from(tx, &listed.broker.broker)? {
        listed.broker.broker = change.broker;
        // The log may have been pinned after its own change already, as in [`Trust::follow`].
        if listed.kt.log_key == change.previous_log {
            listed.kt.log_key = change.log;
        }
    }
    Ok(listed)
}

/// The changes that led to `key`, oldest first.
pub(crate) fn led_to(tx: &Tx<'_>, key: VerifyingKey) -> Result<Vec<KeyChange>> {
    let all: Vec<_> = tx
        .scan::<ServerKeyRotation>(CHANGES, &[])?
        .into_iter()
        .map(|(_, step)| step.verified().clone())
        .collect();
    let mut found = Vec::new();
    let mut key = key;
    while let Some(change) = all.iter().find(|change| change.broker == key) {
        key = change.previous;
        found.push(change.clone());
    }
    found.reverse();
    Ok(found)
}

/// Take `steps`, which [`KeyNews::follow`] or [`rtk_broker::KeyLine::since`] checked.
/// Whether any of them was new.
pub(crate) fn take(tx: &Tx<'_>, steps: &[ServerKeyRotation]) -> Result<bool> {
    let mut any = false;
    for step in steps {
        let change = step.verified();
        match change_from(tx, &change.previous)? {
            Some(held) if held == *change => {}
            Some(_) => {
                rtk_env::log::note!(
                    Warn,
                    rtk_env::log::Step::Session,
                    "refused a second change of a server key that was already replaced"
                );
                return Err(SdkError::Outcome(Outcome::Fenced));
            }
            // A change back to a key that was left would make a circle of the line.
            None if newest(tx, change.broker)? == change.previous => {
                return Err(SdkError::Outcome(Outcome::Fenced));
            }
            None => {
                tx.put(CHANGES, &change.previous.to_bytes(), step)?;
                any = true;
            }
        }
    }
    Ok(any)
}

/// What a proposal to move a space says of key changes (§18.4), held against what this endpoint
/// followed itself. The former server may have changed its key and been lost while this device was
/// away, so that nobody but the proposal can bring the change. The caller's transaction keeps it
/// only if the whole proposal holds.
///
/// Where the organization has independent witnesses they alone tell two changes of one key apart,
/// and the server that could show their signatures is gone. There a person has to bring the change.
pub(crate) fn follow_proposed(
    ctx: &Ctx<'_>,
    space: SpaceId,
    proposal: &rtk_broker::succession::Proposal,
) -> Result<()> {
    let known = newest(ctx.tx, crate::sequencer::key(ctx, space)?)?;
    if let Some(line) = proposal.previous_changes() {
        let steps = line.since(&known).map_err(|_| Outcome::Fenced)?.to_vec();
        if !steps.is_empty() {
            let witnesses = match crate::sequencer::partner(ctx.tx, space)? {
                // Without the list nobody can say who watches that log.
                Some(partner) => crate::partner::find(ctx.tx, partner.org)?
                    .is_none_or(|listed| !listed.kt.witnesses.is_member_operated()),
                None => !ctx.inner.trust.kt.witnesses.is_member_operated(),
            };
            if witnesses {
                return Err(rtk_broker::succession::HistoryGap::ServerKey.into());
            }
        }
        // Every step of the line, so that one which contradicts an earlier change is refused too.
        let first = line.first().ok_or(Outcome::Malformed)?;
        take(
            ctx.tx,
            line.since(&first).map_err(|_| Outcome::SignatureInvalid)?,
        )?;
    }
    require_uncontradicted(ctx.tx, proposal.successor_changes())?;
    Ok(())
}

/// A new vote names the server by the key it has now. One given before the change stays good.
pub(crate) fn require_present(tx: &Tx<'_>, successor: VerifyingKey) -> Result<()> {
    if newest(tx, successor)? != successor {
        return Err(Outcome::PolicyStaleSyncRequired.into());
    }
    Ok(())
}

/// None of `lines` changes a key that this endpoint followed elsewhere. Nothing is taken from them.
pub(crate) fn require_uncontradicted<'a>(
    tx: &Tx<'_>,
    lines: impl IntoIterator<Item = &'a rtk_broker::KeyLine>,
) -> Result<()> {
    for line in lines {
        let first = line.first().ok_or(Outcome::Malformed)?;
        for step in line.since(&first).map_err(|_| Outcome::SignatureInvalid)? {
            let change = step.verified();
            if change_from(tx, &change.previous)?.is_some_and(|held| held != *change) {
                return Err(Outcome::Fenced.into());
            }
        }
    }
    Ok(())
}

/// The members appointed this successor, so its changes count from now on.
pub(crate) fn take_appointed<'a>(
    tx: &Tx<'_>,
    lines: impl IntoIterator<Item = &'a rtk_broker::KeyLine>,
) -> Result<()> {
    for line in lines {
        let first = line.first().ok_or(Outcome::Malformed)?;
        take(
            tx,
            line.since(&first).map_err(|_| Outcome::SignatureInvalid)?,
        )?;
    }
    Ok(())
}

/// The appointed server took over: its changes until then count, and its log for those after it.
pub(crate) fn take_installed(tx: &Tx<'_>, installed: &Installed) -> Result<()> {
    take_appointed(tx, installed.changes())?;
    // Whoever took one of its keys later cannot name another log.
    if Appointed::known_by(tx, installed.2)?.0.is_none() {
        tx.put(LOGS, &installed.2.to_bytes(), &installed.4)?;
    }
    Ok(())
}

/// The changes that led to `key`, as this endpoint can show them on.
pub(crate) fn line_to(tx: &Tx<'_>, key: VerifyingKey) -> Result<rtk_broker::KeyLine> {
    let mut steps = Vec::new();
    for change in led_to(tx, key)? {
        steps.extend(tx.get::<ServerKeyRotation>(CHANGES, &change.previous.to_bytes())?);
    }
    Ok(rtk_broker::KeyLine::new(steps))
}

/// What this endpoint can vouch for of the keys that `servers` replaced, for a comparison of
/// signed histories. It goes by what it holds itself and by what the servers had proven to it.
pub(crate) fn replaced(
    ctx: &Ctx<'_>,
    space: SpaceId,
    servers: impl IntoIterator<Item = VerifyingKey>,
    positions: std::ops::RangeInclusive<u64>,
) -> Result<rtk_broker::cut::Replaced> {
    let mut replaced = rtk_broker::cut::Replaced::default();
    for key in servers {
        replaced.changes.extend(led_to(ctx.tx, key)?);
    }
    if replaced.changes.is_empty() {
        return Ok(replaced);
    }
    for seq in positions.map(Seq) {
        let held = crate::receive::shown(ctx.tx, space, seq)?;
        for change in &replaced.changes {
            let proven = ctx
                .tx
                .get::<CutItem>(VOUCHED, &vouched_key(&change.previous, space, seq))?;
            let own = held
                .as_ref()
                .filter(|held| held.verify(&change.previous).is_ok())
                .map(|held| CutItem::of(&held.statement));
            if let Some(item) = proven.or(own) {
                replaced
                    .vouched
                    .insert((change.previous.to_bytes(), seq), item);
            }
        }
    }
    Ok(replaced)
}

/// Whether this endpoint knows that `change`'s old key had vouched for `item`: it holds that very
/// item at that position itself, or it was shown the path to the root the change signs.
fn vouched(ctx: &Ctx<'_>, change: &KeyChange, item: &CutItem) -> Result<bool> {
    if let Some(held) = crate::receive::shown(ctx.tx, item.space, item.seq)?
        && CutItem::of(&held.statement) == *item
    {
        return Ok(true);
    }
    Ok(ctx
        .tx
        .get::<CutItem>(
            VOUCHED,
            &vouched_key(&change.previous, item.space, item.seq),
        )?
        .is_some_and(|known| known == *item))
}

fn vouched_key(retired: &VerifyingKey, space: SpaceId, seq: Seq) -> Vec<u8> {
    [retired.to_bytes().as_slice(), &seq_key(space, seq)].concat()
}

/// The key that `annotation` counts under, of the server that `key` once named: the one in use now,
/// or a replaced one that had vouched for exactly this position.
pub(crate) fn of_annotation(
    ctx: &Ctx<'_>,
    key: VerifyingKey,
    annotation: &SignedAnnotation,
) -> Result<VerifyingKey> {
    let present = newest(ctx.tx, key)?;
    if annotation.verify(&present).is_ok() {
        return Ok(present);
    }
    for change in led_to(ctx.tx, present)? {
        if annotation.verify(&change.previous).is_err() {
            continue;
        }
        let item = CutItem::of(&annotation.statement);
        if vouched(ctx, &change, &item)? {
            return Ok(change.previous);
        }
        return Err(SdkError::RetiredSigner {
            space: item.space,
            seq: item.seq,
        });
    }
    // Nobody's: the caller's own check refuses it.
    Ok(present)
}

/// The key that `signed`, something this endpoint had checked and kept, was signed with. Never for
/// what somebody shows now: a thief of a replaced key can sign that today.
pub(crate) fn of_kept<T: Statement>(
    tx: &Tx<'_>,
    key: VerifyingKey,
    signed: &Signed<T>,
) -> Result<VerifyingKey> {
    let present = newest(tx, key)?;
    if signed.verify(&present).is_ok() {
        return Ok(present);
    }
    Ok(led_to(tx, present)?
        .into_iter()
        .map(|change| change.previous)
        .find(|former| signed.verify(former).is_ok())
        .unwrap_or(present))
}

/// What proves to somebody who holds no copy of `annotation`'s space that the annotation counts, if
/// its sequencer replaced the key that signed it. `None` until the sequencer has been asked, which
/// the next session does ([`tell_asked`]).
pub(crate) fn paths(ctx: &Ctx<'_>, annotation: &SignedAnnotation) -> Result<Option<Vec<CutProof>>> {
    let signer = crate::sequencer::key_of(ctx, annotation)?;
    if newest(ctx.tx, signer)? == signer {
        return Ok(Some(Vec::new()));
    }
    let of = &annotation.statement;
    let paths = ctx
        .tx
        .get::<Vec<CutProof>>(PATHS, &seq_key(of.space, of.seq))?;
    if paths.is_none() {
        ask(ctx, of.space, of.seq)?;
    }
    Ok(paths)
}

/// Wake the session for what [`paths`] did not know.
pub(crate) fn tell_asked(ctx: &Ctx<'_>, space: SpaceId) {
    rtk_env::log::note!(
        Info,
        rtk_env::log::Step::Session,
        "asking what a replaced key had vouched for, to show it to others",
        space
    );
    ctx.inner.changes.send_modify(|n| *n = n.wrapping_add(1));
}

/// [`paths`], as a send carries them to another server.
pub(crate) fn shown_to_others(
    ctx: &Ctx<'_>,
    annotation: &SignedAnnotation,
) -> Result<Option<Vec<u8>>> {
    let Some(paths) = paths(ctx, annotation)? else {
        tell_asked(ctx, annotation.statement.space);
        return Ok(None);
    };
    Ok(Some(match paths.as_slice() {
        [] => Vec::new(),
        paths => rtk_codec::to_vec(&paths)?,
    }))
}

/// The next session asks about this position ([`crate::BrokerClient::confirm_asked`]).
pub(crate) fn ask(ctx: &Ctx<'_>, space: SpaceId, seq: Seq) -> Result<()> {
    if ctx.tx.scan::<(SpaceId, Seq)>(ASKED, &[])?.len() < rtk_broker::cut::PATHS {
        ctx.tx.put(ASKED, &seq_key(space, seq), &(space, seq))?;
    }
    Ok(())
}

impl Endpoint {
    /// What this endpoint trusts now, with the keys it followed its server to.
    pub fn present_trust(&self) -> TrustAnchors {
        (*self.inner.trust).clone()
    }

    /// Whether `key` is the home server's: the one in use now, or an earlier one that this endpoint
    /// followed it from since it was opened.
    pub fn is_home_server(&self, key: &VerifyingKey) -> bool {
        std::iter::successors(Some(&self.inner.trust), |trust| {
            trust.next.get().map(Box::as_ref)
        })
        .any(|trust| trust.pinned.broker == *key)
    }

    /// Continue under the keys that this endpoint has already followed its server to.
    pub(crate) async fn resume_server_keys(&self) -> Result<()> {
        let pinned = self.inner.trust.broker;
        let steps = self
            .run(move |ctx| {
                let newest = newest(ctx.tx, pinned)?;
                let mut steps = led_to(ctx.tx, newest)?;
                let from = steps.iter().position(|change| change.previous == pinned);
                Ok(from.map_or_else(Vec::new, |from| steps.split_off(from)))
            })
            .await?;
        for change in &steps {
            self.inner.trust.follow(change);
        }
        Ok(())
    }

    /// Keep what the home server shows of its changes, once its challenge was checked.
    pub(crate) async fn keep_key_news(&self, news: Vec<u8>) -> Result<()> {
        self.run(move |ctx| ctx.tx.put(NEWS, b"home", &serde_bytes::ByteBuf::from(news)))
            .await
    }

    /// The home server's changes with its log's witnessed head, to show to a part of the
    /// installation that keeps pins of its own. None where the server never changed its keys.
    pub async fn server_key_news(&self) -> Result<Option<Vec<u8>>> {
        self.run(|ctx| {
            Ok(ctx
                .tx
                .get::<serde_bytes::ByteBuf>(NEWS, b"home")?
                .map(serde_bytes::ByteBuf::into_vec))
        })
        .await
    }

    /// Follow the partner `org`'s server by what it shows beside its public log. Its people's
    /// administrator signed the pins this starts from, and its log's witnesses are those the list
    /// names. For one that members `appointed` to a space of that org it starts from the key they
    /// voted for (§18.4).
    pub(crate) async fn follow_partner_keys(
        &self,
        org: rtk_types::OrgId,
        appointed: Option<VerifyingKey>,
        news: Vec<u8>,
    ) -> Result<()> {
        let news = KeyNews::decode(&news).map_err(|_| Outcome::SignatureInvalid)?;
        let steps = self
            .run_changed(move |ctx| {
                let listed = crate::partner::find(ctx.tx, org)?.ok_or(Outcome::NotAdmitted)?;
                let server = appointed.unwrap_or(listed.broker.broker);
                let appointed = appointed
                    .map(|key| Appointed::known_by(ctx.tx, key))
                    .transpose()?;
                let steps = news
                    .follow(
                        &server,
                        &pinned_log(&listed.kt, appointed.as_ref()),
                        ctx.now,
                        ctx.bounds()?.kt_max_staleness(),
                    )
                    .map_err(|_| Outcome::SignatureInvalid)?;
                take(ctx.tx, steps)?;
                // What came under the new key before this waits to be judged again.
                crate::receive::retry_waiting(ctx)?;
                Ok(steps.len())
            })
            .await?;
        rtk_env::log::note!(
            Info,
            rtk_env::log::Step::Session,
            "followed a partner's server to its new key, by a change that both keys signed",
            org,
            steps
        );
        Ok(())
    }

    /// Follow the signed key changes of the server that this endpoint knows by `pinned`, its home or
    /// one that members appointed (§18.4). It sends them to whoever connects with an older pin.
    /// The answer names the key it uses now, or refuses a line that doesn't lead there.
    pub(crate) async fn follow_server_keys(
        &self,
        pinned: VerifyingKey,
        news: &[u8],
    ) -> Result<VerifyingKey> {
        let news = KeyNews::decode(news).map_err(|_| Outcome::SignatureInvalid)?;
        let kt = self.inner.trust.kt.clone();
        let home = self.is_home_server(&pinned);
        let steps = self
            .run_changed(move |ctx| {
                let appointed = (!home)
                    .then(|| Appointed::known_by(ctx.tx, pinned))
                    .transpose()?;
                let steps = news
                    .follow(
                        &pinned,
                        &pinned_log(&kt, appointed.as_ref()),
                        ctx.now,
                        ctx.bounds()?.kt_max_staleness(),
                    )
                    .map_err(|error| {
                        rtk_env::log::note!(
                            Warn,
                            rtk_env::log::Step::Session,
                            "the server uses another key, and what it shows for the change doesn't prove it. Ask its operator, who can hand you the signed change for `rtkd server follow-keys`",
                            outcome = error.outcome()
                        );
                        SdkError::Outcome(Outcome::SignatureInvalid)
                    })?
                    .to_vec();
                take(ctx.tx, &steps)?;
                Ok(steps)
            })
            .await?;
        for step in &steps {
            self.inner.trust.follow(step.verified());
        }
        if !steps.is_empty() {
            rtk_env::log::note!(
                Info,
                rtk_env::log::Step::Session,
                "followed the server to its new key, by a change that both keys signed",
                steps = steps.len()
            );
        }
        Ok(steps.last().map_or(pinned, |step| step.verified().broker))
    }

    /// Take signed changes of any server that somebody brought as a file or in a list: this
    /// organization's own after a stopped daemon was moved, or a partner's. `pinned` is the key
    /// that was trusted until now.
    pub async fn take_server_changes(
        &self,
        pinned: VerifyingKey,
        line: rtk_broker::KeyLine,
    ) -> Result<VerifyingKey> {
        let steps = self
            .run_changed(move |ctx| {
                let steps = line
                    .since(&pinned)
                    .map_err(|_| Outcome::SignatureInvalid)?
                    .to_vec();
                take(ctx.tx, &steps)?;
                Ok(steps)
            })
            .await?;
        for step in &steps {
            self.inner.trust.follow(step.verified());
        }
        Ok(steps.last().map_or(pinned, |step| step.verified().broker))
    }

    /// Take the changes that came with the installed connection file.
    pub async fn take_installed_changes(
        &self,
        installed: &crate::provision::RemoteBrokerProvision,
    ) -> Result<()> {
        let line = rtk_broker::KeyLine::new(installed.server_rotations.clone());
        if let Some(first) = line.first() {
            self.take_server_changes(first, line).await?;
        }
        Ok(())
    }

    /// The home server's changes that this endpoint has followed, oldest first, for the parts of an
    /// installation that keep pins of their own (a custodian, a gateway, a service).
    pub async fn server_key_line(&self) -> Result<rtk_broker::KeyLine> {
        let present = self.inner.trust.broker;
        self.run(move |ctx| line_to(ctx.tx, present)).await
    }

    /// Keep what the server showed about positions that a replaced key had vouched for.
    async fn keep_vouched(&self, space: SpaceId, proofs: Vec<CutProof>) -> Result<()> {
        self.run_changed(move |ctx| {
            for proof in &proofs {
                let Some(change) = change_from(ctx.tx, &proof.retired)? else {
                    continue;
                };
                let vouched = proof
                    .verify(&change)
                    .map_err(|_| Outcome::SignatureInvalid)?;
                let Vouched::Item(item) = vouched else {
                    continue;
                };
                if item.space != space {
                    return Err(Outcome::TargetMismatch.into());
                }
                ctx.tx
                    .put(VOUCHED, &vouched_key(&proof.retired, space, item.seq), item)?;
                let key = seq_key(space, item.seq);
                let mut paths = ctx
                    .tx
                    .get::<Vec<CutProof>>(PATHS, &key)?
                    .unwrap_or_default();
                if !paths.contains(proof) {
                    paths.push(proof.clone());
                    ctx.tx.put(PATHS, &key, &paths)?;
                }
            }
            Ok(())
        })
        .await
    }
}

impl crate::BrokerClient {
    /// Runs beside every session, so that what waits for the server's word gets it by itself.
    pub(crate) async fn keep_vouched(&self) {
        let mut status = self.status();
        let mut changes = self.endpoint.changes();
        loop {
            if status
                .wait_for(crate::client::ClientStatus::in_session)
                .await
                .is_err()
            {
                return;
            }
            changes.borrow_and_update();
            if let Err(error) = self.confirm_asked().await {
                rtk_env::log::note!(
                    Debug,
                    rtk_env::log::Step::Session,
                    "the server has not said yet what its replaced key had vouched for",
                    outcome = error.outcome()
                );
            }
            if changes.changed().await.is_err() {
                return;
            }
        }
    }

    /// Ask about everything that waits for it. What the server doesn't know stays refused.
    pub(crate) async fn confirm_asked(&self) -> Result<()> {
        let asked = self
            .endpoint
            .run(|ctx| ctx.tx.scan::<(SpaceId, Seq)>(ASKED, &[]))
            .await?;
        let only = self.successor_space;
        let mut spaces = std::collections::BTreeMap::<_, Vec<_>>::new();
        for (_, (space, seq)) in asked {
            spaces.entry(space).or_default().push(seq);
        }
        for (space, positions) in spaces {
            // The server that goes on with the space answers, also for the ones before it.
            // For the record of a space that goes on as a group that is the group's server.
            let holder = self
                .endpoint
                .run(move |ctx| {
                    let archive = crate::succession::archive(ctx.tx, space)?;
                    Ok(archive.map_or(space, |(holder, ..)| holder))
                })
                .await?;
            if match only {
                Some(only) => only != holder,
                None => self.endpoint.uses_space_session(space).await?,
            } {
                continue;
            }
            let answered = positions.clone();
            match self.confirm_retired(space, positions).await {
                Ok(()) => {}
                Err(error) if error.outcome() == Outcome::NotFound => {}
                Err(error) => return Err(error),
            }
            self.endpoint
                .run_changed(move |ctx| {
                    for seq in &answered {
                        let key = seq_key(space, *seq);
                        ctx.tx.delete(ASKED, &key)?;
                        // Nothing to show is an answer too, and nobody asks again.
                        if !ctx.tx.exists(PATHS, &key)? {
                            ctx.tx.put(PATHS, &key, &Vec::<CutProof>::new())?;
                        }
                    }
                    Ok(())
                })
                .await?;
        }
        Ok(())
    }

    /// Ask the server which of `positions` a key it replaced had vouched for, so that what was
    /// signed with it can be checked here. Called for a [`SdkError::RetiredSigner`].
    pub async fn confirm_retired(&self, space: SpaceId, positions: Vec<Seq>) -> Result<()> {
        for page in positions.chunks(rtk_broker::cut::PATHS) {
            let answer = self
                .domain_request(
                    rtk_proto::caps::SIGNATURE_BINDING
                        .parse()
                        .map_err(|_| SdkError::Invalid("capability"))?,
                    rtk_broker::cut::VOUCHED.into(),
                    CutQuery {
                        space,
                        positions: page.to_vec(),
                    },
                )
                .await?;
            let proofs: Vec<CutProof> = rtk_codec::from_slice(&answer.body)?;
            self.endpoint.keep_vouched(space, proofs).await?;
        }
        Ok(())
    }
}
