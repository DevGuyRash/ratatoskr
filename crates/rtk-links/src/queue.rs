//! The deposits of drop boxes on the broker (PRD §13.5, §13.8): what waits for its receiver, and
//! what its link was redeemed for.
//!
//! A deposit is either waiting (its ciphertext is stored and the space's queue names it) or
//! redeemed (a small record with the receipt; the ciphertext is gone). Whatever is refused,
//! withdrawn or lapsed leaves nothing behind, and everything that waits on a link ends with it.
//! No poster's request holds any of this: the receiver decides at its own pace, and the
//! redemption commits on the receiver's acceptance alone.
use crate::{
    Error, LinkVerb, Result,
    deposits::{
        DepositHead, DepositResult, DepositTask, MAX_INTRODUCTION, MAX_TASKS, SignedReceipt,
        request_of,
    },
    dropbox::{Deposit, DepositAcceptance, DepositCredential, DepositorAuthorization, lands_as},
    gateway::{PostPermit, PostRequest},
    machine::{ActionFacts, IpClass, LinkRecord, State},
    serving::{
        BrokerSigner, LinkStore, box_key, decode, encode, gate_key, record_receipt, row_key,
        uniform,
    },
};
use rtk_proto::{DedupKey, DeviceCertificate, Signed, SignedAnnotation, SignedHeader};
use rtk_store::{ApplyTxn, JournalApplier, JournalStore, StateTable, StoreResult};
use rtk_types::{DurationMs, LinkId, LinkLevel, Outcome, PrincipalId, SpaceId, Timestamp};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// The most deposits waiting on one link, so that one holder of a box's URL cannot fill the
/// host's storage.
pub const MAX_LINK_WAITING: usize = 8;
/// The most of them one depositor of a secret box has, so that no single one fills the box while
/// its receiver is away.
pub const MAX_DEPOSITOR_WAITING: usize = 2;
/// The most deposits waiting for one receiver in a space, so that no single member's boxes take
/// every place there is.
const MAX_RECEIVER_WAITING: usize = 256;
/// The most deposits waiting in one space, which bounds its queue record.
const MAX_SPACE_WAITING: usize = 1024;
/// How long plain content waits for its receiver, which screens it while the poster waits. A
/// secret waits for its receiver's custodian, for as long as the link lives.
const PLAIN_WAIT: DurationMs = DurationMs::from_secs(30);

/// What a poster sends to a drop box.
pub struct Posting {
    pub deposit: Deposit,
    /// For a secret box: the depositor's signature over exactly this deposit.
    pub authorization: Option<Signed<DepositorAuthorization>>,
    /// For a secret box: the depositor's own introduction, passed on unread.
    pub introduction: Option<serde_bytes::ByteBuf>,
}

/// What admits a posting.
#[derive(Clone, Copy)]
pub enum Admission<'a> {
    /// The bearer factor out of the box's sealed descriptor (L1, L2).
    Bearer {
        credential: &'a DepositCredential,
        /// Whether the depositor of a secret is one the log shows, that signed for it and is not
        /// revoked. This only keeps a new deposit out: one that is there stands.
        depositor_stands: bool,
    },
    /// The claim of the link's gateway, whose signature the caller verified (L3).
    Gateway {
        claim: &'a PostRequest,
        principal: PrincipalId,
    },
}

/// Where a deposit stands.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(
    clippy::large_enum_variant,
    reason = "one is made for each question asked and matched at once"
)]
pub enum Standing {
    /// It waits for its receiver.
    Waiting,
    /// The link was redeemed for it.
    Redeemed {
        redemption: u32,
        receipt: SignedReceipt,
        /// Where the receiver's message was sequenced, once it was.
        landed: Option<SignedAnnotation>,
    },
}

/// What became of a posting. An error in its place is a fault, never a verdict on the deposit or
/// its link, and means that this call queued nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
#[must_use]
#[allow(
    clippy::large_enum_variant,
    reason = "one is made for each posting and matched at once"
)]
pub enum PostResult {
    /// The deposit or its link does not allow it: nothing was queued.
    Refused,
    /// The commit failed: it may be in the queue.
    InDoubt,
    /// The deposit with this ID is there, from this call or an earlier one.
    Stands([u8; 32], Standing),
}

/// One waiting deposit in its space's queue.
#[derive(Clone, Serialize, Deserialize)]
struct Waiting {
    link: LinkId,
    receiver: PrincipalId,
    depositor: Option<PrincipalId>,
    secret: bool,
    digest: [u8; 32],
    ip: IpClass,
    posted: Timestamp,
    expires: Timestamp,
}

type Queue = BTreeMap<[u8; 32], Waiting>;

/// One redeemed deposit.
#[derive(Serialize, Deserialize)]
struct Redeemed {
    link: LinkId,
    receiver: PrincipalId,
    secret: bool,
    redemption: u32,
    receipt: SignedReceipt,
    acceptance: Signed<DepositAcceptance>,
    landed: Option<SignedAnnotation>,
}
impl Redeemed {
    fn standing(self) -> Standing {
        Standing::Redeemed {
            redemption: self.redemption,
            receipt: self.receipt,
            landed: self.landed,
        }
    }
}

fn tagged(domain: &str, value: &impl Serialize) -> StoreResult<DedupKey> {
    rtk_proto::tagged_digest(domain, value)
        .map(DedupKey)
        .map_err(|_| rtk_store::StoreError::Refused(Outcome::Malformed))
}
fn queue_key(space: SpaceId) -> StoreResult<DedupKey> {
    tagged("ratatoskr.link.deposit-queue/1", &space)
}
fn content_key(id: [u8; 32]) -> StoreResult<DedupKey> {
    tagged("ratatoskr.link.deposit-content/1", &id)
}
fn redeemed_key(id: [u8; 32]) -> StoreResult<DedupKey> {
    tagged("ratatoskr.link.deposit-redeemed/1", &id)
}

/// A gateway's post is named by its request, so that a repeated one is the same deposit.
fn gateway_key(claim: &PostRequest, gateway: PrincipalId) -> StoreResult<DedupKey> {
    tagged(
        "ratatoskr.gateway.post/1",
        &(claim.link, gateway, claim.request),
    )
}

async fn load_queue<T: ApplyTxn>(tx: &mut T, space: SpaceId) -> StoreResult<Queue> {
    Ok(tx
        .get_sequenced(StateTable::Registers, queue_key(space)?)
        .await?
        .map(|bytes| decode(&bytes))
        .transpose()?
        .unwrap_or_default())
}
async fn save_queue<T: ApplyTxn>(tx: &mut T, space: SpaceId, queue: &Queue) -> StoreResult<()> {
    if queue.is_empty() {
        tx.delete_sequenced(StateTable::Registers, queue_key(space)?)
            .await
    } else {
        tx.put_sequenced(StateTable::Registers, queue_key(space)?, encode(queue)?)
            .await
    }
}
/// Take every deposit `gone` names out of `queue`, with its ciphertext. True if there was one.
async fn drop_waiting<T: ApplyTxn>(
    tx: &mut T,
    queue: &mut Queue,
    gone: impl Fn(&Waiting) -> bool,
) -> StoreResult<bool> {
    let ids: Vec<_> = queue
        .iter()
        .filter(|(_, waiting)| gone(waiting))
        .map(|(id, _)| *id)
        .collect();
    for id in &ids {
        queue.remove(id);
        tx.delete_sequenced(StateTable::Registers, content_key(*id)?)
            .await?;
    }
    Ok(!ids.is_empty())
}

/// Everything that waits on `link` ends with it. Part of applying the link's end.
pub(crate) async fn end_waiting<T: ApplyTxn>(
    tx: &mut T,
    space: SpaceId,
    link: LinkId,
) -> StoreResult<()> {
    let mut queue = load_queue(tx, space).await?;
    if drop_waiting(tx, &mut queue, |waiting| waiting.link == link).await? {
        save_queue(tx, space, &queue).await?;
    }
    Ok(())
}

async fn load_redeemed<T: ApplyTxn>(tx: &mut T, id: [u8; 32]) -> StoreResult<Option<Redeemed>> {
    tx.get_sequenced(StateTable::Registers, redeemed_key(id)?)
        .await?
        .map(|bytes| decode(&bytes))
        .transpose()
}
async fn save_redeemed<T: ApplyTxn>(
    tx: &mut T,
    id: [u8; 32],
    redeemed: &Redeemed,
) -> StoreResult<()> {
    tx.put_sequenced(StateTable::Registers, redeemed_key(id)?, encode(redeemed)?)
        .await
}

/// When the first of the deposits that wait in `space` lapses, if any does. This only reads, so it
/// needs no lease: a broker asks it of every space before it wakes one.
pub async fn first_lapse<P: JournalApplier>(
    primary: &P,
    space: SpaceId,
) -> Result<Option<Timestamp>> {
    let mut tx = primary
        .begin_apply(
            rtk_store::JournalKind::Authority,
            rtk_proto::Scope::Space(space),
            None,
        )
        .await?;
    let queue = load_queue(&mut tx, space).await?;
    Ok(queue.values().map(|waiting| waiting.expires).min())
}

impl<P: JournalApplier, J: JournalStore> LinkStore<'_, P, J> {
    /// The space's queue without what lapsed, whose ciphertext this deletes.
    async fn queue(&self, tx: &mut P::ApplyTxn) -> Result<(Queue, bool)> {
        let now = self.clock.now();
        let mut queue = load_queue(tx, self.space).await?;
        let lapsed = drop_waiting(tx, &mut queue, |waiting| waiting.expires <= now).await?;
        Ok((queue, lapsed))
    }

    /// Queue a posting for its receiver. A deposit is named by its content (and one through a
    /// gateway by the gateway's request), so posting it again is the same deposit: the one still
    /// waiting, or the redemption it already had, which uses the link no second time, whatever
    /// has become of the link or the depositor since.
    pub async fn post_deposit(
        &self,
        posting: Posting,
        admission: Admission<'_>,
        ip: IpClass,
        facts: &ActionFacts,
        broker: &BrokerSigner<'_>,
    ) -> Result<PostResult> {
        if !facts.rate_allowed {
            return Err(Error::new(Outcome::Overloaded, "link rate limit"));
        }
        let Posting {
            deposit,
            authorization,
            introduction,
        } = posting;
        if introduction
            .as_ref()
            .is_some_and(|card| card.len() > MAX_INTRODUCTION)
        {
            return Ok(PostResult::Refused);
        }
        let Some(row) = self.find(deposit.link).await? else {
            return Ok(PostResult::Refused);
        };
        let declaration = row.declaration().clone();
        let level = declaration.level;
        let checked = deposit.clone();
        let checked = broker
            .compute
            .submit(move || {
                checked.check(&declaration)?;
                checked.digest()
            })?
            .await?;
        let Ok(digest) = checked else {
            return Ok(PostResult::Refused);
        };
        if deposit.secret != authorization.is_some()
            || deposit.secret != introduction.is_some()
            || authorization.as_ref().is_some_and(|authorization| {
                let a = &authorization.statement;
                a.link != deposit.link
                    || Some(a.depositor) != deposit.depositor
                    || a.digest != digest
            })
        {
            return Ok(PostResult::Refused);
        }
        let mut tx = self.current().await?;
        let now = self.clock.now();
        let Some(row) = tx
            .get_sequenced(StateTable::Registers, row_key(deposit.link))
            .await?
        else {
            return Ok(PostResult::Refused);
        };
        let row: LinkRecord = decode(&row)?;
        let (id, claimed, depositor_stands) = match admission {
            Admission::Bearer {
                credential,
                depositor_stands,
            } if row
                .deposit_credential()
                .is_some_and(|hash| credential.matches(&hash)) =>
            {
                (
                    tagged("ratatoskr.link.deposit-id/1", &(deposit.link, digest))?.0,
                    row.declaration().expiry,
                    depositor_stands,
                )
            }
            Admission::Gateway { claim, principal }
                if row.declaration().verb == LinkVerb::Post
                    && level == LinkLevel::L3
                    && claim.space == self.space
                    && claim.link == deposit.link
                    && claim.deposit_digest == digest
                    && claim.expiry > now
                    && claim.expiry <= row.declaration().expiry
                    && row
                        .declaration()
                        .gateway
                        .as_ref()
                        .is_some_and(|gateway| gateway.principal == principal) =>
            {
                (gateway_key(claim, principal)?.0, claim.expiry, true)
            }
            _ => return Ok(PostResult::Refused),
        };
        if let Some(redeemed) = load_redeemed(&mut tx, id).await? {
            crate::serving::begin_effect();
            return Ok(PostResult::Stands(id, redeemed.standing()));
        }
        let (mut queue, _) = self.queue(&mut tx).await?;
        if queue.contains_key(&id) {
            crate::serving::begin_effect();
            return Ok(PostResult::Stands(id, Standing::Waiting));
        }
        if !depositor_stands || row.check(facts, now).is_err() {
            return Ok(PostResult::Refused);
        }
        let on_link = queue
            .values()
            .filter(|waiting| waiting.link == deposit.link);
        let for_receiver = queue
            .values()
            .filter(|waiting| waiting.receiver == deposit.receiver)
            .count();
        if queue.len() >= MAX_SPACE_WAITING
            || for_receiver >= MAX_RECEIVER_WAITING
            || on_link.clone().count() >= MAX_LINK_WAITING
            || (deposit.secret
                && on_link
                    .filter(|waiting| waiting.depositor == deposit.depositor)
                    .count()
                    >= MAX_DEPOSITOR_WAITING)
        {
            return Err(Error::new(Outcome::Overloaded, "waiting deposits"));
        }
        queue.insert(
            id,
            Waiting {
                link: deposit.link,
                receiver: deposit.receiver,
                depositor: deposit.depositor,
                secret: deposit.secret,
                digest,
                ip,
                posted: now,
                expires: if deposit.secret {
                    claimed
                } else {
                    claimed.min(now.saturating_add(PLAIN_WAIT))
                },
            },
        );
        let task = DepositTask {
            id,
            declaration: row.declaration().clone(),
            deposit,
            authorization,
            introduction,
        };
        tx.put_sequenced(StateTable::Registers, content_key(id)?, encode(&task)?)
            .await?;
        save_queue(&mut tx, self.space, &queue).await?;
        crate::serving::begin_effect();
        let committed =
            tx.commit().await.is_ok() && rtk_env::failpoint!("links.after_deposit_commit").is_ok();
        Ok(match committed {
            true => PostResult::Stands(id, Standing::Waiting),
            false => PostResult::InDoubt,
        })
    }

    /// [`Self::post_deposit`] of a gateway: its device-signed claim names the ciphertext, and
    /// carries no reader's bearer. Refusals take the same time as every hidden answer.
    pub async fn post_through_gateway(
        &self,
        claim: Signed<PostRequest>,
        gateway: DeviceCertificate,
        deposit: Deposit,
        facts: &ActionFacts,
        broker: &BrokerSigner<'_>,
    ) -> Result<PostResult> {
        uniform(async {
            let principal = gateway.principal;
            let verified = broker
                .compute
                .submit(move || {
                    claim
                        .verify(&gateway.device_key)
                        .is_ok()
                        .then_some(claim.statement)
                })?
                .await?;
            let Some(claim) = verified else {
                return Ok(PostResult::Refused);
            };
            let ip = claim.ip;
            self.post_deposit(
                Posting {
                    deposit,
                    authorization: None,
                    introduction: None,
                },
                Admission::Gateway {
                    claim: &claim,
                    principal,
                },
                ip,
                facts,
                broker,
            )
            .await
        })
        .await
    }

    /// What the broker tells the gateway of a redeemed post.
    pub async fn post_permit(
        &self,
        request: PostRequest,
        redemption: u32,
        broker: &BrokerSigner<'_>,
    ) -> Result<Signed<PostPermit>> {
        let at = self.clock.now();
        let key = broker.key.clone();
        Ok(broker
            .compute
            .submit(move || {
                Signed::sign(
                    PostPermit {
                        request,
                        redemption,
                        at,
                    },
                    &key,
                )
            })?
            .await??)
    }

    /// Where the deposit `id` stands: `None` once it was refused, withdrawn or lapsed.
    pub async fn deposit_standing(&self, id: [u8; 32]) -> Result<Option<Standing>> {
        let mut tx = self.current().await?;
        if let Some(redeemed) = load_redeemed(&mut tx, id).await? {
            return Ok(Some(redeemed.standing()));
        }
        let now = self.clock.now();
        Ok(load_queue(&mut tx, self.space)
            .await?
            .get(&id)
            .filter(|waiting| waiting.expires > now)
            .map(|_| Standing::Waiting))
    }

    /// Where the post of `gateway` stands that `claim` names, whose signature the caller verified.
    pub async fn gateway_standing(
        &self,
        claim: &PostRequest,
        gateway: PrincipalId,
    ) -> Result<Option<Standing>> {
        self.deposit_standing(gateway_key(claim, gateway)?.0).await
    }

    /// What waits for `receiver`, oldest first within a link and every link in turn, so that a
    /// full box never hides another one's deposits. This also deletes what lapsed.
    pub async fn waiting_deposits(&self, receiver: PrincipalId) -> Result<Vec<DepositHead>> {
        let mut tx = self.current().await?;
        let (queue, lapsed) = self.queue(&mut tx).await?;
        if lapsed {
            save_queue(&mut tx, self.space, &queue).await?;
            tx.commit().await?;
        }
        let mut waiting: Vec<_> = queue
            .into_iter()
            .filter(|(_, waiting)| waiting.receiver == receiver)
            .collect();
        waiting.sort_by_key(|(id, waiting)| (waiting.posted, *id));
        let mut turns: BTreeMap<LinkId, usize> = BTreeMap::new();
        let mut ordered: Vec<_> = waiting
            .into_iter()
            .map(|(id, waiting)| {
                let turn = turns.entry(waiting.link).or_default();
                *turn += 1;
                (*turn, id, waiting)
            })
            .collect();
        ordered.sort_by_key(|(turn, _, waiting)| (*turn, waiting.posted));
        Ok(ordered
            .into_iter()
            .take(MAX_TASKS)
            .map(|(_, id, waiting)| DepositHead {
                id,
                link: waiting.link,
                secret: waiting.secret,
                expires: waiting.expires,
            })
            .collect())
    }

    /// Delete what lapsed, for a space whose boxes nobody asks about any more.
    pub async fn drop_lapsed(&self) -> Result<()> {
        let mut tx = self.current().await?;
        let (queue, lapsed) = self.queue(&mut tx).await?;
        if lapsed {
            save_queue(&mut tx, self.space, &queue).await?;
            tx.commit().await?;
        }
        Ok(())
    }

    /// The waiting deposit `id` for its receiver.
    pub async fn waiting_deposit(
        &self,
        receiver: PrincipalId,
        link: LinkId,
        id: [u8; 32],
    ) -> Result<DepositTask> {
        let mut tx = self.current().await?;
        let now = self.clock.now();
        let queue = load_queue(&mut tx, self.space).await?;
        if queue.get(&id).is_none_or(|waiting| {
            waiting.link != link || waiting.receiver != receiver || waiting.expires <= now
        }) {
            return Err(Error::hidden());
        }
        let bytes = tx
            .get_sequenced(StateTable::Registers, content_key(id)?)
            .await?
            .ok_or_else(Error::hidden)?;
        Ok(decode(&bytes)?)
    }

    /// Take the deposit `id` out of the queue: `receiver` refuses it, or, with `None`, its poster
    /// no longer waits for it. False if it does not wait.
    pub async fn withdraw_deposit(
        &self,
        receiver: Option<PrincipalId>,
        id: [u8; 32],
    ) -> Result<bool> {
        let mut tx = self.current().await?;
        let (mut queue, _) = self.queue(&mut tx).await?;
        if queue
            .get(&id)
            .is_none_or(|waiting| receiver.is_some_and(|receiver| waiting.receiver != receiver))
        {
            return Ok(false);
        }
        queue.remove(&id);
        tx.delete_sequenced(StateTable::Registers, content_key(id)?)
            .await?;
        save_queue(&mut tx, self.space, &queue).await?;
        tx.commit().await?;
        Ok(true)
    }

    /// Redeem the link for the deposit `id` on its receiver's acceptance: the redemption, its
    /// `link-redeemed` receipt and the end of the wait commit together. Whether the poster is
    /// still there makes no difference. A deposit whose link no longer serves is refused, and
    /// nothing of it stays.
    pub async fn accept_deposit(
        &self,
        id: [u8; 32],
        acceptance: Signed<DepositAcceptance>,
        receiver: DeviceCertificate,
        facts: &ActionFacts,
        broker: &BrokerSigner<'_>,
    ) -> Result<DepositResult> {
        let key = receiver.device_key;
        let acceptance = broker
            .compute
            .submit(move || {
                acceptance.verify(&key)?;
                Ok::<_, Error>(acceptance)
            })?
            .await??;
        let link = acceptance.statement.link;
        let mut tx = self.current().await?;
        if let Some(redeemed) = load_redeemed(&mut tx, id).await? {
            if redeemed.link != link || redeemed.receiver != receiver.principal {
                return Err(Error::hidden());
            }
            return Ok(DepositResult::Redeemed {
                redemption: redeemed.redemption,
                receipt: Box::new(redeemed.receipt),
            });
        }
        let now = self.clock.now();
        let (mut queue, lapsed) = self.queue(&mut tx).await?;
        let Some(waiting) = queue.get(&id).cloned() else {
            if lapsed {
                save_queue(&mut tx, self.space, &queue).await?;
                tx.commit().await?;
            }
            return Ok(DepositResult::Refused(Outcome::NotFound));
        };
        if waiting.receiver != receiver.principal
            || waiting.link != link
            || acceptance.statement
                != DepositAcceptance::expected(link, waiting.digest, waiting.depositor, &receiver)
        {
            return Err(Error::denied());
        }
        let mut row: LinkRecord = decode(
            &tx.get_sequenced(StateTable::Registers, row_key(link))
                .await?
                .ok_or_else(Error::hidden)?,
        )?;
        let redeemed = row.redeem(waiting.ip, facts, now);
        queue.remove(&id);
        tx.delete_sequenced(StateTable::Registers, content_key(id)?)
            .await?;
        if let Err(error) = redeemed {
            save_queue(&mut tx, self.space, &queue).await?;
            tx.commit().await?;
            return Ok(DepositResult::Refused(error.outcome));
        }
        if row.state(now) != State::Live {
            // Used up: nothing else that waits on it can be redeemed.
            tx.delete(box_key(link)).await?;
            drop_waiting(&mut tx, &mut queue, |waiting| waiting.link == link).await?;
        }
        save_queue(&mut tx, self.space, &queue).await?;
        let receipt = record_receipt(&mut tx, &row, waiting.ip, now, broker).await?;
        tx.put_sequenced(StateTable::Registers, row_key(link), encode(&row)?)
            .await?;
        tx.put(gate_key(link), encode(&row.serving_gate())?).await?;
        let redemption = row.redemptions();
        save_redeemed(
            &mut tx,
            id,
            &Redeemed {
                link,
                receiver: receiver.principal,
                secret: waiting.secret,
                redemption,
                receipt: receipt.clone(),
                acceptance,
                landed: None,
            },
        )
        .await?;
        tx.commit().await?;
        Ok(DepositResult::Redeemed {
            redemption,
            receipt: Box::new(receipt),
        })
    }

    /// Record where the message of the redeemed deposit `id` was sequenced, if it is one a
    /// deposit may become.
    pub async fn land_deposit(
        &self,
        id: [u8; 32],
        receiver: &DeviceCertificate,
        header: &SignedHeader,
        annotation: SignedAnnotation,
        broker: &BrokerSigner<'_>,
    ) -> Result<()> {
        let mut tx = self.current().await?;
        let mut redeemed = load_redeemed(&mut tx, id)
            .await?
            .ok_or_else(Error::hidden)?;
        let h = header.verify(&receiver.device_key)?;
        let a = annotation.verify(&broker.key.verifying_key())?;
        if redeemed.receiver != receiver.principal
            || h.sender_device != receiver.device
            || h.space != self.space
            || h.request_id != request_of(id)
            || !lands_as(h, redeemed.secret)
            || a.space != self.space
            || a.seq.0 == 0
            || a.header_digest != header.digest()?
            || redeemed
                .landed
                .as_ref()
                .is_some_and(|landed| *landed != annotation)
        {
            return Err(Error::hidden());
        }
        redeemed.landed = Some(annotation);
        save_redeemed(&mut tx, id, &redeemed).await?;
        tx.commit().await?;
        Ok(())
    }
}
