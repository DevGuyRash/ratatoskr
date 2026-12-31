//! Redemption of join and enrollment tickets at the broker (PRD §13.5, §13.8;
//! docs/notes/join-links.md).
//!
//! A redeemer opened the ticket box locally and `POST`s a [`TicketSubmission`]: the bearer
//! credential from inside the box and a redemption its device signed. A valid one reserves one of
//! the uses the ticket has left, and the same redemption is answered alike from then on, so a lost
//! response is retried with the same bytes. When every use is reserved or taken, anybody else gets
//! the uniform not-found. The creator authorizes an Add or consumes an enrollment. A guest reservation
//! stays revocable until the membership journal commits the Add. Most tickets have one use.
//!
//! The broker learns who redeemed and what it already knew about the link. What the two parties
//! hand each other (`claim` and `reply`) is opaque here and authenticates itself to its recipient.
use crate::{
    Error, LinkVerb, Result,
    machine::{ActionFacts, IpClass, LinkRecord, State},
    serving::{
        BrokerSigner, LinkStore, box_key, decode, encode, gate_key, key, record_receipt, row_key,
        uniform,
    },
    ticket::{Redemption, TicketCredential},
    wire::ConsumeTicket,
};
use rtk_crypto::{ComputePool, KeyClass, StatementClass};
use rtk_proto::{DedupKey, KeyPackageRef, Signed, Statement};
use rtk_store::{ApplyTxn, JournalApplier, JournalStore, StateTable, StoreResult};
use rtk_types::*;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use zeroize::{Zeroize, Zeroizing};

/// A redeemer that holds a session with the broker redeems over it: `Signed<TicketSubmission>`; the
/// reply is a [`TicketAnswer`]. It is the redemption `POST` for a device the broker has already
/// authenticated.
pub const REDEEM: &str = "link.ticket-redeem";
/// A partner forwards only the signed route and an opaque submission.
/// First ask without a body for the issuer's signed, per-process HPKE key.
pub const RELAY: &str = "link.ticket-relay";
const RELAY_INFO: &[u8] = b"ratatoskr.link.ticket-relay/1";

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TicketRoute {
    pub issuer: OrgId,
    pub broker: rtk_proto::BrokerId,
    pub nonce: [u8; 32],
}

#[derive(Clone, Serialize, Deserialize)]
pub struct TicketKey {
    pub route: TicketRoute,
    pub key: rtk_crypto::X25519Public,
}

impl Statement for TicketKey {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.link.ticket-key/1", KeyClass::Broker)
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct TicketRelay {
    pub route: TicketRoute,
    pub sealed: Option<rtk_crypto::HpkeEnvelope>,
}

impl Statement for TicketRelay {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.link.ticket-relay/1", KeyClass::Device)
    }
}

impl TicketRelay {
    pub fn seal(
        route: TicketRoute,
        issuer: &rtk_crypto::VerifyingKey,
        answer: &Signed<TicketKey>,
        submission: &TicketSubmission,
    ) -> Result<Self> {
        let key = answer.verify(issuer)?;
        if key.route != route || route.broker != rtk_proto::BrokerId::from_key(issuer) {
            return Err(Error::denied());
        }
        let sealed = rtk_crypto::hpke_seal(
            &key.key,
            RELAY_INFO,
            &rtk_codec::to_vec(&route)?,
            &submission.encode()?,
        )?;
        Ok(Self {
            route,
            sealed: Some(sealed),
        })
    }

    pub fn open(&self, secret: &rtk_crypto::X25519Secret) -> Result<TicketSubmission> {
        let body = self.sealed.as_ref().ok_or_else(Error::hidden)?;
        let plain =
            rtk_crypto::hpke_open(secret, RELAY_INFO, &rtk_codec::to_vec(&self.route)?, body)?;
        TicketSubmission::decode(&plain)
    }
}

/// The creating device asks which reservations wait for it: `Signed<TicketPoll>`; the reply is a
/// `Vec<TicketTask>`, in the order of their exchanges, and empty after the last.
pub const POLL: &str = "link.ticket-poll";
/// The creating device consumes a reserved ticket: `Signed<TicketConsume>`; the reply is empty.
pub const CONSUME: &str = "link.ticket-consume";
/// The creating device leaves the answer for a redeemer whose use it consumed:
/// `Signed<TicketReply>`; the reply is empty.
pub const ANSWER: &str = "link.ticket-answer";
/// The creating device lets a redeemer go and frees the ticket: `Signed<TicketRefuse>`; the reply is
/// a `bool`, and `false` if only the link's end keeps that device out.
pub const REFUSE: &str = "link.ticket-refuse";

/// The media type of a [`TicketAnswer`].
pub const ANSWER_CONTENT: &str = "application/vnd.ratatoskr.ticket-answer";
/// The most a claim or a reply carries.
pub const MAX_CLAIM: usize = 64 * 1024;
/// The most device keys one ticket refuses. Its creator ends a link that would need more.
const MAX_REFUSED: usize = 64;
/// The most reservations one space keeps waiting for their creators.
const MAX_WAITING: usize = 256;
/// The most reservations one poll returns.
const MAX_TASKS: usize = 8;
/// The body of a redemption `POST`. Never logged: it carries the sealed Biscuit presentation.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TicketSubmission {
    credential: String,
    /// Legacy clear forwarding is refused. A remote guest uses TicketRelay.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub partner: Option<(rtk_types::OrgId, rtk_proto::BrokerId)>,
    pub redemption: Signed<Redemption>,
    /// Who redeems, for the creator, which may never have met them: a joining device's identity,
    /// or an enrolling device's presentation of the ticket inside the box (§4.2).
    #[serde(with = "serde_bytes")]
    pub claim: Vec<u8>,
}
impl Statement for TicketSubmission {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.link.ticket-redeem/1", KeyClass::Device)
    }
}
impl Drop for TicketSubmission {
    fn drop(&mut self) {
        self.credential.zeroize();
    }
}
impl TicketSubmission {
    pub fn new(
        credential: &TicketCredential,
        redemption: Signed<Redemption>,
        claim: Vec<u8>,
        rng: &mut dyn rtk_crypto::Rng,
    ) -> Result<Self> {
        let proof = Self::presentation(&redemption, &claim)?;
        let credential = credential.present(proof, rng)?;
        Ok(Self {
            partner: None,
            credential: credential.expose_for_redemption().to_string(),
            redemption,
            claim,
        })
    }
    fn presentation(redemption: &Signed<Redemption>, claim: &[u8]) -> Result<[u8; 32]> {
        if claim.len() > MAX_CLAIM {
            return Err(Error::hidden());
        }
        rtk_proto::tagged_digest(
            "ratatoskr.link.ticket-presentation/1",
            &(redemption, rtk_crypto::sha256(claim)),
        )
        .map_err(|_| Error::hidden())
    }
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>> {
        Ok(Zeroizing::new(rtk_codec::to_vec(self)?))
    }
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let limits = rtk_codec::Limits {
            max_size: MAX_CLAIM + 4096,
            max_depth: 8,
            max_seq_len: MAX_CLAIM,
        };
        rtk_codec::from_slice_with_limits(bytes, limits).map_err(|_| Error::hidden())
    }
    pub fn credential(&self) -> Result<TicketCredential> {
        TicketCredential::parse(&self.credential).map_err(|_| Error::hidden())
    }
}

/// What the holder of a reservation is told.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TicketAnswer {
    /// The ticket is reserved for this device and its creator has not decided. The broker alone
    /// says until when: the exchange is over for both sides at that time.
    Reserved { until: Timestamp },
    /// Only the authenticated holder of a consumed enrollment can learn this. Its
    /// creator was lost before an answer arrived. A principal may already exist.
    OutcomeUnknown,
    /// The creator consumed it. An enrollment gets its approval here, once it is made; a join
    /// continues in the exchange its redemption opened.
    Consumed {
        #[serde(with = "serde_bytes")]
        reply: Option<Vec<u8>>,
    },
}

macro_rules! statement {
    ($name:ty, $domain:literal) => {
        impl Statement for $name {
            fn statement_class(&self) -> StatementClass {
                StatementClass::new($domain, KeyClass::Device)
            }
        }
    };
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TicketPoll {
    pub space: SpaceId,
    /// The exchange the last page ended with. Reservations wait as long as their creator's human
    /// takes, so the first ones must not hide the rest.
    pub after: Option<RequestId>,
}
statement!(TicketPoll, "ratatoskr.link.ticket-poll/1");
/// One reservation waiting for its creator's decision.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TicketTask {
    pub redemption: Signed<Redemption>,
    #[serde(with = "serde_bytes")]
    pub claim: Vec<u8>,
    /// When the exchange is over, as its redeemer is told.
    pub until: Timestamp,
    /// Which reservation of this redemption it is ([`ConsumeTicket::turn`]).
    pub turn: u64,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TicketConsume {
    /// A restored endpoint asks only whether this exact use already committed.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub check_only: bool,
    pub consume: Signed<ConsumeTicket>,
    #[serde(with = "serde_bytes")]
    pub reply: Option<Vec<u8>>,
}
statement!(TicketConsume, "ratatoskr.link.ticket-consume/1");
/// What an enrolled device fetches. It may follow the consumption: a principal is made only after
/// the use of its ticket is certain, because nobody can unmake it (§13.8).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TicketReply {
    pub space: SpaceId,
    pub redemption: Redemption,
    #[serde(with = "serde_bytes")]
    pub reply: Vec<u8>,
}
statement!(TicketReply, "ratatoskr.link.ticket-answer/1");
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TicketRefuse {
    pub space: SpaceId,
    pub redemption: Redemption,
    /// Whether the device is kept out of the link from now on. Nobody decided about one whose
    /// creator never answered, so it may redeem again.
    pub bar: bool,
    /// Which reservation of the redemption is let go ([`ConsumeTicket::turn`]). A bar is about the
    /// device, and ends whatever it holds.
    #[serde(default, skip_serializing_if = "rtk_proto::compat::is_zero")]
    pub turn: u64,
}
statement!(TicketRefuse, "ratatoskr.link.ticket-refuse/1");

/// How long a use of a ticket stays reserved unless its creator consumed it by then. The broker counts
/// it, and both sides of the exchange learn its end from there.
pub const PATIENCE: DurationMs = DurationMs::from_days(1);
/// So long after the link's end, a creator that still does not know what became of a use it asked for
/// is told that. It goes on asking: the broker keeps the answer for as long as the space's records.
pub const SETTLED_FOR: DurationMs = DurationMs::from_days(14);

/// Who holds a use of the ticket, beside the link's row: whether it was consumed, by redemption.
#[derive(Clone, Default, Serialize, Deserialize)]
struct TicketState {
    holders: BTreeMap<RequestId, bool>,
    refused: BTreeSet<[u8; 32]>,
    /// Until when each use that was not consumed is reserved, and for which device key. A consumed one
    /// has no entry.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    reserved: BTreeMap<RequestId, (Timestamp, [u8; 32])>,
}
impl TicketState {
    /// Whether the use of `exchange` is reserved at `now`, or consumed.
    fn holds(&self, exchange: RequestId, now: Timestamp) -> bool {
        self.holders.contains_key(&exchange)
            && self
                .reserved
                .get(&exchange)
                .is_none_or(|(until, _)| now < *until)
    }
    /// When the reservation of `exchange` ends.
    fn until(&self, exchange: RequestId, row: &LinkRecord) -> Timestamp {
        let held = self.reserved.get(&exchange);
        held.map_or(row.declaration.expiry, |(until, _)| *until)
    }
    /// Free every use whose reservation is `over`. Consumed ones have none.
    fn free(&mut self, over: impl Fn(Timestamp, &[u8; 32]) -> bool) -> Vec<RequestId> {
        let freed: Vec<_> = self
            .reserved
            .iter()
            .filter(|(_, (until, key))| over(*until, key))
            .map(|(exchange, _)| *exchange)
            .collect();
        for exchange in &freed {
            self.reserved.remove(exchange);
            self.holders.remove(exchange);
        }
        freed
    }
}
/// What a redeemer is told, and until when it is waited for in the exchange its redemption opened.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reservation {
    pub answer: TicketAnswer,
    pub until: Timestamp,
}
#[derive(Clone, Serialize, Deserialize)]
struct Holder {
    redemption: Signed<Redemption>,
    #[serde(with = "serde_bytes")]
    claim: Vec<u8>,
    /// How often this redemption was reserved before.
    #[serde(default, skip_serializing_if = "rtk_proto::compat::is_zero")]
    turn: u64,
    ip: IpClass,
    consumed: bool,
    consumed_at: Option<Timestamp>,
    #[serde(with = "serde_bytes")]
    reply: Option<Vec<u8>>,
}
impl Holder {
    fn answer(&self, until: Timestamp) -> TicketAnswer {
        if self.consumed {
            TicketAnswer::Consumed {
                reply: self.reply.clone(),
            }
        } else {
            TicketAnswer::Reserved { until }
        }
    }
}

/// A guest's admission as the broker's own ticket records it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TicketGuest {
    pub link: LinkId,
    pub creator: PrincipalId,
    pub threads: BTreeSet<ThreadId>,
}

fn state_key(link: LinkId) -> DedupKey {
    key(b"ratatoskr.link.ticket/1", link)
}
fn holder_key(exchange: RequestId) -> DedupKey {
    DedupKey(rtk_crypto::sha256(
        &[
            b"ratatoskr.link.ticket-holder/1".as_slice(),
            exchange.as_bytes(),
        ]
        .concat(),
    ))
}
/// The register of the latest redemption of `link` that came from a device key: [`Latest`]. It stays
/// as long as the link's row.
fn latest_key(link: LinkId, device: &[u8; 32]) -> DedupKey {
    DedupKey(rtk_crypto::sha256(
        &[
            b"ratatoskr.link.ticket-latest/1".as_slice(),
            link.as_bytes(),
            device,
        ]
        .concat(),
    ))
}
/// The exchange tells two redemptions of one time apart.
type Latest = (Timestamp, RequestId);
fn waiting_key(space: SpaceId) -> DedupKey {
    DedupKey(rtk_crypto::sha256(
        &[
            b"ratatoskr.link.tickets-waiting/1".as_slice(),
            space.as_bytes(),
        ]
        .concat(),
    ))
}
/// The register of a space that names the redemption a KeyPackage made: a [`PackageUse`].
pub fn package_key(package: KeyPackageRef) -> DedupKey {
    DedupKey(rtk_crypto::sha256(
        &[b"ratatoskr.link.ticket-package/1".as_slice(), &package.0].concat(),
    ))
}
/// The one redemption a KeyPackage makes, and the guest it admits once its creator authorizes it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageUse {
    exchange: RequestId,
    principal: PrincipalId,
    device: DeviceId,
    guest: TicketGuest,
    consumed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    approved: Option<GuestUse>,
}
impl PackageUse {
    /// Where the space keeps the link this redeemed: a [`LinkRecord`].
    pub fn link_row(&self) -> DedupKey {
        row_key(self.guest.link)
    }

    /// The guest an Add of `device` makes, when its KeyPackage redeemed a ticket for this device.
    /// Such an Add is valid only once the creator authorizes the ticket, and only while the link has
    /// neither expired nor been revoked: the Add may have waited for long, and the members void
    /// one that comes after the link's end (§13.8). A redemption somebody else made naming this
    /// KeyPackage says nothing about it.
    pub fn admits(
        &self,
        principal: PrincipalId,
        device: DeviceId,
        link: &LinkRecord,
        now: Timestamp,
    ) -> Result<Option<&TicketGuest>> {
        if (self.principal, self.device) != (principal, device) {
            return Ok(None);
        }
        if self.approved.is_none()
            || self.consumed
            || now >= link.declaration.expiry
            || !matches!(link.state(now), State::Live | State::Consumed)
        {
            return Err(crate::admission::not_admitted());
        }
        Ok(Some(&self.guest))
    }
}

/// The use carried by a journaled Add (§13.8, §19). No box, credential,
/// identity card or address goes into the membership journal.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestUse {
    link: LinkId,
    package: KeyPackageRef,
    consent: [u8; 32],
    exchange: RequestId,
    until: Timestamp,
    ip: IpClass,
    receipt: Signed<rtk_proto::Receipt>,
}

impl PackageUse {
    pub fn approved(&self) -> Option<&GuestUse> {
        self.approved.as_ref()
    }
}

impl GuestUse {
    pub fn matches(&self, consent: &rtk_proto::JoinConsent) -> bool {
        consent.key_package_ref == self.package && consent.redemption == Some(self.consent)
    }

    /// Recheck after reacquiring the membership fence. A withdrawal,
    /// expiry or later redemption can have won since staging.
    pub async fn validate(&self, tx: &mut impl ApplyTxn, now: Timestamp) -> Result<()> {
        let package: PackageUse = read(tx, package_key(self.package))
            .await?
            .ok_or_else(Error::unused)?;
        let row: LinkRecord = read(tx, row_key(self.link))
            .await?
            .ok_or_else(Error::unused)?;
        let state: TicketState = read(tx, state_key(self.link))
            .await?
            .ok_or_else(Error::unused)?;
        if package.approved() != Some(self)
            || package.consumed
            || self.until <= now
            || !state.holds(self.exchange, now)
            || state.holders.get(&self.exchange) != Some(&false)
            || row.state(now) != State::Live
            || creator_left(tx, &row).await?
        {
            return Err(Error::unused());
        }
        Ok(())
    }

    /// Replay with the roster even when the primary backup predates the
    /// reservation. Only a confirmed Add spends a use and deletes the box.
    pub async fn apply(&self, tx: &mut impl ApplyTxn) -> Result<()> {
        let mut state: TicketState = read(tx, state_key(self.link)).await?.unwrap_or_default();
        if state.holders.insert(self.exchange, true) == Some(true) {
            return Ok(());
        }
        state.reserved.remove(&self.exchange);
        write(tx, state_key(self.link), &state).await?;
        if let Some(mut package) = read::<PackageUse>(tx, package_key(self.package)).await? {
            package.consumed = true;
            write(tx, package_key(self.package), &package).await?;
        }
        if let Some(mut holder) = read::<Holder>(tx, holder_key(self.exchange)).await? {
            holder.consumed = true;
            holder.claim.clear();
            write(tx, holder_key(self.exchange), &holder).await?;
        }
        let Some(mut row) = read::<LinkRecord>(tx, row_key(self.link)).await? else {
            // Do not let a delayed create reintroduce a spent box after restore.
            tx.put(crate::serving::ended_key(self.link), vec![1])
                .await?;
            return Ok(());
        };
        row.record_use(self.ip)?;
        if !row.ciphertext_available {
            tx.delete(box_key(self.link)).await?;
        }
        let key = crate::serving::receipt_key(self.link, row.redemptions)?;
        tx.put_sequenced(StateTable::Receipts, key, encode(&self.receipt)?)
            .await?;
        write(tx, row_key(self.link), &row).await?;
        tx.put(gate_key(self.link), encode(&row.serving_gate())?)
            .await?;
        Ok(())
    }
}

/// Who created the link of each reservation that waits in a space, and when that reservation ends.
type Waiting = BTreeMap<RequestId, (DeviceId, Timestamp)>;

/// Last Remove of this device in this space, including Remove + Add on a fresh
/// leaf (§4.6). Written with the roster, even if no link is known to the device.
pub fn departure_key(device: DeviceId) -> DedupKey {
    DedupKey(rtk_crypto::sha256(
        &[b"ratatoskr.link.departure/1".as_slice(), device.as_bytes()].concat(),
    ))
}

fn stay_key(link: LinkId) -> DedupKey {
    key(b"ratatoskr.link.enrollment-stay/1", link)
}

/// Bind an enrollment to the creating device's current stay in the room. A retry
/// of creation must never update this binding.
pub(crate) async fn bind_stay(
    tx: &mut impl ApplyTxn,
    d: &crate::machine::Declaration,
) -> Result<()> {
    if d.verb == LinkVerb::Enroll
        && let Some(seq) = read::<Seq>(tx, departure_key(d.device)).await?
    {
        write(tx, stay_key(d.link), &seq).await?;
    }
    Ok(())
}

pub(crate) async fn creator_left(tx: &mut impl ApplyTxn, row: &LinkRecord) -> Result<bool> {
    let d = row.declaration();
    Ok(d.verb == LinkVerb::Enroll
        && read::<Seq>(tx, departure_key(d.device)).await?
            != read::<Seq>(tx, stay_key(d.link)).await?)
}

async fn read<T: serde::de::DeserializeOwned + Serialize>(
    tx: &mut impl ApplyTxn,
    key: DedupKey,
) -> Result<Option<T>> {
    Ok(tx
        .get_sequenced(StateTable::Registers, key)
        .await?
        .map(|bytes| decode(&bytes))
        .transpose()?)
}
async fn write(tx: &mut impl ApplyTxn, key: DedupKey, value: &impl Serialize) -> Result<()> {
    tx.put_sequenced(StateTable::Registers, key, encode(value)?)
        .await?;
    Ok(())
}
/// The authenticated redeemer cancels this exchange (§13.8). The caller
/// holds the same space fence as an Add. The holder stays as a tombstone
/// for a late copy of the redemption, including after the device reconnects.
pub async fn withdraw_guest(
    tx: &mut impl rtk_store::SequencedTxn,
    space: SpaceId,
    exchange: RequestId,
    principal: PrincipalId,
    device: DeviceId,
) -> StoreResult<bool> {
    let table = StateTable::Registers;
    let Some(bytes) = tx.get(table, holder_key(exchange)).await? else {
        return Ok(false);
    };
    let holder: Holder = decode(&bytes)?;
    let r = &holder.redemption.statement;
    if r.key_package.is_none() || r.device != device || r.principal != principal || holder.consumed
    {
        return Ok(false);
    }
    let key = state_key(r.link);
    let Some(bytes) = tx.get(table, key).await? else {
        return Ok(false);
    };
    let mut state: TicketState = decode(&bytes)?;
    if state.holders.get(&exchange) == Some(&false) {
        state.holders.remove(&exchange);
        state.reserved.remove(&exchange);
        tx.put(table, key, encode(&state)?).await?;
        let key = waiting_key(space);
        if let Some(bytes) = tx.get(table, key).await? {
            let mut waiting: Waiting = decode(&bytes)?;
            waiting.remove(&exchange);
            tx.put(table, key, encode(&waiting)?).await?;
        }
        rtk_env::log::note!(
            Info,
            rtk_env::log::Step::Admission,
            "redeemer released an unused reservation",
            space,
            device,
            request = exchange
        );
    }
    Ok(true)
}

/// Whether the use that `device` reserved with the redemption of `exchange` is over. An ordinary
/// request has no ticket. A spent reservation may already have produced an Add, so delivery
/// continues.
pub async fn reservation_ended(
    primary: &impl rtk_store::PrimaryStore,
    space: SpaceId,
    exchange: RequestId,
    device: DeviceId,
    now: Timestamp,
) -> Result<bool> {
    let Some(bytes) = primary.read_register(space, holder_key(exchange)).await? else {
        return Ok(false);
    };
    let holder: Holder = decode(&bytes)?;
    if holder.redemption.statement.device != device {
        return Ok(false);
    }
    let id = holder.redemption.statement.link;
    rtk_env::failpoint!("links.after_holder_read").map_err(|_| Error::hidden())?;
    let row = primary.read_register(space, row_key(id)).await?;
    rtk_env::failpoint!("links.after_row_read").map_err(|_| Error::hidden())?;
    let state = primary.read_register(space, state_key(id)).await?;
    let row: Option<LinkRecord> = row.map(|bytes| decode(&bytes)).transpose()?;
    let state: Option<TicketState> = state.map(|bytes| decode(&bytes)).transpose()?;
    let state = state.unwrap_or_default();
    // Another commit can come between two of these reads. A use is taken in one commit with the
    // link's row, and for good, so what became of it is read last: a row that this very use made
    // `Consumed` ends nothing.
    if state.holders.get(&exchange) == Some(&true) {
        return Ok(false);
    }
    Ok(!state.holds(exchange, now) || row.is_none_or(|row| row.state(now) != State::Live))
}

async fn settle(tx: &mut impl ApplyTxn, space: SpaceId, exchanges: &[RequestId]) -> Result<()> {
    let mut waiting: Waiting = read(tx, waiting_key(space)).await?.unwrap_or_default();
    waiting.retain(|exchange, _| !exchanges.contains(exchange));
    write(tx, waiting_key(space), &waiting).await
}
/// No reservation of `link` waits any more. Part of applying the link's end, whoever ended it.
pub(crate) async fn end_waiting<T: ApplyTxn>(
    tx: &mut T,
    space: SpaceId,
    link: LinkId,
) -> StoreResult<()> {
    let state = tx
        .get_sequenced(StateTable::Registers, state_key(link))
        .await?;
    let state: TicketState =
        state.map_or_else(|| Ok(Default::default()), |bytes| decode(&bytes))?;
    let key = waiting_key(space);
    let waiting = tx.get_sequenced(StateTable::Registers, key).await?;
    if let Some(bytes) = waiting.filter(|_| !state.reserved.is_empty()) {
        let mut waiting: Waiting = decode(&bytes)?;
        waiting.retain(|exchange, _| !state.reserved.contains_key(exchange));
        tx.put_sequenced(StateTable::Registers, key, encode(&waiting)?)
            .await?;
    }
    Ok(())
}

impl<P: JournalApplier, J: JournalStore> LinkStore<'_, P, J> {
    /// Reserve the ticket for a proved device, or answer the one it is reserved for. No Welcome
    /// and no enrollment comes of it here.
    pub async fn reserve_ticket(
        &self,
        submission: TicketSubmission,
        ip: IpClass,
        facts: impl std::future::Future<Output = Result<ActionFacts>>,
        compute: &ComputePool,
    ) -> Result<Reservation> {
        uniform(async {
            let facts = facts.await?;
            self.reserve_inner(submission, ip, &facts, compute).await
        })
        .await
    }
    async fn reserve_inner(
        &self,
        submission: TicketSubmission,
        ip: IpClass,
        facts: &ActionFacts,
        compute: &ComputePool,
    ) -> Result<Reservation> {
        if !facts.rate_allowed {
            return Err(Error::new(Outcome::Overloaded, "link rate limit"));
        }
        let credential = submission.credential()?;
        let proof = TicketSubmission::presentation(&submission.redemption, &submission.claim)?;
        let signed = submission.redemption.clone();
        let claim = submission.claim.clone();
        let request = compute
            .submit(move || Redemption::verify(&signed).cloned())?
            .await??;
        let mut tx = self.current().await?;
        let row: LinkRecord = read(&mut tx, row_key(request.link))
            .await?
            .ok_or_else(Error::hidden)?;
        let join = row.declaration.verb == LinkVerb::JoinGuest;
        if !(join || row.declaration.verb == LinkVerb::Enroll)
            || join != request.key_package.is_some()
        {
            return Err(Error::hidden());
        }
        let root = row.credential_hash.ok_or_else(Error::hidden)?;
        let declaration = row.declaration.clone();
        compute
            .submit(move || credential.verify(root, &declaration, proof))?
            .await??;
        let now = self.clock.now();
        let lost = creator_left(&mut tx, &row).await?;
        let exchange = request.exchange()?;
        let mut state: TicketState = read(&mut tx, state_key(request.link))
            .await?
            .unwrap_or_default();
        let known = read::<Holder>(&mut tx, holder_key(exchange)).await?;
        // A join's reservation that is over stays so: its device redeems the link with another
        // KeyPackage. An enrollment has the same redemption however often its device comes back.
        if let Some(holder) = known
            .as_ref()
            .filter(|_| join || state.holds(exchange, now))
        {
            // A consumed use still answers its own redeemer until the ticket would have expired,
            // so that a lost answer can be fetched again. A revoked ticket answers nobody, but for
            // the device an enrollment consumed it for: a principal may exist by then.
            let served = !lost
                && now < row.declaration.expiry
                && state.holds(exchange, now)
                && (row.check(facts, now).is_ok()
                    || holder.consumed && row.state(now) == State::Consumed);
            // Consumption may already have made a principal. Only the original signed
            // redemption with its credential can recover that result.
            let enrolled = !join && holder.consumed;
            let answers = holder.redemption == submission.redemption && (served || enrolled);
            let until = state.until(exchange, &row);
            return if answers {
                Ok(Reservation {
                    answer: if enrolled && lost && holder.reply.is_none() {
                        TicketAnswer::OutcomeUnknown
                    } else {
                        holder.answer(until)
                    },
                    until,
                })
            } else {
                Err(Error::hidden())
            };
        }
        if lost || state.holders.get(&exchange) == Some(&true) {
            return Err(Error::hidden());
        }
        row.check(facts, now)?;
        let uses = usize::try_from(row.declaration.uses.unwrap_or(1)).unwrap_or(usize::MAX);
        let device = request.public_key.to_bytes();
        if state.refused.contains(&device) {
            return Err(Error::hidden());
        }
        // A request can arrive after one that its device made later. Then it is over already.
        let latest = (request.made_at, exchange);
        let seen: Option<Latest> = read(&mut tx, latest_key(request.link, &device)).await?;
        if seen.is_some_and(|seen| latest < seen) {
            return Err(Error::hidden());
        }
        write(&mut tx, latest_key(request.link, &device), &latest).await?;
        // A device that redeems anew gives up what it held.
        let freed = state.free(|until, key| until <= now || *key == device);
        if state.holders.len() >= uses {
            // Nothing was freed, and what the device made before is over all the same.
            tx.commit().await?;
            return Err(Error::hidden());
        }
        let mut waiting: Waiting = read(&mut tx, waiting_key(self.space))
            .await?
            .unwrap_or_default();
        waiting.retain(|exchange, (_, until)| now < *until && !freed.contains(exchange));
        if waiting.len() >= MAX_WAITING {
            return Err(Error::new(Outcome::Overloaded, "tickets waiting"));
        }
        let until = row.declaration.expiry.min(now.saturating_add(PATIENCE));
        waiting.insert(exchange, (row.declaration.device, until));
        if let Some(package) = request.key_package {
            // A KeyPackage admits its device once, so it redeems one ticket.
            if read::<PackageUse>(&mut tx, package_key(package))
                .await?
                .is_some_and(|held| held.exchange != exchange)
            {
                return Err(Error::hidden());
            }
            let held = PackageUse {
                exchange,
                principal: request.principal,
                device: request.device,
                guest: TicketGuest {
                    link: request.link,
                    creator: row.declaration.creator,
                    threads: row.declaration.guest_threads.clone(),
                },
                consumed: false,
                approved: None,
            };
            write(&mut tx, package_key(package), &held).await?;
        }
        let holder = Holder {
            redemption: submission.redemption.clone(),
            claim,
            turn: known.map_or(0, |held| held.turn.saturating_add(1)),
            ip,
            consumed: false,
            consumed_at: None,
            reply: None,
        };
        state.holders.insert(exchange, false);
        state.reserved.insert(exchange, (until, device));
        write(&mut tx, waiting_key(self.space), &waiting).await?;
        write(&mut tx, holder_key(exchange), &holder).await?;
        write(&mut tx, state_key(request.link), &state).await?;
        crate::serving::begin_effect();
        tx.commit().await?;
        Ok(Reservation {
            answer: holder.answer(until),
            until,
        })
    }

    /// The reservations of links `device` created that wait for its decision, a page of them after
    /// the exchange `after`.
    pub async fn waiting_tickets(
        &self,
        device: DeviceId,
        after: Option<RequestId>,
    ) -> Result<Vec<TicketTask>> {
        let mut tx = self.current().await?;
        let now = self.clock.now();
        let waiting: Waiting = read(&mut tx, waiting_key(self.space))
            .await?
            .unwrap_or_default();
        let mut kept = waiting.clone();
        let mut tasks = Vec::new();
        let mine = waiting.iter().filter(|(exchange, (creator, _))| {
            *creator == device && after.is_none_or(|after| **exchange > after)
        });
        for (exchange, _) in mine {
            let holder: Option<Holder> = read(&mut tx, holder_key(*exchange)).await?;
            let Some(holder) = holder.filter(|holder| !holder.consumed) else {
                kept.remove(exchange);
                continue;
            };
            let link = holder.redemption.statement.link;
            let row: Option<LinkRecord> = read(&mut tx, row_key(link)).await?;
            let state: Option<TicketState> = read(&mut tx, state_key(link)).await?;
            let (Some(row), Some(state)) = (
                row.filter(|row| row.state(now) == State::Live),
                state.filter(|state| state.holds(*exchange, now)),
            ) else {
                kept.remove(exchange);
                continue;
            };
            if creator_left(&mut tx, &row).await? {
                kept.remove(exchange);
                continue;
            };
            if tasks.len() < MAX_TASKS {
                tasks.push(TicketTask {
                    until: state.until(*exchange, &row),
                    turn: holder.turn,
                    redemption: holder.redemption,
                    claim: holder.claim,
                });
            }
        }
        if kept != waiting {
            write(&mut tx, waiting_key(self.space), &kept).await?;
            tx.commit().await?;
        }
        Ok(tasks)
    }

    /// Consume the use of the ticket that a redemption reserved. Call only after the endpoint has
    /// obtained a `TicketGrant` from the identity validator and ceremony. The committed receipt is
    /// the broker's observation, not an admission. Repeating it with the same grant is answered
    /// alike.
    ///
    /// The creator of the ticket, and nobody else, is told `not-admitted` when the use was not taken
    /// and cannot be any more. It asks until it hears that or a yes, because `not-found` is also the
    /// answer of a look-up that took too long (§13.4).
    pub async fn consume_ticket(
        &self,
        signed: TicketConsume,
        certificate: rtk_proto::DeviceCertificate,
        facts: impl std::future::Future<Output = Result<ActionFacts>>,
        broker: &BrokerSigner<'_>,
    ) -> Result<()> {
        uniform(async {
            let facts = facts.await?;
            self.consume_inner(signed, certificate, &facts, broker)
                .await
        })
        .await
    }
    async fn consume_inner(
        &self,
        signed: TicketConsume,
        certificate: rtk_proto::DeviceCertificate,
        facts: &ActionFacts,
        broker: &BrokerSigner<'_>,
    ) -> Result<()> {
        let reply = signed.reply;
        if reply.as_ref().is_some_and(|reply| reply.len() > MAX_CLAIM) {
            return Err(Error::malformed());
        }
        let (grant, certificate) = broker
            .compute
            .submit(move || {
                signed.consume.verify(&certificate.device_key)?;
                Ok::<_, Error>((signed.consume.statement, certificate))
            })?
            .await??;
        let mut tx = self.current().await?;
        let now = self.clock.now();
        let id = grant.redemption.link;
        let exchange = grant.redemption.exchange()?;
        let mut row: LinkRecord = read(&mut tx, row_key(id))
            .await?
            .ok_or_else(Error::hidden)?;
        let mut state: TicketState = read(&mut tx, state_key(id)).await?.unwrap_or_default();
        let holder = read::<Holder>(&mut tx, holder_key(exchange)).await?;
        let declaration = row.declaration.clone();
        let digest = broker
            .compute
            .submit(move || rtk_proto::tagged_digest("ratatoskr.link.grant/1", &declaration))?
            .await??;
        if certificate.device != row.declaration.device
            || certificate.principal != row.declaration.creator
            || grant.device != certificate.device
            || grant.space != self.space
            || grant.declaration_digest != digest
            || row.declaration.verb != LinkVerb::Enroll && reply.is_some()
        {
            return Err(Error::hidden());
        }
        let mut holder = holder
            .filter(|_| state.holders.contains_key(&exchange))
            .filter(|holder| {
                (&holder.redemption.statement, holder.turn) == (&grant.redemption, grant.turn)
            })
            .ok_or_else(Error::unused)?;
        if holder.consumed {
            // An answer posted after the restored snapshot is final. Do not ask
            // the authority for a second credential. A handover went with the use.
            if signed.check_only && reply.is_none() && holder.reply.is_some() {
                return Err(Error::unused());
            }
            return Ok(());
        }
        if signed.check_only {
            return Err(Error::unused());
        }
        if creator_left(&mut tx, &row).await?
            || !state.holds(exchange, now)
            || grant.expiry <= now
            || row.effective_state(facts, now) != State::Live
        {
            // A right that is gone may come back. This use does not: a copy of the request that
            // arrives later has to hear the same.
            state.holders.remove(&exchange);
            state.reserved.remove(&exchange);
            write(&mut tx, state_key(id), &state).await?;
            settle(&mut tx, self.space, &[exchange]).await?;
            tx.commit().await?;
            return Err(Error::unused());
        }
        row.check(facts, now)?;
        let ip = holder.ip;
        if let Some(package) = grant.redemption.key_package {
            let mut held: PackageUse = read(&mut tx, package_key(package))
                .await?
                .ok_or_else(Error::unused)?;
            if held.exchange != exchange || held.consumed {
                return Err(Error::unused());
            }
            if held.approved.is_some() {
                return Ok(());
            }
            held.approved = Some(GuestUse {
                link: id,
                package,
                consent: crate::ticket::consent_digest(&row.declaration, &grant.redemption)?,
                exchange,
                until: grant.expiry.min(state.until(exchange, &row)),
                ip,
                receipt: crate::serving::redemption_receipt(&row, ip, now, broker).await?,
            });
            write(&mut tx, package_key(package), &held).await?;
            settle(&mut tx, self.space, &[exchange]).await?;
            crate::serving::begin_effect();
            tx.commit().await?;
            rtk_env::log::note!(
                Info,
                rtk_env::log::Step::Admission,
                "authorized a guest reservation pending its membership commit",
                space = self.space
            );
            return Ok(());
        }
        holder.consumed = true;
        holder.consumed_at = Some(now);
        holder.claim = Vec::new();
        holder.reply = reply;
        state.holders.insert(exchange, true);
        state.reserved.remove(&exchange);
        row.redeem(ip, facts, now)?;
        if !row.ciphertext_available {
            tx.delete(box_key(id)).await?;
        }
        record_receipt(&mut tx, &row, ip, now, broker).await?;
        write(&mut tx, holder_key(exchange), &holder).await?;
        write(&mut tx, state_key(id), &state).await?;
        write(&mut tx, row_key(id), &row).await?;
        tx.put(gate_key(id), encode(&row.serving_gate())?).await?;
        settle(&mut tx, self.space, &[exchange]).await?;
        crate::serving::begin_effect();
        tx.commit().await?;
        Ok(())
    }

    /// Leave the answer for a redeemer whose use was consumed without one. The first answer stays.
    pub async fn answer_ticket(&self, answer: TicketReply, device: DeviceId) -> Result<()> {
        if answer.reply.len() > MAX_CLAIM {
            return Err(Error::malformed());
        }
        let mut tx = self.current().await?;
        let id = answer.redemption.link;
        let exchange = answer.redemption.exchange()?;
        let row: LinkRecord = read(&mut tx, row_key(id))
            .await?
            .ok_or_else(Error::hidden)?;
        let mut holder: Holder = read(&mut tx, holder_key(exchange))
            .await?
            .ok_or_else(Error::hidden)?;
        if row.declaration.device != device
            || row.declaration.verb != LinkVerb::Enroll
            || holder.redemption.statement != answer.redemption
            || !holder.consumed
        {
            return Err(Error::hidden());
        }
        if holder.reply.is_none() {
            holder.reply = Some(answer.reply);
            write(&mut tx, holder_key(exchange), &holder).await?;
            crate::serving::begin_effect();
            tx.commit().await?;
        }
        Ok(())
    }

    /// Let go a redeemer the ticket is reserved for: that use is free again, for any device, or any
    /// but that one if it was refused. A use that was consumed stays spent. Repeating it, or
    /// asking when there is nothing to free, is answered alike. A creator that suspects the URL
    /// leaked revokes the link instead (§13.8).
    ///
    /// `false` if the ticket cannot bar another device. Nothing changes in that case.
    /// Any outstanding reservation still expires at its ordinary deadline.
    pub async fn refuse_ticket(&self, refuse: &TicketRefuse, device: DeviceId) -> Result<bool> {
        let mut tx = self.current().await?;
        let id = refuse.redemption.link;
        let exchange = refuse.redemption.exchange()?;
        let row: LinkRecord = read(&mut tx, row_key(id))
            .await?
            .ok_or_else(Error::hidden)?;
        if row.declaration.device != device {
            return Err(Error::hidden());
        }
        let mut state: TicketState = read(&mut tx, state_key(id)).await?.unwrap_or_default();
        let holder: Option<Holder> = read(&mut tx, holder_key(exchange)).await?;
        let mut freed = Vec::new();
        if state.holders.get(&exchange) == Some(&false)
            && (refuse.bar || holder.is_some_and(|holder| holder.turn == refuse.turn))
        {
            state.holders.remove(&exchange);
            state.reserved.remove(&exchange);
            freed.push(exchange);
        }
        let refused = refuse.redemption.public_key.to_bytes();
        let bars = refuse.bar && !state.refused.contains(&refused);
        if bars {
            if state.refused.len() >= MAX_REFUSED {
                return Ok(false);
            }
            state.refused.insert(refused);
            freed.extend(state.free(|_, key| *key == refused));
        }
        if bars || !freed.is_empty() {
            write(&mut tx, state_key(id), &state).await?;
            settle(&mut tx, self.space, &freed).await?;
            tx.commit().await?;
        }
        Ok(true)
    }
}
