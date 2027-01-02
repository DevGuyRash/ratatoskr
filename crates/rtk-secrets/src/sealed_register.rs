//! Confidential sequenced-budget proof (§7.11). The broker sequences ordinary encrypted
//! `state` messages. Only the receiving custodian sees the register name, count or policy.
//! A gap-free prefix of signed annotations prevents an endpoint from hiding an earlier CAS;
//! message franking binds every opened state body without giving its opening key to the broker.
//! The broker's own notices (policy generations, burns) hold positions in the same order and
//! are shown as themselves: their digest, under the broker's notice tag, is what the annotation
//! names, so no message can be passed off as one.
use crate::{
    CustodianId, Error, Result,
    budget::{SpendRegister, WonReservation},
    policy::UsePolicy,
};
use rtk_crypto::{KeyClass, StatementClass, VerifyingKey};
use rtk_proto::{Payload, Signed, SignedAnnotation, SignedHeader, Statement};
use rtk_types::{Kind, Outcome, SecretHandleId, Seq, SpaceId};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// A custodian-authorized reservation. It is encoded only inside a sealed state value.
/// Drivers may sign this after the normal use/relay preflight permits a reservation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpendProposal {
    pub handle: SecretHandleId,
    pub policy: [u8; 32],
    pub custodian: CustodianId,
    pub command: [u8; 32],
    pub slot: u64,
    pub uses: u64,
    pub if_seq: Option<Seq>,
}
impl Statement for SpendProposal {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.secret.sealed-spend/1", KeyClass::Device)
    }
}

/// Borrowed private proof input. No Debug or serialization of opened message bodies.
#[derive(Clone, Copy)]
pub struct SealedRegisterItem<'a> {
    pub annotation: &'a SignedAnnotation,
    pub body: SealedRegisterBody<'a>,
}

/// What one sequenced position of the space holds.
#[derive(Clone, Copy)]
pub enum SealedRegisterBody<'a> {
    /// A member's message: its signed header and, required for every `state` message and absent
    /// for all other kinds, the exact padded MLS plaintext the endpoint holds, never a caller's
    /// parsed value.
    Message {
        header: &'a SignedHeader,
        opening: Option<&'a [u8]>,
    },
    /// A broker notice (a policy generation, a burn, a settlement, a join request) as its
    /// canonical encoding. A notice is never a register write.
    Notice(&'a [u8]),
}

/// The tag of a broker notice's digest, which its annotation names in place of a header digest
/// (the broker's `Notice::digest`).
const NOTICE_DIGEST_TAG: &str = "ratatoskr.broker.notice";

fn notice_digest(encoded: &[u8]) -> rtk_types::HeaderDigest {
    let mut input = Vec::with_capacity(encoded.len() + 32);
    rtk_codec::write_bytes(&mut input, NOTICE_DIGEST_TAG.as_bytes());
    input.extend_from_slice(encoded);
    rtk_types::HeaderDigest::from_bytes(rtk_crypto::sha256(&input))
}

/// Custodian-private replay state. Persist atomically under its anchored head. A failed or
/// incomplete proof never advances it; a restored recipient replays from the space authority.
#[derive(Clone, Serialize, Deserialize)]
pub struct SealedSpendLog {
    space: SpaceId,
    policy: [u8; 32],
    handle: SecretHandleId,
    through: Seq,
    register: SpendRegister,
    winners: BTreeMap<[u8; 32], WonReservation>,
}
impl SealedSpendLog {
    pub fn new(space: SpaceId, policy: &UsePolicy) -> Result<Self> {
        Ok(Self {
            space,
            policy: policy.digest()?,
            handle: policy.handle,
            through: Seq(0),
            register: SpendRegister::new(policy)?,
            winners: BTreeMap::new(),
        })
    }
    /// The authenticated policy generation this private replay projection belongs to.
    pub fn policy_digest(&self) -> [u8; 32] {
        self.policy
    }
    /// The shared balance through the last authenticated position, including reservations
    /// that have not resulted in a completed local use.
    pub fn remaining(&self) -> u64 {
        self.register.remaining()
    }
    pub fn through(&self) -> Seq {
        self.through
    }
    pub fn winner(&self, command: &[u8; 32]) -> Option<&WonReservation> {
        self.winners.get(command)
    }
    /// Which previously accepted reservations are absent from an authenticated
    /// projection of the same policy (§18.4). Neither log is changed and
    /// the caller learns no command, use name or value.
    pub fn excluded(&self, selected: &Self) -> Result<Vec<Seq>> {
        if self.policy != selected.policy || self.space != selected.space {
            return Err(Error::policy("spend recovery scope"));
        }
        let mut positions = Vec::new();
        for (command, winner) in &self.winners {
            let stamp = winner.stamp();
            if selected.winner(command).map(WonReservation::stamp) != Some(stamp)
                && let crate::budget::SpendStamp::Sequenced { seq, .. } = stamp
            {
                positions.push(seq);
            }
        }
        positions.sort_unstable();
        Ok(positions)
    }

    pub fn proposal(
        &self,
        custodian: CustodianId,
        command: [u8; 32],
        uses: u64,
    ) -> Result<SpendProposal> {
        if uses == 0 || uses > self.register.remaining() {
            return Err(Outcome::SecretBudgetExhausted.into());
        }
        if self.winners.contains_key(&command) {
            return Err(Outcome::CasConflict.into());
        }
        Ok(SpendProposal {
            handle: self.handle,
            policy: self.policy,
            custodian,
            command,
            slot: self.register.next_slot(),
            uses,
            if_seq: self.register.sequence(),
        })
    }
    /// One bounded prefix page. `terminal` is the exact sequence the driver is proving,
    /// normally its own accepted reservation message. A page may end before terminal, but
    /// completion may be reported only when through == terminal and the command has won.
    /// All space headers must be present, including messages not addressed to the endpoint.
    /// Unavailable state openings require history recovery; they never imply an empty register.
    pub fn replay_page(
        &mut self,
        policy: &UsePolicy,
        broker: &VerifyingKey,
        custodians: &BTreeMap<CustodianId, VerifyingKey>,
        terminal: Seq,
        items: &[SealedRegisterItem<'_>],
    ) -> Result<()> {
        if policy.handle != self.handle
            || policy.digest()? != self.policy
            || items.is_empty()
            || items.len() > 256
            || terminal <= self.through
        {
            return Err(Error::policy("sealed register proof binding"));
        }
        let bytes = items
            .iter()
            .try_fold(0usize, |n, item| {
                n.checked_add(match item.body {
                    SealedRegisterBody::Message { opening, .. } => opening.map_or(0, <[u8]>::len),
                    SealedRegisterBody::Notice(encoded) => encoded.len(),
                })
            })
            .ok_or_else(|| Error::malformed("sealed register proof size"))?;
        if bytes > 4 * 1024 * 1024 {
            return Err(Outcome::Overloaded.into());
        }
        let mut next = self.clone();
        for item in items {
            let annotation = item.annotation.verify(broker).map_err(|_| {
                Error::new(Outcome::SignatureInvalid, "register sequencing signature")
            })?;
            let seq = next
                .through
                .0
                .checked_add(1)
                .ok_or_else(|| Error::malformed("register sequence overflow"))?;
            let gap = || {
                Error::new(
                    Outcome::SecretBudgetUnreachable,
                    "register prefix missing or mismatched",
                )
            };
            if annotation.space != self.space
                || annotation.seq != Seq(seq)
                || annotation.seq > terminal
            {
                return Err(gap());
            }
            let (signed, opening) = match item.body {
                SealedRegisterBody::Notice(encoded) => {
                    if notice_digest(encoded) != annotation.header_digest {
                        return Err(gap());
                    }
                    next.through = annotation.seq;
                    continue;
                }
                SealedRegisterBody::Message { header, opening } => (header, opening),
            };
            let header = &signed.statement;
            if header.space != self.space
                || signed
                    .digest()
                    .map_err(|_| Error::malformed("register header"))?
                    != annotation.header_digest
            {
                return Err(gap());
            }
            if header.kind == Kind::State {
                let plaintext = opening.ok_or_else(|| {
                    Error::new(
                        Outcome::SecretBudgetUnreachable,
                        "state opening unavailable",
                    )
                })?;
                let body = rtk_proto::custody::open_body(header, plaintext)
                    .map_err(|outcome| Error::new(outcome, "state opening"))?;
                let Payload::State(write) = body.payload else {
                    return Err(Error::malformed("state kind mismatch"));
                };
                if write.register == register_name(self.handle) {
                    next.apply_write(policy, custodians, annotation, write)?;
                }
            } else if opening.is_some() {
                return Err(Error::malformed("unexpected non-state opening"));
            }
            next.through = annotation.seq;
        }
        *self = next;
        Ok(())
    }
    fn apply_write(
        &mut self,
        policy: &UsePolicy,
        custodians: &BTreeMap<CustodianId, VerifyingKey>,
        annotation: &rtk_proto::DeliveryAnnotation,
        write: rtk_proto::RegisterWrite,
    ) -> Result<()> {
        // An unauthorized/malformed writer cannot change this recipient-custodian register.
        let Ok(proposal) = rtk_codec::from_slice_with_limits::<Signed<SpendProposal>>(
            &write.value,
            rtk_codec::Limits {
                max_size: 4096,
                max_depth: 16,
                max_seq_len: 4096,
            },
        ) else {
            return Ok(());
        };
        let p = &proposal.statement;
        if p.handle != self.handle
            || p.policy != self.policy
            || p.if_seq != write.if_seq
            || p.uses == 0
            || p.slot != self.register.next_slot()
            || annotation.delivered_at >= policy.expires
            || !policy.recipients.iter().any(|r| r.custodian == p.custodian)
        {
            return Ok(());
        }
        let signer = custodians.get(&p.custodian).ok_or_else(|| {
            Error::new(
                Outcome::PolicyInputStale,
                "recipient custodian signing identity unavailable",
            )
        })?;
        if proposal.verify(signer).is_err() {
            return Ok(());
        }
        if self.winners.contains_key(&p.command) {
            return Ok(());
        }
        match self.register.reserve(
            p.custodian,
            p.command,
            p.if_seq,
            annotation.seq,
            p.uses,
            true,
        ) {
            Ok(winner) => {
                self.winners.insert(p.command, winner);
                Ok(())
            }
            Err(error)
                if matches!(
                    error.outcome,
                    Outcome::CasConflict | Outcome::SecretBudgetExhausted
                ) =>
            {
                Ok(())
            }
            Err(error) => Err(error),
        }
    }
}
pub fn register_name(handle: SecretHandleId) -> String {
    format!("secret-spend/{handle}")
}

impl std::fmt::Debug for SealedSpendLog {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SealedSpendLog")
            .field("through", &self.through)
            .finish_non_exhaustive()
    }
}
