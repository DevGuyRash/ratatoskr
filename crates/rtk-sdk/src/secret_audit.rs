//! Compare custodian-signed debits at the creator and recipients (§7.7, §7.11).
//! A reservation proposal is never evidence of a win. The custodian stamps
//! the debit, even if the subsequent call failed, and does not stamp retries.
//! So two stamped records that name one place are two uses, unless they report
//! the same one ([`same_use`]).
use crate::endpoint::Ctx;
use crate::store::{Tx, seq_key};
use crate::{Result, SecretGift, receive::verdict};
use rtk_crypto::VerifyingKey;
use rtk_custodian::{LedgerEvent, PolicyBundle, UseLedgerEntry};
use rtk_proto::{Audience, ControlPayload, Payload, SecretPayload, Signed};
use rtk_secrets::budget::{BudgetMode, SpendAudit, SpendStamp};
use rtk_secrets::{CustodianId, SliceId};
use rtk_types::{DeviceId, Generation, MessageRef, PrincipalId, SecretHandleId, SpaceId};
use serde::{Deserialize, Serialize};

pub(crate) const CONTROL: &str = "rtk.secret.use-ledger/1";
const REVOKED: &str = "revoked-custodian";
const HOLDERS: &str = "counted-secret-holders";
const WAITING: &str = "unverified-secret-spend";
const SPENT: &str = "verified-secret-spend";
const CONFLICT: &str = "secret-spend-conflict";
const CONFIRMED: &str = "issuer-confirmed-secret";
/// A custodian's word that the issuer revoked a value, and the key KT lists for that custodian.
type Confirmed = (Signed<UseLedgerEntry>, VerifyingKey);

#[derive(Serialize, Deserialize)]
struct Holder {
    principal: PrincipalId,
    device: DeviceId,
    key: CustodianId,
    slice: Option<SliceId>,
    limit: u64,
}

fn budget(space: SpaceId, handle: SecretHandleId, generation: Generation) -> Vec<u8> {
    [
        space.as_bytes().as_slice(),
        handle.as_bytes(),
        &generation.0.to_be_bytes(),
    ]
    .concat()
}

/// The places of one count: a slice's ordinals, or the slots of the register. A slice's name is
/// chosen by whoever relays, so it must not reach among the slots.
fn places(mut budget: Vec<u8>, slice: Option<SliceId>) -> Vec<u8> {
    budget.push(u8::from(slice.is_some()));
    budget.extend(slice.iter().flat_map(|slice| slice.0));
    budget
}

/// Called for a creator's own authenticated gift, never a forwarded copy.
/// Keep only the allocation, independent of later rotations and erasure.
pub(crate) fn given(ctx: &Ctx<'_>, gift: SecretGift, payload: &SecretPayload) -> Result<()> {
    let Ok(bundle) = PolicyBundle::decode(&payload.policy) else {
        return Ok(());
    };
    let policy = bundle.policy;
    let Some(count) = policy.budget.count else {
        return Ok(());
    };
    if policy.creator != gift.creator
        || policy.handle != gift.handle
        || policy.generation != gift.generation
        || policy
            .budget
            .validate(&policy.recipients.iter().map(|r| r.custodian).collect())
            .is_err()
    {
        return Ok(());
    }
    let id = budget(gift.space, gift.handle, gift.generation);
    if ctx.tx.exists(HOLDERS, &id)? {
        return Ok(());
    }
    let mut holders = Vec::new();
    for r in policy.recipients {
        let Some(device) = r.device else { continue };
        if !payload
            .envelopes
            .iter()
            .any(|e| e.device == device && CustodianId::from(e.custodian_key) == r.custodian)
        {
            continue;
        }
        let (slice, limit) = match policy.budget.mode {
            BudgetMode::None => continue,
            BudgetMode::Partitioned => {
                let Some(grant) = policy
                    .budget
                    .slices
                    .iter()
                    .find(|s| s.custodian == r.custodian)
                else {
                    continue;
                };
                (Some(grant.id), grant.size)
            }
            BudgetMode::Sequenced => (None, count),
        };
        holders.push(Holder {
            principal: r.principal,
            device,
            key: r.custodian,
            slice,
            limit,
        });
    }
    ctx.tx.put(HOLDERS, &id, &(gift.creator, holders))
}

#[derive(Serialize, Deserialize)]
struct Debit {
    custodian: CustodianId,
    signer: VerifyingKey,
    record: Signed<UseLedgerEntry>,
}

/// Whether both report one use. A custodian that goes on from a copy settles a use that was open
/// in it once more, and signs again how it ended. That spends nothing.
fn same_use(first: &Debit, second: &Debit) -> bool {
    let plain = |debit: &Debit| UseLedgerEntry {
        seq: 0,
        // Only a successful settlement has a receipt. It describes the outcome, not the debit.
        receipt: None,
        outcome: None,
        echo_detected: false,
        ..debit.record.statement.clone()
    };
    first.custodian == second.custodian && plain(first) == plain(second)
}

#[derive(Serialize, Deserialize)]
pub(crate) struct Conflict {
    creator: PrincipalId,
    first: Debit,
    second: Debit,
}

impl Conflict {
    pub(crate) fn kind(&self) -> &'static str {
        if self.one_custodian() {
            "duplicate-use-ordinal"
        } else {
            "overlapping-winning-reservations"
        }
    }

    /// One custodian that signed two uses of one place was put back from a copy or runs twice,
    /// also where it won that place at the register once. Two that each claim to have won it can
    /// have been shown different histories, which convicts neither.
    fn one_custodian(&self) -> bool {
        self.first.custodian == self.second.custodian
    }

    pub(crate) fn response(&self) -> crate::ForkResponse {
        let creator = self.creator;
        let handle = self.first.record.statement.handle;
        if self.one_custodian() {
            crate::ForkResponse::CustodianRevoked {
                creator,
                handle,
                custodian: rtk_crypto::X25519Public::from_bytes(self.first.custodian.0),
            }
        } else {
            crate::ForkResponse::ConflictingReservations { creator, handle }
        }
    }

    pub(crate) fn digest(&self) -> Result<[u8; 32]> {
        Ok(rtk_proto::tagged_digest(
            "ratatoskr.sdk.secret-spend-conflict",
            self,
        )?)
    }
}

/// A signature convicts its signer everywhere. Scope the encryption key to
/// its journal owner, since another principal could name a public key it copied.
fn key_of(principal: PrincipalId, key: CustodianId) -> Vec<u8> {
    [principal.as_bytes().as_slice(), &key.0].concat()
}

pub(crate) fn revoked(
    tx: &Tx<'_>,
    principal: PrincipalId,
    key: rtk_crypto::X25519Public,
    signer: VerifyingKey,
) -> Result<bool> {
    Ok(tx.exists(REVOKED, &signer.to_bytes())?
        || tx.exists(REVOKED, &key_of(principal, key.into()))?)
}

pub(crate) fn require_key(ctx: &Ctx<'_>, key: rtk_crypto::X25519Public) -> Result<()> {
    if ctx
        .tx
        .exists(REVOKED, &key_of(ctx.principal()?, key.into()))?
    {
        return Err(rtk_types::Outcome::PolicyDenied.into());
    }
    Ok(())
}

pub(crate) fn conflict(tx: &Tx<'_>, space: SpaceId) -> Result<Option<Conflict>> {
    tx.get(CONFLICT, space.as_bytes())
}

pub(crate) fn receive(
    ctx: &mut Ctx<'_>,
    message: MessageRef,
    sender: PrincipalId,
    audience: &Audience,
    bytes: &[u8],
) -> Result<()> {
    let Ok(signed) = rtk_codec::from_slice::<Signed<UseLedgerEntry>>(bytes) else {
        return Ok(());
    };
    let entry = &signed.statement;
    let Some(scope) = entry.scope else {
        return Ok(());
    };
    if scope.space != message.space
        || scope.principal != sender
        || !matches!(audience, Audience::Principals(readers) if readers == &entry.readers)
        || !entry.readers.contains(&ctx.principal()?)
    {
        return Ok(());
    }
    let id = budget(message.space, entry.handle, scope.generation);
    if entry.event == LedgerEvent::IssuerConfirmed {
        // Whether `sender` made the secret, whoever reads this for one of theirs says.
        let key = [id.as_slice(), sender.as_bytes()].concat();
        let records = verdict(crate::identity_journal::custody(ctx, sender))?.ok();
        let signer = records.as_ref().and_then(|(records, _)| {
            let mut stated = records.custodians.values();
            stated.find(|stated| signed.verify(&stated.statement_key).is_ok())
        });
        return match signer {
            Some(stated) => ctx.tx.put(CONFIRMED, &key, &(signed, stated.statement_key)),
            None => wait(ctx, sender, message),
        };
    }
    let Some(stamp) = entry.stamp else {
        return Ok(());
    };
    let Some((creator, holders)) = ctx.tx.get::<(PrincipalId, Vec<Holder>)>(HOLDERS, &id)? else {
        return Ok(());
    };
    if !entry.readers.contains(&creator) || !entry.readers.contains(&sender) {
        return Ok(());
    }
    let (slice, start, end) = match stamp {
        SpendStamp::Uncounted => return Ok(()),
        SpendStamp::Partitioned { slice, ordinal }
            if ordinal > 0 && entry.event == LedgerEvent::Use =>
        {
            (Some(slice), ordinal, ordinal)
        }
        SpendStamp::Sequenced { slot, uses, .. } if uses > 0 => {
            match entry.event {
                LedgerEvent::Use if uses == 1 => {}
                LedgerEvent::Relay { transferred, .. } if transferred == uses => {}
                _ => return Ok(()),
            }
            let Some(end) = slot.checked_add(uses) else {
                return Ok(());
            };
            (None, slot, end)
        }
        _ => return Ok(()),
    };
    let mut candidates = holders
        .iter()
        .filter(|h| h.principal == sender && h.slice == slice && end <= h.limit)
        .peekable();
    // A relay moves uses into a slice that only the relayed policy names (§7.11). Whoever signs two
    // uses of one of its places convicts itself, so its signature is all that counts there.
    let relayed = slice.is_some() && holders.iter().all(|h| h.slice != slice);
    if candidates.peek().is_none() && !relayed {
        return Ok(());
    }
    let records = verdict(crate::identity_journal::custody(ctx, sender))?.ok();
    if relayed
        && let Some(stated) = records.as_ref().and_then(|(records, _)| {
            let mut stated = records.custodians.values();
            stated.find(|stated| signed.verify(&stated.statement_key).is_ok())
        })
    {
        let debit = Debit {
            custodian: stated.certificate.statement.custodian_key.into(),
            signer: stated.statement_key,
            record: signed,
        };
        let mut prefix = places(id, slice);
        prefix.extend_from_slice(&debit.signer.to_bytes());
        return compare(ctx, message.space, creator, &prefix, (start, end), debit);
    }
    let mut unknown = relayed;
    for holder in candidates {
        let Some(stated) = records
            .as_ref()
            .and_then(|(records, _)| records.custodians.get(&holder.device))
            .filter(|s| {
                CustodianId::from(s.certificate.statement.custodian_key) == holder.key
                    || s.earlier
                        .iter()
                        .any(|k| CustodianId::from(*k) == holder.key)
            })
        else {
            unknown = true;
            continue;
        };
        if signed.verify(&stated.statement_key).is_ok() {
            let debit = Debit {
                custodian: holder.key,
                signer: stated.statement_key,
                record: signed,
            };
            let prefix = places(id, slice);
            return compare(ctx, message.space, creator, &prefix, (start, end), debit);
        }
    }
    if unknown {
        wait(ctx, sender, message)?;
    }
    Ok(())
}

/// Space and identity journals can arrive independently. Keep a pointer into the original history,
/// never a second copy of unauthenticated bytes.
fn wait(ctx: &mut Ctx<'_>, sender: PrincipalId, message: MessageRef) -> Result<()> {
    let key = [
        sender.as_bytes().as_slice(),
        &seq_key(message.space, message.seq),
    ]
    .concat();
    ctx.tx.put(WAITING, &key, &message)
}

impl crate::Endpoint {
    /// What the custodian of `gift`'s creator signed of the issuer's word that the value of an
    /// earlier generation is revoked, with the key KT has for that custodian.
    pub async fn issuer_confirmed(&self, gift: SecretGift) -> Result<Vec<Confirmed>> {
        self.run(move |ctx| {
            let of = [gift.space.as_bytes().as_slice(), gift.handle.as_bytes()].concat();
            let held: Vec<(Vec<u8>, Confirmed)> = ctx.tx.scan(CONFIRMED, &of)?;
            let by_creator = |(entry, _): &Confirmed| {
                entry.statement.scope.is_some_and(|scope| {
                    scope.principal == gift.creator && scope.generation <= gift.generation
                })
            };
            Ok(held
                .into_iter()
                .map(|(_, said)| said)
                .filter(by_creator)
                .collect())
        })
        .await
    }
}

pub(crate) fn retry(ctx: &mut Ctx<'_>, principal: PrincipalId) -> Result<()> {
    for (key, message) in ctx.tx.scan::<MessageRef>(WAITING, principal.as_bytes())? {
        ctx.tx.delete(WAITING, &key)?;
        let Some(row) = crate::receive::message(ctx.tx, message.space, message.seq)? else {
            continue;
        };
        let Ok(body) = verdict(crate::receive::held_body(ctx.tx, &row))? else {
            continue;
        };
        if let Payload::Control(ControlPayload::Domain { name, body }) = body.payload
            && name == CONTROL
        {
            receive(
                ctx,
                message,
                row.sender,
                &row.header.statement.audience,
                &body,
            )?;
        }
    }
    Ok(())
}

fn compare(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    creator: PrincipalId,
    prefix: &[u8],
    (start, end): (u64, u64),
    second: Debit,
) -> Result<()> {
    let key = |slot: u64| [prefix, &slot.to_be_bytes()].concat();
    // Prior wins are disjoint until a conflict. Only the last range starting
    // before the new end can overlap it. Slice ordinals are exact lookups.
    let first = if start == end {
        ctx.tx.get::<Debit>(SPENT, &key(start))?
    } else {
        ctx.tx
            .last_before::<Debit>(SPENT, prefix, Some(&key(end)))?
            .map(|(_, debit)| debit)
    };
    if let Some(first) = first {
        if same_use(&first, &second) {
            return Ok(());
        }
        let mut audit = SpendAudit::default();
        for debit in [&first, &second] {
            let Some(stamp) = debit.record.statement.stamp else {
                return Err(crate::store::corrupt("missing spend stamp"));
            };
            if audit.observe(stamp).is_err() && !audit.contradicted() {
                return Err(crate::store::corrupt("invalid spend stamp"));
            }
        }
        if audit.contradicted() {
            let proof = Conflict {
                creator,
                first,
                second,
            };
            if let crate::ForkResponse::CustodianRevoked { .. } = proof.response() {
                for debit in [&proof.first, &proof.second] {
                    let scope = debit
                        .record
                        .statement
                        .scope
                        .ok_or_else(|| crate::store::corrupt("spend scope"))?;
                    ctx.tx.put(REVOKED, &debit.signer.to_bytes(), &space)?;
                    ctx.tx
                        .put(REVOKED, &key_of(scope.principal, debit.custodian), &space)?;
                }
            }
            if !ctx.tx.exists(CONFLICT, space.as_bytes())? {
                ctx.tx.put(CONFLICT, space.as_bytes(), &proof)?;
                crate::space::contradict_with(ctx, space, proof.kind())?;
            }
            return Ok(());
        }
    }
    ctx.tx.put(SPENT, &key(start), &second)
}
