//! `after-ack` burns (PRD §8.4, §8.6): what a member needs to check that every recipient endpoint
//! acknowledged a message.
//!
//! The sequencer publishes the signed acknowledgments in the log before the burn. A member checks
//! them itself, against the devices it knows were recipients: those that were members when the
//! message was sequenced, still are, are in its audience and do not belong to its sender. Evidence
//! can arrive ahead of a commit or an identity fact the check depends on. It then waits and is
//! checked again after every item of the space.
use std::collections::BTreeSet;

use rtk_crypto::VerifyingKey;
use rtk_proto::{Audience, Receipt, Signed};
use rtk_types::{BurnTrigger, DeviceId, MessageRef, PrincipalId, Seq, SpaceId, Timestamp};
use serde::{Deserialize, Serialize};

use crate::Result;
use crate::endpoint::Ctx;
use crate::receive::MessageRecord;
use crate::store::{Tx, seq_key};

/// What the sequencer published and this endpoint has not been able to check yet.
const EVIDENCE: &str = "acknowledgment-evidence";
const ACKNOWLEDGED: &str = "acknowledged-by-recipients";
/// The commit that added a member device, for devices added while this endpoint was a member.
/// Every other device was there before any message this endpoint holds.
const MEMBER_SINCE: &str = "member-device-since";

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Evidence {
    target: MessageRef,
    /// The position of the log entry that published it.
    seq: Seq,
    at: Timestamp,
    acknowledgments: Vec<Signed<Receipt>>,
}

/// The checked acknowledgments of every recipient endpoint of a message: its trigger fired.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct Acknowledged {
    pub receipts: Vec<Signed<Receipt>>,
    pub issuers: Vec<(DeviceId, PrincipalId, VerifyingKey)>,
    pub at: Timestamp,
}

pub(crate) fn load(tx: &Tx<'_>, target: MessageRef) -> Result<Option<Acknowledged>> {
    tx.get(ACKNOWLEDGED, &seq_key(target.space, target.seq))
}

/// Whether what the sequencer published about `target` waits to be checked.
pub(crate) fn waits(tx: &Tx<'_>, target: MessageRef) -> Result<bool> {
    tx.exists(EVIDENCE, &seq_key(target.space, target.seq))
}

/// Of the burned message at `key` only its number and link stay (§8.6): its receipts go too.
pub(crate) fn forget(tx: &Tx<'_>, key: &[u8]) -> Result<()> {
    tx.delete(EVIDENCE, key)?;
    tx.delete(ACKNOWLEDGED, key)
}

fn member_key(space: SpaceId, device: DeviceId) -> Vec<u8> {
    [space.as_bytes().as_slice(), device.as_bytes()].concat()
}

/// Follow the member devices across the commit at `seq`.
pub(crate) fn members_changed(
    tx: &Tx<'_>,
    space: SpaceId,
    seq: Seq,
    adds: &[DeviceId],
    removes: &[rtk_proto::DeviceCertificate],
) -> Result<()> {
    for member in removes {
        let device = crate::chain::slot(tx, space, member.principal, member.device)?;
        tx.delete(MEMBER_SINCE, &member_key(space, device))?;
    }
    for device in adds {
        tx.put(MEMBER_SINCE, &member_key(space, *device), &seq)?;
    }
    Ok(())
}

/// The position of the commit that added a member device, if this endpoint was a member then.
pub(crate) fn member_since(tx: &Tx<'_>, space: SpaceId, device: DeviceId) -> Result<Option<Seq>> {
    tx.get(MEMBER_SINCE, &member_key(space, device))
}

/// Take what the sequencer published about a message this endpoint holds.
pub(crate) fn receive(
    ctx: &mut Ctx<'_>,
    seq: Seq,
    at: Timestamp,
    target: MessageRef,
    acknowledgments: &[Signed<Receipt>],
) -> Result<()> {
    let held = crate::receive::message(ctx.tx, target.space, target.seq)?
        .is_some_and(|held| held.reference() == target);
    if !held || acknowledgments.len() > 65_536 {
        return Ok(());
    }
    ctx.tx.put(
        EVIDENCE,
        &seq_key(target.space, target.seq),
        &Evidence {
            target,
            seq,
            at,
            acknowledgments: acknowledgments.to_vec(),
        },
    )?;
    settle(ctx, target.space)
}

/// Indexed by the replacement, even after a later write changes the register again.
pub(crate) const REPLACED: &str = "register-replaced";

impl crate::Endpoint {
    /// Messages this acknowledgment may retire here (§8.4, §9.4). The displaced
    /// value is the one this device held when it applied the replacement.
    pub async fn acknowledgment_burns(&self, target: MessageRef) -> Result<Vec<MessageRef>> {
        self.run(move |ctx| {
            let held = crate::diagnostics::readable_message(ctx, target)?;
            let mut burns = Vec::new();
            let key = seq_key(target.space, target.seq);
            if let Some(seq) = ctx.tx.get::<Seq>(REPLACED, &key)?
                && let Some(previous) = crate::receive::message(ctx.tx, target.space, seq)?
                && previous.has_content()
            {
                burns.push(previous.reference());
            }
            if held.header.statement.burn_class.is_per_principal() || awaits(&held) {
                burns.push(target);
            }
            Ok(burns)
        })
        .await
    }
}

/// Check the evidence that waits in `space`. A message whose recipients all acknowledged burns
/// here now, or is hidden until its floor. Evidence that leaves a recipient out, although this
/// endpoint has applied everything before it, contradicts the space (§8.6).
pub(crate) fn settle(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<()> {
    for (key, evidence) in ctx.tx.scan::<Evidence>(EVIDENCE, space.as_bytes())? {
        let target = evidence.target;
        let replaced = ctx.tx.get::<Seq>(REPLACED, &key)?;
        let Some(held) = crate::receive::message(ctx.tx, space, target.seq)?
            .filter(|held| held.reference() == target && (replaced.is_some() || awaits(held)))
        else {
            ctx.tx.delete(EVIDENCE, &key)?;
            continue;
        };
        let (receipts, issuers, unknown) = verify(ctx, target, &evidence.acknowledgments)?;
        let recipients = recipients(ctx, &held)?;
        if !recipients.is_empty()
            && recipients.iter().all(|(p, d)| {
                issuers
                    .iter()
                    .any(|(issuer, person, _)| issuer == d && person == p)
            })
        {
            ctx.tx.put(
                ACKNOWLEDGED,
                &key,
                &Acknowledged {
                    receipts,
                    issuers,
                    at: evidence.at,
                },
            )?;
            ctx.tx.delete(EVIDENCE, &key)?;
            if let Some(seq) = replaced {
                crate::ops::retire_by(ctx, seq, target, evidence.at.min(ctx.now))?;
                if let Some(previous) = crate::receive::message(ctx.tx, space, seq)? {
                    crate::dispatch::retention_gate(ctx, previous.reference()).map(drop)?;
                }
            }
            if awaits(&held) {
                crate::dispatch::retention_gate(ctx, target).map(drop)?;
            }
        } else if !unknown
            && crate::space::load(ctx.tx, space)?
                .cursor
                .0
                .saturating_add(1)
                >= evidence.seq.0
        {
            ctx.tx.delete(EVIDENCE, &key)?;
            crate::space::contradict_with(ctx, space, "acknowledgments-incomplete")?;
        }
    }
    Ok(())
}

/// Requests and retention duties require receipts. Reading ordinary mail is private
/// unless the recipient opted into observation for the sender and message scope.
pub(crate) fn report_read(ctx: &Ctx<'_>, held: &MessageRecord) -> Result<bool> {
    let message = held.reference();
    let header = &held.header.statement;
    if header.kind == rtk_types::Kind::Request
        || header.burn_class.is_per_principal()
        || awaits(held)
        || ctx
            .tx
            .exists(REPLACED, &seq_key(message.space, message.seq))?
    {
        return Ok(true);
    }
    let record = crate::space::load(ctx.tx, message.space)?;
    let world = crate::consent::world(ctx, &record, held.sender, Some(header.thread))?;
    let action = rtk_proto::ConsentAction::Observation;
    let current = crate::consent::evaluate(ctx, action, &world)?;
    Ok(matches!(
        crate::consent::at_event(ctx, message, action, &world, current)?,
        rtk_policy::ConsentResult::Allow { ceiling: None }
    ))
}

/// Whether `held` burns once it is acknowledged, and its trigger has not been settled yet.
fn awaits(held: &MessageRecord) -> bool {
    held.has_content()
        && held
            .header
            .statement
            .burn_class
            .triggers
            .triggers()
            .contains(&BurnTrigger::AfterAck)
}

fn recipients(
    ctx: &mut Ctx<'_>,
    held: &MessageRecord,
) -> Result<BTreeSet<(PrincipalId, DeviceId)>> {
    let header = &held.header.statement;
    let mut recipients = BTreeSet::new();
    for member in crate::space::roster(ctx, header.space)? {
        let addressed = match &header.audience {
            Audience::ThreadSubscribers => true,
            Audience::Principals(named) => named.contains(&member.principal),
        };
        let slot = crate::chain::slot(ctx.tx, header.space, member.principal, member.device)?;
        let since = member_since(ctx.tx, header.space, slot)?.unwrap_or(Seq(0));
        if addressed && member.principal != held.sender && since < held.annotation.statement.seq {
            recipients.insert((member.principal, member.device));
        }
    }
    Ok(recipients)
}

type Verified = (
    Vec<Signed<Receipt>>,
    Vec<(DeviceId, PrincipalId, VerifyingKey)>,
    bool,
);

/// The acknowledgments of `target` that verify, who issued them, and whether one is signed by a
/// device this endpoint does not know yet. A device may have rotated or retired its key since.
fn verify(
    ctx: &Ctx<'_>,
    target: MessageRef,
    acknowledgments: &[Signed<Receipt>],
) -> Result<Verified> {
    let known = crate::dispatch::roster(ctx.tx, ctx.now, &ctx.inner.trust)?;
    let mut receipts = Vec::new();
    let mut issuers: Vec<(DeviceId, PrincipalId, VerifyingKey)> = Vec::new();
    let mut unknown = false;
    for receipt in acknowledgments {
        let statement = &receipt.statement;
        let rtk_proto::Issuer::Device(device) = statement.issuer() else {
            continue;
        };
        if !statement.kind().acknowledges()
            || statement.subject() != &rtk_proto::ReceiptSubject::Message(target)
        {
            continue;
        }
        let Some(principal) =
            crate::facts::signer(ctx.tx, device, |key| receipt.verify(key).is_ok())?
        else {
            unknown = true;
            continue;
        };
        if issuers
            .iter()
            .any(|(issuer, person, _)| *issuer == device && *person == principal)
        {
            continue;
        }
        if !crate::activation::authorized_report(ctx, principal, statement.kind())? {
            unknown = true;
            continue;
        }
        let key = match known.get(&device) {
            Some(authority) if receipt.verify(&authority.key).is_ok() => Some(authority.key),
            _ => crate::facts::historical_key(ctx.tx, device, receipt)?,
        };
        match key {
            Some(key) => {
                issuers.push((device, principal, key));
                receipts.push(receipt.clone());
            }
            None => unknown = true,
        }
    }
    Ok((receipts, issuers, unknown))
}
