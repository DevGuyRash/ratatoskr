//! The principal-wide view claim of `view-once` and `after-n-reads` messages (PRD §8.4, §8.6): a
//! recipient's devices share one counter, and only the device whose signed attempt the broker
//! recorded may show the message. The space's sequencer is the one writer. It commits the attempt
//! before it signs the grant, so a grant that is lost has still consumed its view.
use crate::{BrokerError, BrokerResult, Caller};
use rtk_crypto::{KeyClass, StatementClass};
use rtk_proto::{Audience, Frame, Issuer, Receipt, ReceiptSubject, Signed, Statement};
use rtk_retention::{copy::ReadClaims, integrity::DeviceAuthority};
use rtk_store::{
    ApplyTxn, JournalApplier, JournalStore, PrimaryStore, SequencedTxn, SequencerLease, StateTable,
    StoreError,
};
use rtk_types::{MessageRef, Outcome, PrincipalId};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

/// The operation on `caps::SIGNATURE_BINDING`.
pub const READ_CLAIM: &str = "read.claim";
/// Also return the last grant as evidence of exhaustion to another device of the same principal.
pub const CLAIM_WITH_EVIDENCE: &str = "read.claim-with-evidence";

/// A recipient device's signed `dispatch-attempted` receipt, to be recorded before it shows the
/// message. Sending the same receipt again asks for the same grant again; it never takes a second
/// view. Once another attempt was recorded after it, the answer is `cas-conflict`: views may be
/// left, and the device asks with a new receipt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadClaimRequest {
    /// The principal whose devices share the counter.
    pub principal: PrincipalId,
    /// The device's receipt, bound to the exact message.
    pub receipt: Signed<Receipt>,
}
impl Statement for ReadClaimRequest {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.read-claim-request", KeyClass::Device)
    }
}

/// The broker's permission for one recorded attempt. `prior` is the claimed state immediately
/// before `receipt` was applied to it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadClaimGrant {
    /// The claimed counter before this receipt.
    pub prior: ReadClaims,
    /// The exact receipt the broker recorded.
    pub receipt: Signed<Receipt>,
}
impl Statement for ReadClaimGrant {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.sdk.read-grant", KeyClass::Broker)
    }
}

/// The counter of one `(message, principal)` and the grant it last gave.
#[derive(Serialize, Deserialize)]
struct Row {
    claims: ReadClaims,
    granted: ReadClaimGrant,
    restore: u64,
}

/// One authority-journal entry. The historical signer verifies this receipt
/// even if the device has rotated since. Old receipts stay in the primary only.
#[derive(Serialize, Deserialize)]
struct Attempt {
    previous: u32,
    principal: PrincipalId,
    signer: rtk_crypto::VerifyingKey,
    receipt: Signed<Receipt>,
    class: rtk_proto::HeaderBurnClass,
}

impl Attempt {
    fn advance(&self, message: MessageRef, previous: Option<Row>) -> BrokerResult<Row> {
        let Issuer::Device(device) = self.receipt.statement.issuer() else {
            return Err(BrokerError::refused(Outcome::PolicyDenied));
        };
        let refused = |error: rtk_retention::Error| BrokerError::from_outcome(&error);
        let mut claims = match previous {
            Some(row) => row.claims,
            None => ReadClaims::new(message, self.principal, &self.class).map_err(refused)?,
        };
        if claims.attempts() != self.previous
            || claims.target() != message
            || claims.principal() != self.principal
        {
            return Err(BrokerError::refused(Outcome::CasConflict));
        }
        claims.recover_unconfirmed();
        claims.claim(device).map_err(refused)?;
        if claims.overtook(&self.receipt).map_err(refused)? {
            return Err(BrokerError::refused(Outcome::CasConflict));
        }
        let granted = ReadClaimGrant {
            prior: claims.clone(),
            receipt: self.receipt.clone(),
        };
        let devices = [(
            device,
            DeviceAuthority {
                principal: self.principal,
                key: self.signer,
            },
        )]
        .into();
        claims
            .record_attempt(&self.receipt, &devices)
            .map_err(refused)?;
        Ok(Row {
            claims,
            granted,
            restore: 0,
        })
    }
}

fn key(message: MessageRef, principal: PrincipalId) -> rtk_proto::DedupKey {
    let mut bytes = message.seq.0.to_be_bytes().to_vec();
    bytes.extend_from_slice(principal.as_bytes());
    crate::wire::state_key("read-claim", &bytes)
}

/// The message a request frame names; its space's sequencer answers it.
pub(crate) fn target(frame: &Frame) -> Option<MessageRef> {
    let signed: Signed<ReadClaimRequest> = crate::wire::decode(&frame.body).ok()?;
    match signed.statement.receipt.statement.subject() {
        ReceiptSubject::Message(message) => Some(*message),
        _ => None,
    }
}

/// Check that the session's own device asks, for its own principal, with its own receipt.
pub(crate) fn verify(
    caller: &Caller,
    frame: &Frame,
) -> BrokerResult<(MessageRef, ReadClaimRequest)> {
    let message = target(frame).ok_or(BrokerError::refused(Outcome::Malformed))?;
    let signed: Signed<ReadClaimRequest> = crate::wire::decode(&frame.body)?;
    let request = signed.verify(&caller.key)?.clone();
    let receipt = request.receipt.verify(&caller.key)?;
    if request.principal != caller.principal || receipt.issuer() != Issuer::Device(caller.device) {
        return Err(BrokerError::refused(Outcome::PolicyDenied));
    }
    Ok((message, request))
}

/// Record the attempt in the sequencer's own transaction and return what the broker may grant.
/// The caller established that this device was handed the message and that it is not burned.
pub(crate) async fn record<P, J>(
    shared: &crate::context::Shared<P, J>,
    lease: SequencerLease,
    mut tx: P::Txn,
    caller: &Caller,
    message: MessageRef,
    request: ReadClaimRequest,
    version: (rtk_types::Generation, Option<u64>),
) -> BrokerResult<ReadClaimGrant>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let stored = tx
        .ciphertext(message.seq)
        .await?
        .ok_or(BrokerError::refused(Outcome::TargetBurned))?;
    let crate::wire::LogRecord::Message(sent) = crate::wire::LogRecord::decode(&stored)? else {
        return Err(BrokerError::refused(Outcome::PolicyDenied));
    };
    let header = &sent.header.statement;
    let addressed = match &header.audience {
        Audience::ThreadSubscribers => true,
        Audience::Principals(principals) => principals.contains(&caller.principal),
    };
    if sent.header.digest()? != message.header_digest
        || !addressed
        || !header.burn_class.is_per_principal()
    {
        return Err(BrokerError::refused(Outcome::PolicyDenied));
    }
    let key = key(message, caller.principal);
    let prior = tx.get(StateTable::Registers, key).await?;
    let previous = prior
        .as_deref()
        .map(crate::wire::decode::<Row>)
        .transpose()?;
    if let Some(row) = &previous {
        // A repeated receipt gets its grant again only while that view is open. Another receipt
        // gets the last grant as evidence once no view is left.
        if row.granted.receipt == request.receipt {
            if !row.claims.open_for(caller.device) || row.restore != restore_epoch(&mut tx).await? {
                return Err(BrokerError::refused(Outcome::CasConflict));
            }
            return Ok(row.granted.clone());
        }
        let mut claims = row.claims.clone();
        claims.recover_unconfirmed();
        if claims.consumed() {
            return Ok(row.granted.clone());
        }
    }
    let attempt = Attempt {
        previous: previous.as_ref().map_or(0, |row| row.claims.attempts()),
        principal: caller.principal,
        signer: caller.key,
        receipt: request.receipt,
        class: header.burn_class.clone(),
    };
    let row = attempt.advance(message, previous)?;
    drop(tx);
    let event = rtk_proto::AuthorityEvent::ViewConsumed {
        space: message.space,
        counter: crate::wire::encode(&attempt)?,
    };
    shared
        .journals
        .commit_authority(lease, &event, move |tx| {
            Box::pin(async move {
                if tx
                    .get(crate::journal::burn_key(message.seq))
                    .await?
                    .is_some()
                {
                    return Err(StoreError::Refused(Outcome::TargetBurned));
                }
                let state = tx
                    .get_sequenced(StateTable::Registers, crate::journal::space_state_key())
                    .await?
                    .as_deref()
                    .map(rtk_codec::from_slice::<crate::journal::SpaceState>)
                    .transpose()
                    .map_err(crate::journal::store_invalid)?;
                if state.map(|state| state.retention_version()) != Some(version)
                    || tx.get_sequenced(StateTable::Registers, key).await? != prior
                {
                    return Err(StoreError::Refused(Outcome::CasConflict));
                }
                Ok(())
            })
        })
        .await?;
    Ok(row.granted)
}

pub(crate) async fn handle<P, J>(
    shared: &Arc<crate::context::Shared<P, J>>,
    caller: &Caller,
    frame: &Frame,
) -> BrokerResult<Frame>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let (message, request) = verify(caller, frame)?;
    let asked = request.receipt.clone();
    let granted = crate::session::ask(
        rtk_types::DurationMs::from_millis(shared.limits.retry_after_ms),
        crate::space::handle(shared, message.space),
        |reply| crate::space::Command::ReadClaim {
            caller: caller.clone(),
            message,
            request,
            reply,
        },
    )
    .await?;
    if frame.op == READ_CLAIM && granted.receipt != asked {
        return Err(BrokerError::refused(Outcome::TargetBurned));
    }
    let grant = Signed::sign(granted, shared.keys.signing())?;
    Ok(Frame {
        body: rtk_codec::to_vec(&grant)?,
        ..frame.clone()
    })
}

pub(crate) async fn apply(
    tx: &mut impl ApplyTxn,
    space: rtk_types::SpaceId,
    counter: &[u8],
) -> rtk_store::StoreResult<()> {
    use crate::journal::{store_encode, store_invalid};
    let mut row = if let Ok(attempt) = rtk_codec::from_slice::<Attempt>(counter) {
        let ReceiptSubject::Message(message) = attempt.receipt.statement.subject() else {
            return Err(StoreError::Refused(Outcome::Malformed));
        };
        let previous = tx
            .get_sequenced(StateTable::Registers, key(*message, attempt.principal))
            .await?
            .as_deref()
            .map(rtk_codec::from_slice::<Row>)
            .transpose()
            .map_err(store_invalid)?;
        attempt.advance(*message, previous).map_err(store_invalid)?
    } else {
        // Older journals stored a complete projection. Never rewrite their chain.
        rtk_codec::from_slice::<Row>(counter).map_err(store_invalid)?
    };
    row.restore = tx
        .get_sequenced(StateTable::Registers, restore_key())
        .await?
        .as_deref()
        .map(rtk_codec::from_slice::<u64>)
        .transpose()
        .map_err(store_invalid)?
        .unwrap_or_default();
    if row.claims.target().space != space {
        return Err(StoreError::Refused(Outcome::Malformed));
    }
    tx.put_sequenced(
        StateTable::Registers,
        key(row.claims.target(), row.claims.principal()),
        store_encode(&row)?,
    )
    .await
}

pub(crate) fn restore_key() -> rtk_proto::DedupKey {
    crate::wire::state_key("restore-epoch", b"")
}

async fn restore_epoch(tx: &mut impl SequencedTxn) -> BrokerResult<u64> {
    Ok(tx
        .get(StateTable::Registers, restore_key())
        .await?
        .as_deref()
        .map(crate::wire::decode)
        .transpose()?
        .unwrap_or_default())
}

pub(crate) async fn open_for(
    tx: &mut impl SequencedTxn,
    caller: &Caller,
    message: MessageRef,
) -> BrokerResult<bool> {
    let Some(bytes) = tx
        .get(StateTable::Registers, key(message, caller.principal))
        .await?
    else {
        return Ok(false);
    };
    let row: Row = crate::wire::decode(&bytes)?;
    Ok(row.claims.target() == message
        && row.claims.open_for(caller.device)
        && row.restore == restore_epoch(tx).await?)
}

/// Receipt signatures and issuer were verified by the session's space actor.
pub(crate) async fn close(
    tx: &mut impl SequencedTxn,
    caller: &Caller,
    message: MessageRef,
    receipt: &Signed<Receipt>,
) -> BrokerResult<()> {
    let Some(ordinal) = receipt.statement.view() else {
        return Ok(());
    };
    let key = key(message, caller.principal);
    let Some(bytes) = tx.get(StateTable::Registers, key).await? else {
        return Ok(());
    };
    let mut row: Row = crate::wire::decode(&bytes)?;
    if row.claims.target() == message
        && row.claims.attempts() == ordinal
        && row.claims.open_for(caller.device)
    {
        let roster = [(
            caller.device,
            DeviceAuthority {
                principal: caller.principal,
                key: caller.key,
            },
        )]
        .into();
        row.claims
            .acknowledge(receipt, &roster)
            .map_err(|e| BrokerError::from_outcome(&e))?;
        tx.put(StateTable::Registers, key, crate::wire::encode(&row)?)
            .await?;
    }
    Ok(())
}
