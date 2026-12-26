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
    let mut claims = match prior.as_deref() {
        Some(bytes) => {
            let row: Row = crate::wire::decode(bytes)?;
            if row.granted.receipt == request.receipt {
                return Ok(row.granted);
            }
            row.claims
        }
        None => ReadClaims::new(message, caller.principal, &header.burn_class)
            .map_err(|error| BrokerError::from_outcome(&error))?,
    };
    let refused = |error: rtk_retention::Error| BrokerError::from_outcome(&error);
    // An earlier attempt stays consumed whether or not its device ever acknowledged it.
    claims.recover_unconfirmed();
    claims.claim(caller.device).map_err(refused)?;
    // Another attempt was recorded since the device signed this one. The refusal is its own, so
    // that the device signs again instead of giving up the views that are left.
    if claims.overtook(&request.receipt).map_err(refused)? {
        return Err(BrokerError::refused(Outcome::CasConflict));
    }
    let granted = ReadClaimGrant {
        prior: claims.clone(),
        receipt: request.receipt,
    };
    let devices = [(
        caller.device,
        DeviceAuthority {
            principal: caller.principal,
            key: caller.key,
        },
    )]
    .into();
    claims
        .record_attempt(&granted.receipt, &devices)
        .map_err(refused)?;
    let row = Row { claims, granted };
    drop(tx);
    let event = rtk_proto::AuthorityEvent::ViewConsumed {
        space: message.space,
        counter: crate::wire::encode(&row)?,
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
                if tx.get_sequenced(StateTable::Registers, key).await? != prior {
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
    let (reply, answer) = tokio::sync::oneshot::channel();
    crate::space::handle(shared, message.space).submit(
        crate::space::Command::ReadClaim {
            caller: caller.clone(),
            message,
            request,
            reply,
        },
        rtk_types::DurationMs::from_millis(shared.limits.retry_after_ms),
    )?;
    let granted = answer
        .await
        .map_err(|_| BrokerError::refused(Outcome::TargetUnavailable))??;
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
    let row: Row = rtk_codec::from_slice(counter).map_err(crate::journal::store_invalid)?;
    if row.claims.target().space != space {
        return Err(StoreError::Refused(Outcome::Malformed));
    }
    tx.put_sequenced(
        StateTable::Registers,
        key(row.claims.target(), row.claims.principal()),
        counter.to_vec(),
    )
    .await
}
