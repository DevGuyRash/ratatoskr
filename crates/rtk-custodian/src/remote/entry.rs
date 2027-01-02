//! Local import at an SC-1 custodian (PRD §7.11, §17.5). The pinned daemon sends
//! metadata and later the activation. Only the local creator supplies value bytes.
use crate::protocol::{CreatorContext, GateAnswer, GateCall, IngestAnswer, ValueSource};
use crate::{Custodian, Error, PolicyBundle, Result};
use rtk_proto::{IngestOrigin, IngestRequest};
use rtk_types::{CustodianClass, Generation, Outcome, RequestId, SecretHandleId, Timestamp};
use std::collections::BTreeMap;
use tokio::{
    sync::Mutex,
    task::JoinSet,
    time::{Duration, timeout},
};

pub(crate) type Entries = Mutex<BTreeMap<RequestId, Plan>>;

pub(crate) struct Plan {
    handle: SecretHandleId,
    generation: Generation,
    creator: CreatorContext,
    request: IngestRequest,
    expires: Timestamp,
}

pub(super) async fn answer(custodian: &Custodian, call: GateCall) -> GateAnswer {
    match call {
        GateCall::PlanEntry {
            creator,
            request,
            expires,
        } => reserve(custodian, creator, request, expires)
            .await
            .map_or_else(
                |error| GateAnswer::Refused(error.outcome),
                GateAnswer::Entry,
            ),
        GateCall::ActivateEntry {
            creator,
            handle,
            confirmation,
            device_key,
            grants,
            evidence,
        } => {
            if custodian.custody().class != CustodianClass::Sc1 {
                return GateAnswer::Refused(Outcome::UnsupportedForRecipient);
            }
            GateAnswer::Activated(Box::new(
                custodian
                    .activate_inner(
                        &creator,
                        handle,
                        &confirmation,
                        &device_key,
                        &grants,
                        &evidence,
                        crate::ingest::Entry::Remote,
                    )
                    .await
                    .unwrap_or_else(|error| IngestAnswer::Refused(error.outcome)),
            ))
        }
        other => crate::serve::answer_gate(custodian, other).await,
    }
}

impl Custodian {
    /// Serialize cancellation with the handoff from a reservation to a staged import.
    pub(crate) async fn cancel_entries(
        &self,
        handle: SecretHandleId,
        ends: impl Fn(Generation) -> bool,
    ) -> bool {
        let mut entries = self.inner.entries.lock().await;
        let before = entries.len();
        entries.retain(|_, plan| plan.handle != handle || !ends(plan.generation));
        entries.len() != before
    }
}

async fn reserve(
    custodian: &Custodian,
    creator: CreatorContext,
    request: IngestRequest,
    expires: Timestamp,
) -> Result<RequestId> {
    if custodian.custody().class != CustodianClass::Sc1 {
        return Err(Outcome::UnsupportedForRecipient.into());
    }
    custodian.can_check_named_keys()?;
    if !(1..=crate::serve::MAX_VALUE_BYTES).contains(&request.value_len) {
        return Err(Error::malformed("entry length"));
    }
    let now = custodian.now();
    let bundle = PolicyBundle::decode(&request.policy)?;
    custodian.check_request(&creator, &request, &bundle)?;
    let policy = bundle.policy;
    let key = custodian.identity().custodian_key;
    let owner = creator.principal;
    if request.origin != IngestOrigin::Import
        || !matches!(request.recipients.as_slice(), [r] if r.principal == owner && r.custodian_key == key)
        || !matches!(policy.recipients.as_slice(), [r] if r.principal == owner && r.custodian == key.into())
        || expires <= now
        || expires > policy.expires
        || expires
            > now
                .saturating_add(crate::serve::IMPORT_PROPOSAL_LIFETIME)
                .saturating_add(rtk_types::defaults::CLOCK_LEAD)
    {
        return Err(Error::policy(
            "entry must be for this custodian and its creator",
        ));
    }
    let id = RequestId::from_bytes(custodian.random());
    let mut entries = custodian.inner.entries.lock().await;
    entries.retain(|_, plan| plan.expires > now);
    if entries.len() >= crate::serve::MAX_ENTRY_PLANS || entries.contains_key(&id) {
        return Err(Outcome::Overloaded.into());
    }
    entries.insert(
        id,
        Plan {
            handle: policy.handle,
            generation: policy.generation,
            creator,
            request,
            expires,
        },
    );
    Ok(id)
}

/// The creator socket on the custodian's machine. The peer must have both the
/// operator's OS identity and the current listener's token.
pub async fn serve_entries(custodian: Custodian, listener: rtk_ipc::IpcListener) -> Result<()> {
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {},
            connection = listener.accept(), if tasks.len() < crate::serve::MAX_ENTRY_CONNECTIONS => {
                let Ok(connection) = connection else {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                };
                let custodian = custodian.clone();
                tasks.spawn(async move {
                    let _ = timeout(Duration::from_secs(crate::serve::ENTRY_CONNECTION_MINUTES * 60), async {
                        let mut stream = connection.authenticate().await?;
                        let answer = enter(&custodian, &mut stream).await
                            .unwrap_or_else(|error| IngestAnswer::Refused(error.outcome));
                        stream.send(&rtk_codec::to_vec(&answer)?).await?;
                        Ok::<_, Error>(())
                    }).await;
                });
            }
        }
    }
}

async fn enter(
    custodian: &Custodian,
    stream: &mut rtk_ipc::AuthenticatedStream,
) -> Result<IngestAnswer> {
    let (id, source): (RequestId, ValueSource) = rtk_codec::from_slice(&stream.recv().await?)?;
    let preview = {
        let entries = custodian.inner.entries.lock().await;
        let plan = entries
            .get(&id)
            .filter(|p| p.expires > custodian.now())
            .ok_or(Outcome::NotFound)?;
        crate::protocol::EntryPreview {
            policy: PolicyBundle::decode(&plan.request.policy)?.policy,
            value_len: plan.request.value_len,
            space: plan.request.space,
            display_name: plan.request.display_name.clone(),
            expires: plan.expires,
            bridge: custodian.served_bridge().cloned(),
        }
    };
    // The person can inspect the exact policy before typing. No plan is spent
    // by a disconnected CLI or by an incomplete value.
    let length = preview.value_len;
    stream.send(&rtk_codec::to_vec(&preview)?).await?;
    let value = stream.recv_secret(length as usize).await?;
    if value.len() as u64 != length {
        return Err(Error::malformed("entry length"));
    }
    // Hold the lock only after reading the bytes. An end racing the upload
    // either removes this plan first or sees the resulting pending import.
    let mut entries = custodian.inner.entries.lock().await;
    let mut plan = entries
        .remove(&id)
        .filter(|p| p.expires > custodian.now())
        .ok_or(Outcome::NotFound)?;
    plan.creator.source = source;
    // The daemon's agent classifier describes another machine.
    let mut exposure = crate::ingest::exposure(source, false);
    exposure.push("an unconfined agent running as the custodian's OS user can see this import. Keep agents out of this account".into());
    Ok(custodian
        .put_with_exposure(&plan.creator, plan.request, value, exposure)
        .await)
}
