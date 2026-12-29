//! Local import at an SC-1 custodian (PRD §7.11, §17.5). The pinned daemon sends
//! metadata and later the activation. Only the local creator supplies value bytes.
use crate::protocol::{CreatorContext, GateAnswer, GateCall, IngestAnswer, ValueSource};
use crate::{Custodian, Error, PolicyBundle, Result};
use rtk_proto::{IngestOrigin, IngestRequest};
use rtk_types::{CustodianClass, Outcome, RequestId, Timestamp};
use std::collections::BTreeMap;
use tokio::{
    sync::Mutex,
    task::JoinSet,
    time::{Duration, timeout},
};

pub(crate) type Entries = Mutex<BTreeMap<RequestId, Plan>>;

pub(crate) struct Plan {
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
        } => reserve(
            custodian,
            Plan {
                creator,
                request,
                expires,
            },
        )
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
                        true,
                    )
                    .await
                    .unwrap_or_else(|error| IngestAnswer::Refused(error.outcome)),
            ))
        }
        other => crate::serve::answer_gate(custodian, other).await,
    }
}

async fn reserve(custodian: &Custodian, plan: Plan) -> Result<RequestId> {
    if custodian.custody().class != CustodianClass::Sc1 {
        return Err(Outcome::UnsupportedForRecipient.into());
    }
    custodian.can_check_named_keys()?;
    let request = &plan.request;
    if !(1..=crate::serve::MAX_VALUE_BYTES).contains(&request.value_len) {
        return Err(Error::malformed("entry length"));
    }
    let now = custodian.now();
    let bundle = PolicyBundle::decode(&request.policy)?;
    custodian.check_request(&plan.creator, request, &bundle)?;
    let policy = bundle.policy;
    let key = custodian.identity().custodian_key;
    let owner = plan.creator.principal;
    if request.origin != IngestOrigin::Import
        || !matches!(request.recipients.as_slice(), [r] if r.principal == owner && r.custodian_key == key)
        || !matches!(policy.recipients.as_slice(), [r] if r.principal == owner && r.custodian == key.into())
        || plan.expires <= now
        || plan.expires > policy.expires
        || plan.expires
            > now
                .saturating_add(rtk_types::DurationMs::from_mins(15))
                .saturating_add(rtk_types::defaults::CLOCK_LEAD)
    {
        return Err(Error::policy(
            "entry must be for this custodian and its creator",
        ));
    }
    let id = RequestId::from_bytes(custodian.random());
    let mut entries = custodian.inner.entries.lock().await;
    entries.retain(|_, plan| plan.expires > now);
    if entries.len() >= 32 || entries.contains_key(&id) {
        return Err(Outcome::Overloaded.into());
    }
    entries.insert(id, plan);
    Ok(id)
}

/// The creator socket on the custodian's machine. The peer must have both the
/// operator's OS identity and the current listener's token.
pub async fn serve_entries(custodian: Custodian, listener: rtk_ipc::IpcListener) -> Result<()> {
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {},
            connection = listener.accept(), if tasks.len() < 8 => {
                let connection = connection?;
                let custodian = custodian.clone();
                tasks.spawn(async move {
                    let _ = timeout(Duration::from_secs(180), async {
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
    let mut plan = custodian
        .inner
        .entries
        .lock()
        .await
        .remove(&id)
        .filter(|p| p.expires > custodian.now())
        .ok_or(Outcome::NotFound)?;
    plan.creator.source = source;
    // The daemon's agent classifier describes another machine.
    plan.creator.unconfined_same_user_agent = true;
    Ok(custodian.put(&plan.creator, plan.request, value).await)
}
