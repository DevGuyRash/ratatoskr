//! Authenticated native burn-feed replay with complete tombstones (PRD §8.5–§8.6, §19).
use crate::{BrokerError, BrokerResult};
use rtk_crypto::{KeyClass, StatementClass};
use rtk_proto::{Frame, Scope, Signed, Statement};
use rtk_store::{ApplyTxn, JournalApplier, JournalKind, JournalStore, PrimaryStore, StateTable};
use rtk_types::{Outcome, SpaceId};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Query {
    pub space: SpaceId,
    pub after: u64,
    pub nonce: [u8; 32],
}
impl Statement for Query {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.burn-feed-query", KeyClass::Device)
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Page {
    pub query: Query,
    pub entries: Vec<rtk_proto::JournalEntry>,
    pub head: Signed<rtk_retention::feed::BurnFeedHead>,
}
impl Statement for Page {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.burn-feed-page", KeyClass::Broker)
    }
}

/// Decode the native journal through its owner and expose only PRD-required proof metadata.
pub fn event(body: &[u8]) -> BrokerResult<rtk_proto::AuthorityEvent> {
    Ok(crate::journal::authority_record(body)?.0)
}
pub fn proof(
    body: &[u8],
) -> BrokerResult<Option<(Signed<rtk_proto::Tombstone>, rtk_proto::SignedAnnotation)>> {
    Ok(crate::journal::authority_record(body)?
        .1
        .burn_proof
        .map(|p| *p))
}

pub(crate) async fn handle<P, J>(
    shared: &Arc<crate::context::Shared<P, J>>,
    caller: &crate::Caller,
    frame: &Frame,
) -> BrokerResult<Frame>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    shared.journals.require_not_fail_closed()?;
    let signed: Signed<Query> = crate::wire::decode(&frame.body)?;
    let query = signed.verify(&caller.key)?.clone();
    if shared.is_revoked(caller.principal, caller.device).await? {
        return Err(BrokerError::not_found());
    }
    let scope = Scope::Space(query.space);
    shared.journals.settle(scope).await?;
    let at = shared.now();
    let mut tx = shared
        .journals
        .primary
        .begin_apply(JournalKind::Authority, scope, None)
        .await?;
    let roster: crate::wire::Roster = crate::wire::decode(
        &tx.get_sequenced(StateTable::Registers, crate::space::roster_key())
            .await?
            .ok_or_else(BrokerError::not_found)?,
    )?;
    let state: crate::journal::SpaceState = crate::wire::decode(
        &tx.get_sequenced(StateTable::Registers, crate::journal::space_state_key())
            .await?
            .ok_or_else(BrokerError::not_found)?,
    )?;
    if !roster.members.contains_key(&caller.device) {
        return Err(BrokerError::not_found());
    }
    drop(tx);
    let journal = shared.journals.authority.head(scope).await?;
    if query.after > journal.position {
        return Err(BrokerError::refused(Outcome::PolicyInputStale));
    }
    let entries = shared
        .journals
        .authority
        .read_from(scope, query.after.saturating_add(1), 64)
        .await?
        .into_iter()
        .take_while(|e| e.position() <= journal.position)
        .collect::<Vec<_>>();
    let through = rtk_types::Seq(state.next_seq.0.saturating_sub(1));
    let head = Signed::sign(
        rtk_retention::feed::BurnFeedHead {
            space: query.space,
            journal: rtk_proto::FeedHead {
                position: journal.position,
                hash: journal.hash.0,
            },
            through,
            at,
        },
        shared.keys.signing(),
    )?;
    let page = Signed::sign(
        Page {
            query,
            entries,
            head,
        },
        shared.keys.signing(),
    )?;
    Ok(Frame {
        body: rtk_codec::to_vec(&page)?,
        ..frame.clone()
    })
}
