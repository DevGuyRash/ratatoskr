//! Authenticated native burn-feed replay with complete tombstones (PRD §8.5–§8.6, §19).
use crate::{BrokerError, BrokerResult};
use rtk_crypto::{KeyClass, StatementClass};
use rtk_proto::{Frame, Scope, Signed, Statement};
use rtk_store::{JournalApplier, JournalStore, PrimaryStore};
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
    pub entries: Vec<Signed<rtk_retention::feed::BurnFeedRecord>>,
    pub head: Signed<rtk_retention::feed::BurnFeedHead>,
}
impl Statement for Page {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.burn-feed-page", KeyClass::Broker)
    }
}

pub(crate) async fn handle<P, J>(
    shared: &Arc<crate::context::Shared<P, J>>,
    caller: &crate::Caller,
    frame: &Frame,
    visibility: &crate::session::Visibility,
) -> BrokerResult<Frame>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    shared.journals.require_not_fail_closed()?;
    let signed: Signed<Query> = crate::wire::decode(&frame.body)?;
    let query = signed.verify(&caller.key)?.clone();
    if shared.caller_revoked(caller).await? {
        return Err(BrokerError::not_found());
    }
    let scope = Scope::Space(query.space);
    shared.journals.settle(scope).await?;
    let journal = crate::endpoint_feeds::member_head(shared, query.space, caller).await?;
    visibility.established().await;
    let (through, at) = crate::space::observe(shared, query.space, shared.now()).await?;
    if query.after > journal.position {
        return Err(BrokerError::refused(Outcome::PolicyInputStale));
    }
    let journal_entries = shared
        .journals
        .authority
        .read_from(scope, query.after.saturating_add(1), 64)
        .await?
        .into_iter()
        .take_while(|e| e.position() <= journal.position)
        .collect::<Vec<_>>();
    let entries = journal_entries
        .into_iter()
        .map(|entry| {
            let (event, mut data) = crate::journal::authority_record(entry.body())?;
            if let rtk_proto::AuthorityEvent::Burn(notice) = &event {
                crate::succession::burns::project(
                    &shared.audit.past,
                    &shared.keys,
                    entry.head(),
                    notice,
                    &mut data,
                )?;
            }
            // This projection also redacts entries written before it existed. The independent
            // journal stays byte-for-byte intact so restore and witnessed hashes remain valid.
            let mut head = entry.head();
            head.hash = shared.keys.member_journal_hash(scope, head.hash)?;
            Ok(Signed::sign(
                rtk_retention::feed::BurnFeedRecord {
                    head,
                    prev_hash: shared.keys.member_journal_hash(scope, entry.prev_hash())?,
                    notice: match event {
                        rtk_proto::AuthorityEvent::Burn(notice) => Some(notice),
                        _ => None,
                    },
                    proof: data.burn_proof.map(|proof| *proof),
                },
                shared.keys.signing(),
            )?)
        })
        .collect::<BrokerResult<Vec<_>>>()?;
    let head = Signed::sign(
        rtk_retention::feed::BurnFeedHead {
            space: query.space,
            journal: rtk_proto::FeedHead {
                position: journal.position,
                hash: shared.keys.member_journal_hash(scope, journal.hash)?.0,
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
