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
    /// An earlier position signed by this broker (§19). A member's own
    /// cursor is never evidence that a restored space must stop.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub witnessed: Option<Box<Witnessed>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum Witnessed {
    Length(Signed<rtk_retention::feed::BurnFeedHead>),
    Delivery(rtk_proto::SignedAnnotation),
}

impl Witnessed {
    fn position(
        &self,
        key: &rtk_crypto::VerifyingKey,
        space: SpaceId,
    ) -> BrokerResult<rtk_types::Seq> {
        let (named, seq) = match self {
            Self::Length(signed) => {
                let head = signed.verify(key)?;
                (head.space, head.through)
            }
            Self::Delivery(signed) => {
                let item = signed.verify(key)?;
                (item.space, item.seq)
            }
        };
        if named != space {
            return Err(BrokerError::refused(Outcome::TargetMismatch));
        }
        Ok(seq)
    }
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

/// Asks for the deletions of a space whose length the broker does not sign, because it lost a part
/// of its messages: it refused [`Query`] as `broker-record-regressed`.
pub const CLOSED: &str = "burn.sync.closed";

/// What a deletion follows from and members otherwise read in the log, from the journal (§8.6). The
/// state changes of a request are not in it: whoever lacks them can only hide the message.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum Evidence {
    /// The receipts of an `after-ack` message.
    Acknowledged {
        target: rtk_types::MessageRef,
        acknowledgments: Vec<Signed<rtk_proto::Receipt>>,
    },
    /// The statement that closed the space.
    SpaceClosed {
        header: Box<rtk_proto::SignedHeader>,
        annotation: Box<rtk_proto::SignedAnnotation>,
    },
}

/// How many receipts one page carries, unless a single deletion needs more.
const RECEIPTS_PER_PAGE: usize = 4096;

/// The answer to [`CLOSED`]: every deletion the journal holds, with its proof and what the journal
/// has of its evidence, and no word on how many messages there were.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ClosedPage {
    pub query: Query,
    pub evidence: Vec<Evidence>,
    pub entries: Vec<Signed<rtk_retention::feed::BurnFeedRecord>>,
    pub head: Signed<rtk_retention::feed::ClosedFeedHead>,
}
impl Statement for ClosedPage {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.burn-feed-closed-page", KeyClass::Broker)
    }
}

fn evidence_of(
    keys: &crate::BrokerKeys,
    event: &rtk_proto::AuthorityEvent,
    acknowledgments: Option<Vec<Signed<rtk_proto::Receipt>>>,
) -> BrokerResult<Option<Evidence>> {
    use crate::wire::LogRecord;
    Ok(match (event, acknowledgments) {
        (rtk_proto::AuthorityEvent::Burn(notice), Some(acknowledgments)) => {
            Some(Evidence::Acknowledged {
                target: rtk_types::MessageRef {
                    space: notice.space,
                    seq: notice.seq,
                    header_digest: notice.header_digest,
                },
                acknowledgments,
            })
        }
        (rtk_proto::AuthorityEvent::SpaceClosed { record, .. }, _) => {
            let (item, said) = crate::closure::statement(record)?;
            let wake = rtk_types::WakeLevel::None;
            let annotation =
                keys.signer()
                    .annotation(item.space, item.seq, item.generation, &said, wake)?;
            match said {
                LogRecord::Message(message) => Some(Evidence::SpaceClosed {
                    header: Box::new(message.header),
                    annotation: Box::new(annotation),
                }),
                _ => None,
            }
        }
        _ => None,
    })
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
    let witnessed = query
        .witnessed
        .as_deref()
        .map(|proof| proof.position(&shared.keys.verifying_key(), query.space))
        .transpose()?;
    let crate::space::Observed { through, at, .. } =
        crate::space::observe(shared, query.space, shared.now(), None, witnessed).await?;
    // No length is signed that some member knows to be too short (§19). Whoever is refused asks for
    // the deletions alone, and an answer without a length is given only where there is none.
    let closed = frame.op == CLOSED;
    if closed == through.is_some() {
        return Err(BrokerError::refused(match closed {
            true => Outcome::PolicyInputStale,
            false => Outcome::BrokerRecordRegressed,
        }));
    }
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
    let mut evidence = Vec::new();
    let mut receipts = 0;
    let mut entries = Vec::new();
    let mut said = journal_entries
        .iter()
        .map(|entry| crate::journal::authority_record(entry.body()))
        .collect::<BrokerResult<Vec<_>>>()?;
    shared.journals.prove(scope, &mut said).await?;
    for (entry, (event, mut data)) in journal_entries.into_iter().zip(said) {
        if let rtk_proto::AuthorityEvent::Burn(notice) = &event {
            crate::succession::burns::project(
                &shared.audit.past,
                &shared.journals.former,
                &shared.keys,
                entry.head(),
                notice,
                &mut data,
            )?;
        }
        if closed {
            let held = data.acknowledgments.as_ref().map_or(0, Vec::len);
            if receipts != 0 && receipts + held > RECEIPTS_PER_PAGE {
                break;
            }
            receipts += held;
            evidence.extend(evidence_of(&shared.keys, &event, data.acknowledgments)?);
        }
        // This projection also redacts entries written before it existed. The independent
        // journal stays byte-for-byte intact so restore and witnessed hashes remain valid.
        let mut head = entry.head();
        head.hash = shared.keys.member_journal_hash(scope, head.hash)?;
        entries.push(Signed::sign(
            rtk_retention::feed::BurnFeedRecord {
                head,
                prev_hash: shared.keys.member_journal_hash(scope, entry.prev_hash())?,
                compacted: match &event {
                    rtk_proto::AuthorityEvent::TombstonesCompacted {
                        compaction,
                        signers,
                    } => Some(Box::new((compaction.as_ref().clone(), signers.clone()))),
                    _ => None,
                },
                notice: match event {
                    rtk_proto::AuthorityEvent::Burn(notice) => Some(notice),
                    _ => None,
                },
                proof: data.burn_proof.map(|proof| *proof),
            },
            shared.keys.signing(),
        )?);
    }
    let space = query.space;
    let key = shared.keys.signing();
    let journal = rtk_proto::FeedHead {
        position: journal.position,
        hash: shared.keys.member_journal_hash(scope, journal.hash)?.0,
    };
    let body = if let Some(through) = through {
        let head = rtk_retention::feed::BurnFeedHead {
            space,
            journal,
            through,
            at,
        };
        let page = Page {
            query,
            entries,
            head: Signed::sign(head, key)?,
        };
        rtk_codec::to_vec(&Signed::sign(page, key)?)?
    } else {
        let head = rtk_retention::feed::ClosedFeedHead { space, journal, at };
        let page = ClosedPage {
            query,
            evidence,
            entries,
            head: Signed::sign(head, key)?,
        };
        rtk_codec::to_vec(&Signed::sign(page, key)?)?
    };
    Ok(Frame {
        body,
        ..frame.clone()
    })
}
