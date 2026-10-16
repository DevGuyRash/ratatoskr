//! Native endpoint authority freshness (§4.6, §7.11). A signed response binds the caller,
//! fresh challenge and exact space set to durable authority heads observed by this broker.
use crate::{BrokerError, BrokerResult, context::Shared};
use rtk_crypto::{KeyClass, StatementClass};
use rtk_proto::{AuthorityEvent, FeedHead, Frame, KtTreeHead, Scope, Signed, Statement};
use rtk_store::{ApplyTxn, JournalApplier, JournalKind, JournalStore, PrimaryStore, StateTable};
use rtk_types::{DeviceId, Outcome, SecretHandleId, SpaceId, Timestamp};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, sync::Arc};

#[derive(Clone, Serialize, Deserialize)]
pub struct FeedQuery {
    pub nonce: [u8; 32],
    pub device: DeviceId,
    pub spaces: Vec<SpaceId>,
}
impl Statement for FeedQuery {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.sdk.authority-feed-query", KeyClass::Device)
    }
}

/// Wire-compatible with the SDK's existing feed document. Values are never feed data.
#[derive(Clone, Serialize, Deserialize)]
pub struct AuthorityFeeds {
    pub revocation_head: Option<(FeedHead, Timestamp)>,
    pub revoked_tokens: Vec<Vec<u8>>,
    pub burn_head: Option<(FeedHead, Timestamp)>,
    pub tombstones: Vec<Signed<rtk_proto::Tombstone>>,
    pub kt_head: Option<KtTreeHead>,
    pub kt_at: Option<Timestamp>,
}
impl Statement for AuthorityFeeds {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.sdk.authority-feeds", KeyClass::Broker)
    }
}
#[derive(Serialize, Deserialize)]
pub struct FeedSnapshot {
    pub nonce: [u8; 32],
    pub device: DeviceId,
    pub spaces: Vec<SpaceId>,
    pub feeds: Signed<AuthorityFeeds>,
    pub revoked_secrets: Vec<SecretHandleId>,
}
impl Statement for FeedSnapshot {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.sdk.authority-feed-snapshot", KeyClass::Broker)
    }
}

pub(crate) async fn handle<P, J>(
    shared: &Arc<Shared<P, J>>,
    caller: &crate::Caller,
    frame: &Frame,
) -> BrokerResult<Frame>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    shared.journals.require_not_fail_closed()?;
    let signed: Signed<FeedQuery> = crate::wire::decode(&frame.body)?;
    let query = signed.verify(&caller.key)?;
    if query.device != caller.device
        || query.spaces.len() > 1024
        || query.spaces.iter().collect::<BTreeSet<_>>().len() != query.spaces.len()
    {
        return Err(BrokerError::refused(Outcome::PolicyDenied));
    }
    if shared.is_revoked(caller.principal, caller.device).await? {
        return Err(BrokerError::refused(Outcome::NotAdmitted));
    }
    // The timestamp precedes all observations: later concurrent commits remain within the
    // PRD freshness bound, and cannot be mislabeled as having preceded this snapshot.
    let at = shared.now();
    let mut scopes = BTreeSet::from([
        Scope::Principal(caller.principal),
        Scope::Org(caller.org),
        Scope::Deployment,
    ]);
    for space in &query.spaces {
        shared.journals.settle(Scope::Space(*space)).await?;
        let mut tx = shared
            .journals
            .primary
            .begin_apply(JournalKind::Authority, Scope::Space(*space), None)
            .await?;
        let bytes = tx
            .get_sequenced(StateTable::Registers, crate::space::roster_key())
            .await?
            .ok_or_else(BrokerError::not_found)?;
        let roster: crate::wire::Roster = crate::wire::decode(&bytes)?;
        if !roster.members.contains_key(&caller.device) {
            return Err(BrokerError::not_found());
        }
        scopes.insert(Scope::Space(*space));
    }
    let mut position = 0u64;
    let mut heads = Vec::new();
    let mut revoked_secrets = BTreeSet::new();
    let mut tombstones = Vec::new();
    for scope in scopes {
        let head = shared.journals.authority.head(scope).await?;
        position = position
            .checked_add(head.position)
            .ok_or_else(|| BrokerError::refused(Outcome::JournalUnavailable))?;
        heads.push((scope, head.position, head.hash));
        let mut from = 1;
        while from <= head.position {
            let entries = shared
                .journals
                .authority
                .read_from(scope, from, 128)
                .await?;
            if entries.is_empty() {
                return Err(BrokerError::refused(Outcome::JournalUnavailable));
            }
            for entry in entries {
                if entry.position() > head.position {
                    break;
                }
                from = entry
                    .position()
                    .checked_add(1)
                    .ok_or_else(|| BrokerError::refused(Outcome::JournalUnavailable))?;
                let (event, data) = crate::journal::authority_record(entry.body())?;
                match event {
                    AuthorityEvent::Revocation {
                        target: rtk_proto::RevocationTarget::Secret { handle, .. },
                        ..
                    } => {
                        revoked_secrets.insert(handle);
                    }
                    AuthorityEvent::Burn(notice) => {
                        let (tombstone, annotation) = data
                            .burn_proof
                            .ok_or_else(|| BrokerError::refused(Outcome::PolicyInputStale))?
                            .as_ref()
                            .clone();
                        tombstone.verify(&shared.keys.verifying_key())?;
                        annotation.verify(&shared.keys.verifying_key())?;
                        if tombstone.statement.notice()? != notice
                            || annotation.statement.message_ref()
                                != (rtk_types::MessageRef {
                                    space: notice.space,
                                    seq: notice.seq,
                                    header_digest: notice.header_digest,
                                })
                        {
                            return Err(BrokerError::refused(Outcome::PolicyDenied));
                        }
                        tombstones.push(tombstone);
                    }
                    _ => {}
                }
            }
        }
    }
    let head = FeedHead {
        position,
        hash: rtk_proto::tagged_digest("ratatoskr.sdk.authority-head-set", &heads)?,
    };
    let kt = shared.kt.head();
    let feeds = Signed::sign(
        AuthorityFeeds {
            revocation_head: Some((head, at)),
            revoked_tokens: Vec::new(),
            burn_head: Some((head, at)),
            tombstones,
            kt_head: Some(KtTreeHead {
                tree_size: kt.size,
                root_hash: kt.root,
            }),
            kt_at: Some(at),
        },
        shared.keys.signing(),
    )?;
    let snapshot = Signed::sign(
        FeedSnapshot {
            nonce: query.nonce,
            device: query.device,
            spaces: query.spaces.clone(),
            feeds,
            revoked_secrets: revoked_secrets.into_iter().collect(),
        },
        shared.keys.signing(),
    )?;
    Ok(Frame {
        cap: frame.cap.clone(),
        op: frame.op.clone(),
        corr: frame.corr,
        body: rtk_codec::to_vec(&snapshot)?,
    })
}
