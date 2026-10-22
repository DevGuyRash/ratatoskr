//! The native endpoint authority feed (§4.6, §7.11, §8.5) over the real WSS binding: a burn is
//! carried as its burn-feed notice instead of failing the feed, a secret revocation as its
//! handle, and a refresh from the endpoint's durable cursors reads only what was journaled
//! since. Cursors the journal cannot continue from are refused. Both stores.

mod common;

use std::sync::Arc;

use common::*;
use rtk_broker::endpoint_feeds::{FeedCursor, FeedQuery, FeedSnapshot};
use rtk_broker::wire::{AuthorityAck, BurnSubmit, RevokeSubmit};
use rtk_proto::{
    BurnRequest, EntryHash, Frame, RevocationId, RevocationTarget, Scope, SendAccepted, Signed,
};
use rtk_types::{MessageRef, Outcome, SecretHandleId, SpaceId};

on_both! {
    burns_and_secret_revocations_are_read_incrementally_from_cursors => incremental;
}

/// Authorizes revoking exactly one secret, as the assembler's owner service would.
struct OneSecret {
    principal: rtk_types::PrincipalId,
    handle: SecretHandleId,
}
impl rtk_broker::SecretRevocations for OneSecret {
    fn authorize(
        &self,
        principal: rtk_types::PrincipalId,
        _space: SpaceId,
        handle: SecretHandleId,
    ) -> rtk_broker::Pending<'_, rtk_broker::BrokerResult<()>> {
        let allowed = (principal, handle) == (self.principal, self.handle);
        Box::pin(async move {
            if allowed {
                Ok(())
            } else {
                Err(rtk_broker::BrokerError::refused(Outcome::PolicyDenied))
            }
        })
    }
}

fn burn(by: &Identity, space: SpaceId, accepted: &SendAccepted) -> BurnSubmit {
    BurnSubmit {
        request: Signed::sign(
            BurnRequest {
                target: MessageRef {
                    space,
                    seq: accepted.annotation.statement.seq,
                    header_digest: accepted.annotation.statement.header_digest,
                },
                requester: by.device,
                requested_at: now(),
            },
            &by.key,
        )
        .unwrap(),
    }
}

/// One `endpoint.feeds` exchange: the verified snapshot, or the refusal.
async fn feeds(
    client: &mut Client,
    broker: &rtk_crypto::VerifyingKey,
    spaces: &[SpaceId],
    cursors: &[FeedCursor],
) -> Result<FeedSnapshot, Outcome> {
    let query = FeedQuery {
        nonce: [random16(), random16()].concat().try_into().unwrap(),
        device: client.id.device,
        spaces: spaces.to_vec(),
        cursors: cursors.to_vec(),
    };
    let frame = client.corr_frame(Frame {
        cap: rtk_proto::caps::SIGNATURE_BINDING.parse().unwrap(),
        op: "endpoint.feeds".into(),
        corr: 0,
        body: rtk_codec::to_vec(&Signed::sign(query.clone(), &client.id.key).unwrap()).unwrap(),
    });
    let reply = client.call_frame(frame).await;
    let Ok(signed) = rtk_codec::from_slice::<Signed<FeedSnapshot>>(&reply.body) else {
        return Err(refused(&reply));
    };
    signed.verify(broker).unwrap();
    let snapshot = signed.statement;
    assert_eq!(
        (
            snapshot.nonce,
            snapshot.device,
            &snapshot.spaces,
            &snapshot.after
        ),
        (query.nonce, query.device, &query.spaces, &query.cursors),
        "the snapshot answers exactly this query"
    );
    Ok(snapshot)
}

fn space_cursor(snapshot: &FeedSnapshot, space: SpaceId) -> FeedCursor {
    *snapshot
        .cursors
        .iter()
        .find(|cursor| cursor.scope == Scope::Space(space))
        .expect("the space was read")
}

async fn incremental(env: Env) {
    let alice_id = env.org.identity();
    let bob_id = env.org.identity();
    let handle = SecretHandleId::from_bytes(random16());
    let broker = env
        .start(Start {
            secret_revocations: Some(Arc::new(OneSecret {
                principal: alice_id.principal,
                handle,
            })),
            ..Start::default()
        })
        .await;
    let mut alice = Client::connect(broker.addr, &env.ca, &alice_id).await;
    let mut bob = Client::connect(broker.addr, &env.ca, &bob_id).await;
    let (space, _) = space_with(&mut alice, &mut [&mut bob]).await;
    let first = send_text(&mut alice, space, 1, b"burned first").await;
    let second = send_text(&mut alice, space, 1, b"burned second").await;
    open_or_refusal::<AuthorityAck>(&alice.call(&burn(&alice_id, space, &first)).await).unwrap();
    open_or_refusal::<AuthorityAck>(
        &alice
            .call(&RevokeSubmit {
                id: RevocationId::from_bytes(random16()),
                target: RevocationTarget::Secret { space, handle },
                compromised_since: None,
                requested_at: now(),
            })
            .await,
    )
    .unwrap();

    // A burn no longer fails the feed: its notice is the burn head's evidence.
    let full = feeds(&mut bob, &broker.key, &[space], &[]).await.unwrap();
    assert!(full.feeds.is_some(), "a complete snapshot claims its heads");
    assert_eq!(full.burns.len(), 1);
    assert_eq!(
        (full.burns[0].space, full.burns[0].seq),
        (space, first.annotation.statement.seq)
    );
    assert_eq!(full.revoked_secrets, vec![handle]);
    let cursor = space_cursor(&full, space);
    assert_eq!(full.after, Vec::new());

    // From the durable cursors nothing journaled before them is read again.
    let again = feeds(&mut bob, &broker.key, &[space], &full.cursors)
        .await
        .unwrap();
    assert!(again.feeds.is_some());
    assert!(again.burns.is_empty() && again.revoked_secrets.is_empty());
    assert_eq!(space_cursor(&again, space), cursor);

    // Only what was journaled after the cursor arrives.
    open_or_refusal::<AuthorityAck>(&alice.call(&burn(&alice_id, space, &second)).await).unwrap();
    let next = feeds(&mut bob, &broker.key, &[space], &full.cursors)
        .await
        .unwrap();
    assert_eq!(
        next.burns
            .iter()
            .map(|notice| notice.seq)
            .collect::<Vec<_>>(),
        vec![second.annotation.statement.seq]
    );
    assert!(next.revoked_secrets.is_empty());
    assert!(space_cursor(&next, space).position > cursor.position);
    let heads = |snapshot: &FeedSnapshot| snapshot.feeds.clone().unwrap().statement.burn_head;
    assert!(
        heads(&next).unwrap().0.position > heads(&full).unwrap().0.position,
        "the burn head advances with the journal"
    );

    // A cursor the journal cannot continue from is refused, never silently restarted.
    let forked = FeedCursor {
        hash: EntryHash([7; 32]),
        ..cursor
    };
    assert_eq!(
        feeds(&mut bob, &broker.key, &[space], &[forked])
            .await
            .err(),
        Some(Outcome::PolicyDenied)
    );
    let ahead = FeedCursor {
        position: space_cursor(&next, space).position + 1,
        ..cursor
    };
    assert_eq!(
        feeds(&mut bob, &broker.key, &[space], &[ahead]).await.err(),
        Some(Outcome::JournalUnavailable)
    );
    let elsewhere = FeedCursor {
        scope: Scope::Space(SpaceId::from_bytes(random16())),
        ..cursor
    };
    assert_eq!(
        feeds(&mut bob, &broker.key, &[space], &[elsewhere])
            .await
            .err(),
        Some(Outcome::PolicyDenied)
    );
    assert_eq!(
        feeds(&mut bob, &broker.key, &[space], &[cursor, cursor])
            .await
            .err(),
        Some(Outcome::PolicyDenied)
    );
    alice.close().await;
    bob.close().await;
    broker.stop().await;
}
