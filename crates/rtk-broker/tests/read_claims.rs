//! The principal-wide view claim over real TLS on both stores (PRD §8.4): one counter for all of a
//! recipient's devices, recorded before it is granted.
#![cfg(feature = "postgres")]
mod common;

use common::*;
use rtk_broker::read_claim::{CLAIM_WITH_EVIDENCE, READ_CLAIM, ReadClaimGrant, ReadClaimRequest};
use rtk_proto::{Frame, Issuer, Receipt, ReceiptKind, ReceiptSubject, SendAccepted, Signed};
use rtk_types::{BurnClass, BurnTrigger, MessageRef, Outcome, PrincipalId};

on_both! {
    a_hidden_copy_needs_no_second_receipt_transaction => hidden_copy;
    file_access_follows_the_current_view_and_only_its_acknowledgment => files_in_one_view;
    restore_closes_views_claimed_after_backup => claimed_in_gap;
    restore_closes_views_acknowledged_after_backup => acknowledged_in_gap;
    one_bounded_journal_entry_per_attempt => individual;
    devices_of_one_principal_share_the_views => shared;
    a_claim_another_view_overtook_is_asked_again => overtaken;
    a_claim_is_refused_to_everyone_but_a_recipient => refusals;
}

fn receipt(id: &Identity, message: MessageRef) -> Signed<Receipt> {
    let receipt = Receipt::new(
        ReceiptKind::DispatchAttempted,
        ReceiptSubject::Message(message),
        Issuer::Device(id.device),
        now(),
    )
    .unwrap();
    Signed::sign(receipt, &id.key).unwrap()
}

async fn claim(
    client: &mut Client,
    principal: PrincipalId,
    receipt: Signed<Receipt>,
) -> Result<Signed<ReadClaimGrant>, Outcome> {
    claim_by(client, READ_CLAIM, principal, receipt).await
}

async fn claim_by(
    client: &mut Client,
    op: &str,
    principal: PrincipalId,
    receipt: Signed<Receipt>,
) -> Result<Signed<ReadClaimGrant>, Outcome> {
    let request = Signed::sign(ReadClaimRequest { principal, receipt }, &client.id.key).unwrap();
    let frame = client.corr_frame(Frame {
        cap: rtk_proto::caps::SIGNATURE_BINDING.parse().unwrap(),
        op: op.into(),
        corr: 0,
        body: rtk_codec::to_vec(&request).unwrap(),
    });
    if let ReceiptSubject::Message(target) = request.statement.receipt.statement.subject() {
        assert!(rtk_broker::archive_request(&frame, target.space));
        assert!(!rtk_broker::archive_request(
            &frame,
            rtk_types::SpaceId::from_bytes([0; 16])
        ));
    }
    let reply = client.call_frame(frame).await;
    if reply.is::<rtk_proto::Refused>() {
        return Err(refused(&reply));
    }
    Ok(rtk_codec::from_slice(&reply.body).unwrap())
}

/// A message with `triggers` from the owner, once `readers` were handed it.
async fn sent(
    owner: &mut Client,
    space: rtk_types::SpaceId,
    triggers: Vec<BurnTrigger>,
    readers: &mut [&mut Client],
) -> MessageRef {
    let id = owner.id.clone();
    let header = altered_header(&id, space, &Spec::text(), b"seen once", |header| {
        header.burn_class = rtk_proto::HeaderBurnClass {
            triggers: BurnClass::new(triggers),
            hide_until_floor: false,
        };
    });
    let accepted: SendAccepted = open_or_refusal(
        &owner
            .call(&message_with(header, space, 1, b"seen once"))
            .await,
    )
    .unwrap();
    let message = accepted.annotation.statement.message_ref();
    for reader in readers {
        let items = items_through(reader, message.seq.0, WAIT).await;
        assert_eq!(items.last().unwrap().seq(), message.seq.0);
    }
    message
}

async fn shared(env: Env) {
    let broker = env.start(Start::default()).await;
    let owner_id = env.org.identity();
    let laptop_id = env.org.identity();
    let phone_id = env.org.device_of(laptop_id.principal);
    let me = laptop_id.principal;
    let mut owner = Client::connect(broker.addr, &env.ca, &owner_id).await;
    let mut laptop = Client::connect(broker.addr, &env.ca, &laptop_id).await;
    let mut phone = Client::connect(broker.addr, &env.ca, &phone_id).await;
    let (space, _) = space_with(&mut owner, &mut [&mut laptop, &mut phone]).await;

    // Of two devices that ask at once, exactly one may show it.
    let once = sent(
        &mut owner,
        space,
        vec![BurnTrigger::ViewOnce],
        &mut [&mut laptop, &mut phone],
    )
    .await;
    let (left, right) = (receipt(&laptop_id, once), receipt(&phone_id, once));
    let (first, second) = tokio::join!(
        claim(&mut laptop, me, left.clone()),
        claim(&mut phone, me, right.clone())
    );
    let (winner, asked, grant, refusal) = match (first, second) {
        (Ok(grant), Err(refusal)) => (&mut laptop, left, grant, refusal),
        (Err(refusal), Ok(grant)) => (&mut phone, right, grant, refusal),
        other => panic!("exactly one grant: {other:?}"),
    };
    assert_eq!(refusal, Outcome::TargetBurned);
    let granted = grant.verify(&broker.key).unwrap();
    assert_eq!(granted.receipt, asked);
    assert_eq!(granted.prior.attempts(), 0);
    assert_eq!(granted.prior.target(), once);
    // Its own request again is the same grant, so a lost answer loses no view; another attempt
    // of the same device is another view, and there is none.
    assert_eq!(claim(winner, me, asked).await.unwrap(), grant);
    let id = winner.id.clone();
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    assert_eq!(
        claim(winner, me, receipt(&id, once)).await.unwrap_err(),
        Outcome::TargetBurned
    );

    // `after-n-reads` counts attempts across the devices, and the count outlives the broker.
    let twice = sent(
        &mut owner,
        space,
        vec![BurnTrigger::AfterNReads { n: 2 }],
        &mut [&mut laptop, &mut phone],
    )
    .await;
    for client in [owner, laptop, phone] {
        client.close().await;
    }
    broker.stop().await;
    let restored = older_primary(&env).await;
    let broker = env.start(Start::default()).await;
    let mut laptop = Client::connect(broker.addr, &env.ca, &laptop_id).await;
    claim(&mut laptop, me, receipt(&laptop_id, twice))
        .await
        .unwrap();
    laptop.close().await;
    broker.stop().await;
    let broker = env
        .start_with(&restored, env.seed, Start::default(), None)
        .await;
    let mut laptop = Client::connect(broker.addr, &env.ca, &laptop_id).await;
    let mut phone = Client::connect(broker.addr, &env.ca, &phone_id).await;
    let second = claim(&mut phone, me, receipt(&phone_id, twice))
        .await
        .unwrap();
    assert_eq!(second.verify(&broker.key).unwrap().prior.attempts(), 1);
    assert_eq!(
        claim(&mut laptop, me, receipt(&laptop_id, twice))
            .await
            .unwrap_err(),
        Outcome::TargetBurned
    );
    laptop.close().await;
    phone.close().await;
    broker.stop().await;
}

/// PRD §8.4 counts per attempt: a receipt another device's view overtook says so, and its device
/// takes the view that is left with a new one.
async fn overtaken(env: Env) {
    let broker = env.start(Start::default()).await;
    let owner_id = env.org.identity();
    let laptop_id = env.org.identity();
    let phone_id = env.org.device_of(laptop_id.principal);
    let me = laptop_id.principal;
    let mut owner = Client::connect(broker.addr, &env.ca, &owner_id).await;
    let mut laptop = Client::connect(broker.addr, &env.ca, &laptop_id).await;
    let mut phone = Client::connect(broker.addr, &env.ca, &phone_id).await;
    let (space, _) = space_with(&mut owner, &mut [&mut laptop, &mut phone]).await;
    let message = sent(
        &mut owner,
        space,
        vec![BurnTrigger::AfterNReads { n: 4 }],
        &mut [&mut laptop, &mut phone],
    )
    .await;
    let pause = || tokio::time::sleep(std::time::Duration::from_millis(5));
    let unsent = receipt(&laptop_id, message);
    pause().await;
    claim(&mut phone, me, receipt(&phone_id, message))
        .await
        .unwrap();
    // One that never arrived, and one that was recorded and whose answer was lost.
    assert_eq!(
        claim(&mut laptop, me, unsent).await.unwrap_err(),
        Outcome::CasConflict
    );
    pause().await;
    let lost = receipt(&laptop_id, message);
    claim(&mut laptop, me, lost.clone()).await.unwrap();
    pause().await;
    claim(&mut phone, me, receipt(&phone_id, message))
        .await
        .unwrap();
    assert_eq!(
        claim(&mut laptop, me, lost).await.unwrap_err(),
        Outcome::CasConflict
    );
    pause().await;
    let last = claim(&mut laptop, me, receipt(&laptop_id, message))
        .await
        .unwrap();
    assert_eq!(last.verify(&broker.key).unwrap().prior.attempts(), 3);
    for client in [owner, laptop, phone] {
        client.close().await;
    }
    broker.stop().await;
}

async fn refusals(env: Env) {
    let broker = env.start(Start::default()).await;
    let owner_id = env.org.identity();
    let reader_id = env.org.identity();
    let outsider_id = env.org.identity();
    let mut owner = Client::connect(broker.addr, &env.ca, &owner_id).await;
    let mut reader = Client::connect(broker.addr, &env.ca, &reader_id).await;
    let mut outsider = Client::connect(broker.addr, &env.ca, &outsider_id).await;
    let (space, _) = space_with(&mut owner, &mut [&mut reader]).await;
    let message = sent(
        &mut owner,
        space,
        vec![BurnTrigger::ViewOnce],
        &mut [&mut reader],
    )
    .await;
    let me = reader_id.principal;
    // For another principal, with another device's receipt, by someone outside the space, and for
    // a message this space does not hold.
    assert_eq!(
        claim(
            &mut reader,
            owner_id.principal,
            receipt(&reader_id, message)
        )
        .await
        .unwrap_err(),
        Outcome::PolicyDenied
    );
    assert!(
        claim(&mut reader, me, receipt(&owner_id, message))
            .await
            .is_err()
    );
    assert!(
        claim(
            &mut outsider,
            outsider_id.principal,
            receipt(&outsider_id, message)
        )
        .await
        .is_err()
    );
    let elsewhere = MessageRef {
        header_digest: rtk_types::HeaderDigest::from_bytes([9; 32]),
        ..message
    };
    assert!(
        claim(&mut reader, me, receipt(&reader_id, elsewhere))
            .await
            .is_err()
    );
    // A message whose views are not counted has no claim to take.
    let plain = sent(&mut owner, space, vec![], &mut [&mut reader]).await;
    assert_eq!(
        claim(&mut reader, me, receipt(&reader_id, plain))
            .await
            .unwrap_err(),
        Outcome::PolicyDenied
    );
    // None of the refusals took the view.
    claim(&mut reader, me, receipt(&reader_id, message))
        .await
        .unwrap();
    for client in [owner, reader, outsider] {
        client.close().await;
    }
    broker.stop().await;
}

async fn individual(env: Env) {
    let broker = env.start(Start::default()).await;
    let id = env.org.identity();
    let reader = env.org.identity();
    let mut owner = Client::connect(broker.addr, &env.ca, &id).await;
    let mut member = Client::connect(broker.addr, &env.ca, &reader).await;
    let (space, _) = space_with(&mut owner, &mut [&mut member]).await;
    let message = sent(
        &mut owner,
        space,
        vec![BurnTrigger::AfterNReads { n: 12 }],
        &mut [&mut member],
    )
    .await;
    let scope = rtk_proto::Scope::Space(space);
    let scope_key = SqlParam::Bytes(rtk_codec::to_vec(&scope).unwrap());
    let before = env
        .query_count(
            Db::Authority,
            "SELECT count(*) FROM journal_entries WHERE scope=$1",
            std::slice::from_ref(&scope_key),
        )
        .await;
    let start = now();
    for previous in 0..12 {
        let requested = Receipt::new(
            ReceiptKind::DispatchAttempted,
            ReceiptSubject::Message(message),
            Issuer::Device(reader.device),
            start.saturating_add(rtk_types::DurationMs::from_millis(previous)),
        )
        .unwrap();
        let signed = Signed::sign(requested, &reader.key).unwrap();
        let reply = claim(&mut member, reader.principal, signed.clone())
            .await
            .unwrap();
        assert_eq!(
            u64::from(reply.verify(&broker.key).unwrap().prior.attempts()),
            previous
        );
        assert_eq!(
            claim(&mut member, reader.principal, signed)
                .await
                .unwrap()
                .statement,
            reply.statement
        );
    }
    let rows = env.query_pairs(Db::Authority,
        "SELECT position, CAST(length(body) AS BIGINT) FROM journal_entries WHERE scope=$1 AND position>$2 ORDER BY position",
        &[scope_key, SqlParam::Int(before)]).await;
    assert_eq!(rows.len(), 12);
    // Both counters fit one byte. No earlier 32-byte receipt digest can be present.
    assert!(
        rows.iter().all(|(_, size)| size.abs_diff(rows[0].1) < 32),
        "{rows:?}"
    );
    owner.close().await;
    member.close().await;
    broker.stop().await;
}

use rtk_broker::{
    blob::{BlobChunk, BlobGet, BlobPut, BlobSeal},
    sequencer_key::FileRead,
    wire::Accepted,
};

async fn send_file(
    owner: &mut Client,
    a: &mut Client,
    b: &mut Client,
    space: rtk_types::SpaceId,
    limit: u32,
) -> (
    MessageRef,
    rtk_proto::files::SequencerKey,
    [u8; 32],
    Vec<Vec<u8>>,
) {
    let owner_id = owner.id.clone();
    let bytes = vec![4; rtk_crypto::CHUNK_SIZE + 1];
    let (chunks, attached) = rtk_crypto::seal_attachment(&mut rtk_crypto::OsRng, &bytes).unwrap();
    let blob = attached.ciphertext_hash;
    for (i, chunk) in chunks.iter().enumerate() {
        open_or_refusal::<Accepted>(
            &owner
                .call(&BlobPut {
                    cards: None,
                    space,
                    blob,
                    index: i as u32,
                    chunk: chunk.clone(),
                })
                .await,
        )
        .unwrap();
    }
    open_or_refusal::<Accepted>(
        &owner
            .call(&BlobSeal {
                space,
                blob,
                chunks: 2,
            })
            .await,
    )
    .unwrap();
    let header = altered_header(&owner_id, space, &Spec::text(), b"with text", |h| {
        h.burn_class.triggers = BurnClass::new([if limit == 1 {
            BurnTrigger::ViewOnce
        } else {
            BurnTrigger::AfterNReads { n: 2 }
        }]);
    });
    let mut send = message_with(header, space, 1, b"with text");
    let key = attach(owner, &mut send, &[(blob, None)], now()).await;
    let accepted: SendAccepted = open_or_refusal(&owner.call(&send).await).unwrap();
    let message = accepted.annotation.statement.message_ref();
    for reader in [a, b] {
        items_through(reader, message.seq.0, WAIT).await;
    }

    (message, key, blob, chunks)
}

fn ack(id: &Identity, message: MessageRef, n: u32) -> rtk_proto::Receipts {
    rtk_proto::Receipts {
        receipts: vec![
            Signed::sign(
                Receipt::new(
                    ReceiptKind::AcknowledgedByAgent,
                    ReceiptSubject::Message(message),
                    Issuer::Device(id.device),
                    now(),
                )
                .unwrap()
                .acknowledging_view(n)
                .unwrap(),
                &id.key,
            )
            .unwrap(),
        ],
    }
}

async fn files_in_one_view(env: Env) {
    let broker = env.start(Start::default()).await;
    let owner_id = env.org.identity();
    let left = env.org.identity();
    let right = env.org.device_of(left.principal);
    let mut owner = Client::connect(broker.addr, &env.ca, &owner_id).await;
    let mut a = Client::connect(broker.addr, &env.ca, &left).await;
    let mut b = Client::connect(broker.addr, &env.ca, &right).await;
    let (space, _) = space_with(&mut owner, &mut [&mut a, &mut b]).await;

    for limit in [1, 2] {
        let (message, key, blob, chunks) =
            send_file(&mut owner, &mut a, &mut b, space, limit).await;
        let read = |id: &Identity, index| {
            FileRead::seal(key, id.device, message, BlobGet { space, blob, index }).unwrap()
        };
        assert_eq!(refused(&a.call(&read(&left, 0)).await), Outcome::NotFound);
        let mut last = receipt(&left, message);
        claim(&mut a, left.principal, last.clone()).await.unwrap();
        let first: BlobChunk = open_or_refusal(&a.call(&read(&left, 0)).await).unwrap();
        assert_eq!(first.chunk, chunks[0]);
        assert_eq!(refused(&b.call(&read(&right, 0)).await), Outcome::NotFound);
        if limit == 2 {
            last = receipt(&right, message);
            claim(&mut b, right.principal, last.clone()).await.unwrap();
            assert_eq!(refused(&a.call(&read(&left, 1)).await), Outcome::NotFound);
            open_or_refusal::<Accepted>(&a.call(&ack(&left, message, 1)).await).unwrap();
        }
        let (viewer, id) = if limit == 1 {
            (&mut a, &left)
        } else {
            (&mut b, &right)
        };
        let next = read(id, 1);
        let second: BlobChunk = open_or_refusal(&viewer.call(&next).await).unwrap();
        assert_eq!(second.chunk, chunks[1]);
        open_or_refusal::<Accepted>(&viewer.call(&ack(id, message, limit)).await).unwrap();
        assert_eq!(refused(&viewer.call(&next).await), Outcome::NotFound);
        // The closed view is not granted again. The other device gets the proof that none is left.
        assert_eq!(
            claim_by(viewer, CLAIM_WITH_EVIDENCE, id.principal, last.clone())
                .await
                .unwrap_err(),
            Outcome::CasConflict
        );
        let (other, other_id) = if limit == 1 {
            (&mut b, &right)
        } else {
            (&mut a, &left)
        };
        let asked = receipt(other_id, message);
        let proof = claim_by(other, CLAIM_WITH_EVIDENCE, other_id.principal, asked)
            .await
            .unwrap();
        assert_eq!(proof.verify(&broker.key).unwrap().receipt, last);
        assert_eq!(
            claim(&mut a, left.principal, receipt(&left, message))
                .await
                .unwrap_err(),
            Outcome::TargetBurned
        );
    }
    for client in [a, b, owner] {
        client.close().await;
    }
    broker.stop().await;
}

async fn claimed_in_gap(env: Env) {
    restore_claims(env, false).await;
}
async fn acknowledged_in_gap(env: Env) {
    restore_claims(env, true).await;
}

// AT-RST-12. The authority journal counts attempts. An acknowledgment
// after the snapshot leaves no record there, so close even a shown view.
async fn restore_claims(env: Env, before: bool) {
    let broker = env.start(Start::default()).await;
    let author = env.org.identity();
    let left = env.org.identity();
    let right = env.org.device_of(left.principal);
    let mut owner = Client::connect(broker.addr, &env.ca, &author).await;
    let mut a = Client::connect(broker.addr, &env.ca, &left).await;
    let mut b = Client::connect(broker.addr, &env.ca, &right).await;
    let (space, _) = space_with(&mut owner, &mut [&mut a, &mut b]).await;
    let mut cases = Vec::new();
    for limit in [1, 2] {
        let (message, _, blob, chunks) = send_file(&mut owner, &mut a, &mut b, space, limit).await;
        if before {
            claim(&mut a, left.principal, receipt(&left, message))
                .await
                .unwrap();
        }
        cases.push((message, blob, chunks, limit));
    }
    for client in [owner, a, b] {
        client.close().await;
    }
    broker.stop().await;
    let backup = older_primary(&env).await;
    let broker = env.start(Start::default()).await;
    let mut a = Client::connect(broker.addr, &env.ca, &left).await;
    for &(message, blob, _, _) in &cases {
        if !before {
            claim(&mut a, left.principal, receipt(&left, message))
                .await
                .unwrap();
        }
        let read = read_for(&mut a, message, blob).await;
        open_or_refusal::<BlobChunk>(&a.call(&read).await).unwrap();
        if before {
            open_or_refusal::<Accepted>(&a.call(&ack(&left, message, 1)).await).unwrap();
        }
    }
    a.close().await;
    broker.stop().await;
    let broker = counting::restore_files(&env, &backup, space, Start::default())
        .await
        .unwrap();
    assert_eq!(broker.mode, rtk_broker::ServingMode::Serving);
    let mut a = Client::connect(broker.addr, &env.ca, &left).await;
    let mut b = Client::connect(broker.addr, &env.ca, &right).await;
    for (message, blob, chunks, limit) in cases {
        for client in [&mut a, &mut b] {
            let read = read_for(client, message, blob).await;
            assert_eq!(refused(&client.call(&read).await), Outcome::NotFound);
        }
        if limit == 2 {
            let grant = claim(&mut b, right.principal, receipt(&right, message))
                .await
                .unwrap();
            assert_eq!(grant.statement.prior.attempts(), 1);
            let read = read_for(&mut b, message, blob).await;
            let first = open_or_refusal::<BlobChunk>(&b.call(&read).await).unwrap();
            assert_eq!(first.chunk, chunks[0]);
        }
        for (client, id) in [(&mut a, &left), (&mut b, &right)] {
            assert_eq!(
                claim(client, id.principal, receipt(id, message))
                    .await
                    .unwrap_err(),
                Outcome::TargetBurned
            );
        }
    }
    a.close().await;
    b.close().await;
    broker.stop().await;
}

async fn hidden_copy(env: Env) {
    use rtk_types::DurationMs;
    use std::sync::{Arc, atomic::Ordering};
    let clock = Arc::new(rtk_env::ManualClock::new(now()));
    let options = Start {
        clock: Some(clock.clone()),
        ..Start::default()
    };
    let (broker, calls) = match env.backend {
        Backend::Sqlite => {
            let (broker, primary, _) = counting::start(&env, options).await;
            (broker, primary.sequenced_calls)
        }
        Backend::Postgres => {
            let (broker, primary, _) = counting::start_pg(&env, options, 8).await;
            (broker, primary.sequenced_calls)
        }
    };
    let (owner, reader) = (env.org.identity(), env.org.identity());
    let mut sender = Client::connect(broker.addr, &env.ca, &owner).await;
    let mut viewer = Client::connect(broker.addr, &env.ca, &reader).await;
    let (space, _) = space_with(&mut sender, &mut [&mut viewer]).await;
    let header = altered_header(&owner, space, &Spec::text(), b"hidden", |header| {
        header.retention_class = rtk_types::RetentionClass::new(
            DurationMs::from_mins(1),
            Some(DurationMs::from_hours(1)),
        )
        .unwrap();
        header.burn_class = rtk_proto::HeaderBurnClass {
            triggers: BurnClass::new([BurnTrigger::AfterDuration {
                after: DurationMs::from_secs(10),
            }]),
            hide_until_floor: true,
        };
    });
    let accepted: SendAccepted = open_or_refusal(
        &sender
            .call(&message_with(header, space, 1, b"hidden"))
            .await,
    )
    .unwrap();
    let target = accepted.annotation.statement.message_ref();
    clock.advance(DurationMs::from_secs(15));
    // The first check publishes the receipt if maintenance has not already done so.
    // A repeat needs only the scan's fenced snapshot. Allow a concurrent tick.
    let mut fewest = usize::MAX;
    for n in 0..4 {
        let before = calls.load(Ordering::Relaxed);
        let result = claim(&mut viewer, reader.principal, receipt(&reader, target)).await;
        assert!(matches!(result, Err(Outcome::NotVisible)));
        if n > 0 {
            fewest = fewest.min(calls.load(Ordering::Relaxed) - before);
        }
    }
    assert_eq!(fewest, 1);
    viewer.close().await;
    sender.close().await;
    broker.stop().await;
}
