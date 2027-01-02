//! The native endpoint authority feed (§4.6, §7.11, §8.5) over the real WSS binding: a burn is
//! carried as its burn-feed notice instead of failing the feed, a secret revocation as its
//! handle, and a refresh from the endpoint's durable cursors reads only what was journaled
//! since. Cursors the journal cannot continue from are refused. Both stores.

mod common;

use common::*;
use rtk_broker::SpacePolicy;
use rtk_broker::endpoint_feeds::{FeedCursor, FeedSnapshot, RevokedSecret};
use rtk_broker::wire::{AuthorityAck, BurnSubmit, PolicyChange, RevokeSubmit, SecretRevocationAck};
use rtk_proto::custody::{CustodyMember, GrantAnchor};
use rtk_proto::{
    BurnRequest, EntryHash, Frame, RevocationId, RevocationTarget, Scope, SendAccepted, Signed,
};
use rtk_types::{Generation, Kind, MessageRef, OpClass, Outcome, SecretHandleId, Seq, SpaceId};

on_both! {
    both_feeds_require_the_roster_identity_and_allow_rotation => roster_identity;
    a_feed_checks_both_the_principal_and_its_device => same_number;
    burns_and_secret_revocations_are_read_incrementally_from_cursors => incremental;
    a_burn_crossing_a_key_change_goes_by_the_journal_clock => across_rotation;
    a_custodians_page_names_every_control_after_the_signed_grants => controls;
    a_member_gets_a_slow_answer_and_a_stranger_the_uniform_refusal => slow;
}

/// Publish the space's policy with grants signed by `signer`, as of `through`.
async fn anchor(
    client: &mut Client,
    signer: &Identity,
    space: SpaceId,
    held: &mut SpacePolicy,
    through: u64,
) -> Result<(), Outcome> {
    let mut policy = held.clone();
    policy.generation = held.generation.next().unwrap();
    policy.custody = Some(
        Signed::sign(
            GrantAnchor {
                space,
                through: Seq(through),
                grants: [through as u8; 32],
                issuer: signer.device,
            },
            &signer.key,
        )
        .unwrap(),
    );
    let change = PolicyChange {
        space,
        policy: policy.clone(),
    };
    open_or_refusal::<AuthorityAck>(&client.call(&change).await)?;
    *held = policy;
    Ok(())
}

async fn control(client: &mut Client, space: SpaceId, held: &SpacePolicy) -> SendAccepted {
    let spec = Spec {
        kind: Kind::Control,
        op_class: OpClass::Control,
        policy_generation: held.generation,
        ..Spec::text()
    };
    let sent = message(&client.id, space, 0, &spec, b"sealed");
    open_or_refusal(&client.call(&sent).await).unwrap()
}

/// §7.11 step 3. The broker cannot read what a control says. A custodian learns from it which ones
/// there are, so that nobody on the way can leave out a stop.
async fn controls(env: Env) {
    let _others = PAUSES.read().await;
    let broker = env.start(Start::default()).await;
    let owner = env.org.identity();
    let mut client = Client::connect(broker.addr, &env.ca, &owner).await;
    let space = create_space(&mut client).await;
    let mut held = SpacePolicy::new_private(owner.principal);
    // Behind the grants, and from the first one on.
    let (everything, first_on) = (Some(Seq(u64::MAX)), Some(Seq(0)));
    let page = feeds_with(&mut client, &broker.key, &[space], &[], everything)
        .await
        .unwrap();
    assert_eq!(page.custody, None, "nobody signed any grants");

    let before = control(&mut client, space, &held).await;
    let through = before.annotation.statement.seq.0;
    // The grants are the publisher's own word, and none about what is still to come.
    let stranger = env.org.identity();
    for (signer, through) in [(&stranger, through), (&owner, through + 100)] {
        assert!(
            anchor(&mut client, signer, space, &mut held, through)
                .await
                .is_err()
        );
    }
    anchor(&mut client, &owner, space, &mut held, through)
        .await
        .unwrap();
    let first = control(&mut client, space, &held).await;
    let spec = Spec {
        policy_generation: held.generation,
        ..Spec::text()
    };
    let text = message(&client.id, space, 0, &spec, b"no control");
    open_or_refusal::<SendAccepted>(&client.call(&text).await).unwrap();
    // This control goes through the authority journal, between two ordinary controls.
    let change = Spec {
        kind: Kind::Control,
        op_class: OpClass::Control,
        claim: Some((rtk_proto::StateChange::AuthorityChange, Generation(0))),
        policy_generation: held.generation,
        ..Spec::text()
    };
    let sent = message(&owner, space, 0, &change, b"sealed authority");
    let second: SendAccepted = open_or_refusal(&client.call(&sent).await).unwrap();
    drop(client);
    broker.stop().await;

    // Another primary over the same store lists the same ones.
    let broker = env.start(Start::default()).await;
    let mut client = Client::connect(broker.addr, &env.ca, &owner).await;
    let third = control(&mut client, space, &held).await;
    let head = feeds_with(&mut client, &broker.key, &[space], &[], everything)
        .await
        .unwrap()
        .custody
        .unwrap();
    assert_eq!(Some(&head.anchor), held.custody.as_ref());
    assert_eq!(
        head.members.get(&owner.device),
        Some(&CustodyMember {
            principal: owner.principal,
            key: owner.key.verifying_key(),
            since: head.members[&owner.device].since,
        })
    );
    let digest = |accepted: &SendAccepted| {
        let annotation = &accepted.annotation.statement;
        (annotation.seq, annotation.header_digest)
    };
    let listed: Vec<_> = head
        .controls
        .iter()
        .map(|mark| {
            assert_eq!(mark.sender, owner.principal);
            (mark.seq, mark.header.digest().unwrap())
        })
        .collect();
    assert_eq!(listed, [&first, &second, &third].map(digest));

    // Newer grants take in what came before them.
    let through = second.annotation.statement.seq.0;
    anchor(&mut client, &owner, space, &mut held, through)
        .await
        .unwrap();
    let head = feeds_with(&mut client, &broker.key, &[space], &[], everything)
        .await
        .unwrap()
        .custody
        .unwrap();
    assert_eq!(
        head.controls.iter().map(|c| c.seq).collect::<Vec<_>>(),
        [third.annotation.statement.seq]
    );
    // More than a page holds, and nobody signs new grants: the rest follows.
    for _ in 0..256 {
        control(&mut client, space, &held).await;
    }
    let mut after = everything;
    let mut behind = Vec::new();
    for more in [true, false] {
        let head = feeds_with(&mut client, &broker.key, &[space], &[], after)
            .await
            .unwrap()
            .custody
            .unwrap();
        assert_eq!(head.more, more);
        after = Some(head.through);
        behind.extend(head.controls.into_iter().map(|c| c.seq));
    }
    assert_eq!(behind.len(), 1 + 256);
    assert_eq!(behind[0], third.annotation.statement.seq);
    assert!(behind.is_sorted());
    // Whoever read all of it is told nothing twice.
    let head = feeds_with(&mut client, &broker.key, &[space], &[], after)
        .await
        .unwrap()
        .custody
        .unwrap();
    assert!(head.controls.is_empty() && !head.more);
    assert_eq!(Some(head.through), after);
    // Once grants take them in, whoever saw none of them is told all, a page at a time.
    let last = control(&mut client, space, &held).await;
    let through = last.annotation.statement.seq.0;
    anchor(&mut client, &owner, space, &mut held, through)
        .await
        .unwrap();
    let mut after = first_on;
    let mut told = Vec::new();
    for more in [true, false] {
        let head = feeds_with(&mut client, &broker.key, &[space], &[], after)
            .await
            .unwrap()
            .custody
            .unwrap();
        assert_eq!(head.more, more);
        assert_eq!(Some(head.through), head.controls.last().map(|c| c.seq));
        after = Some(head.through);
        told.extend(head.controls.into_iter().map(|c| c.seq));
    }
    assert_eq!(told.len(), 4 + 256 + 1);
    assert_eq!(told[0], before.annotation.statement.seq);
    assert!(told.is_sorted());
    // A position that is no control's would skip some.
    let between = feeds_with(
        &mut client,
        &broker.key,
        &[space],
        &[],
        Some(Seq(second.annotation.statement.seq.0 - 1)),
    )
    .await;
    assert!(matches!(between, Err(Outcome::PolicyDenied)));
    broker.stop().await;
}

async fn same_number(env: Env) {
    let _others = PAUSES.read().await;
    let broker = env.start(Start::default()).await;
    let owner = env.org.identity();
    let mut other = env.org.identity();
    other.device = owner.device;
    other.certificate = env.org.enrolled(
        other.principal,
        other.device,
        &other.key,
        other.certificate.statement.client_class,
    );
    let mut member = Client::connect(broker.addr, &env.ca, &owner).await;
    let space = create_space(&mut member).await;
    let mut stranger = Client::connect(broker.addr, &env.ca, &other).await;
    broker
        .running
        .kt_append(
            rtk_kt::LookupIdentifier::Principal(owner.principal),
            kt_entry_of(owner.principal, &owner.credential, &[&owner.certificate]),
        )
        .await;
    let page = feeds(&mut member, &broker.key, &[], &[]).await.unwrap();
    let proof = page.home.unwrap();
    let checked = proof.verify(&broker.key).unwrap();
    assert_eq!(
        checked.listed(checked.at).unwrap().certificate,
        owner.certificate.statement
    );
    assert!(
        checked
            .listed(
                checked
                    .at
                    .saturating_add(rtk_types::DurationMs::from_days(1))
            )
            .is_none()
    );
    let other_page = feeds(&mut stranger, &broker.key, &[], &[]).await.unwrap();
    assert!(other_page.home.unwrap().statement.directory.is_none());
    assert_eq!(
        feeds(&mut stranger, &broker.key, &[space], &[]).await.err(),
        Some(Outcome::NotFound)
    );
    feeds(&mut member, &broker.key, &[space], &[])
        .await
        .unwrap();
    let add = commit(&owner, space, 0, Generation(1), &[&other], &[]);
    open_or_refusal::<SendAccepted>(&member.call(&add).await).unwrap();
    for client in [&mut member, &mut stranger] {
        feeds(client, &broker.key, &[space], &[]).await.unwrap();
        resume(client, space, 0).await;
    }
    // The common fixture normally assumes globally distinct device numbers.
    // Begin the second person's independent chain at genesis.
    let prior = sender_head(space, &owner);
    rewind_sender(space, &other, None);
    let reply = send_text(&mut stranger, space, 1, b"second principal").await;
    rewind_sender(space, &owner, prior);
    let answer = send_text(&mut member, space, 1, b"first principal").await;
    assert_eq!(
        answer.annotation.statement.seq.0,
        reply.annotation.statement.seq.0 + 1
    );
    use rtk_broker::wire::{KeptReports, Report, ReportsRead};
    open_or_refusal::<AuthorityAck>(&stranger.call(&burn(&other, space, &reply)).await).unwrap();
    let read = ReportsRead { space, taken: 0 };
    let page: KeptReports = open_or_refusal(&stranger.call(&read).await).unwrap();
    assert!(
        page.reports
            .iter()
            .any(|report| matches!(report, Report::Receipt(signed)
        if signed.verify(&broker.key).unwrap().subject() ==
            &rtk_proto::ReceiptSubject::Message(reply.annotation.statement.message_ref())))
    );
    let page: KeptReports = open_or_refusal(&member.call(&read).await).unwrap();
    assert!(page.reports.is_empty());

    // Each principal must approve the deletion independently, even with the same device number.
    use rtk_broker::compact::{COMPACT, Open, Submit};
    let ask =
        async |client: &mut Client, who: &Identity, signed: Option<rtk_proto::CompactSigner>| {
            let submit = Signed::sign(Submit { space, signed }, &who.key).unwrap();
            let frame = client.corr_frame(Frame {
                cap: rtk_proto::caps::SIGNATURE_BINDING.parse().unwrap(),
                op: COMPACT.into(),
                corr: 0,
                body: rtk_codec::to_vec(&submit).unwrap(),
            });
            open_or_refusal::<Open>(&client.call_frame(frame).await).unwrap()
        };
    let open = ask(&mut member, &owner, None).await;
    assert_eq!(open.missing, 2);
    let proposal = open.proposal.unwrap();
    let sign = |who: &Identity, from| rtk_proto::CompactSigner {
        certificate: who.certificate.clone(),
        statement: Signed::sign(proposal.statement(from, who.device).unwrap(), &who.key).unwrap(),
    };
    let first = ask(&mut member, &owner, Some(sign(&owner, Seq(0)))).await;
    assert_eq!(first.missing, 1);
    assert!(!ask(&mut stranger, &other, None).await.answered);
    let last = ask(&mut stranger, &other, Some(sign(&other, Seq(1)))).await;
    assert_eq!(last.missing, 0);
    broker.stop().await;
}

/// A store that answers late keeps no member from what it asked for. For everybody else a private
/// space and one that does not exist stay alike, in what is said and in when (§13.9).
/// Whoever pauses the broker at a named point does it alone: the first visit of anybody counts.
static PAUSES: tokio::sync::RwLock<()> = tokio::sync::RwLock::const_new(());

async fn slow(env: Env) {
    let _others = PAUSES.read().await;
    // Only this backend lets a test hold up the one table the answer needs.
    let Some(pg) = &env.pg else { return };
    let broker = env.start(Start::default()).await;
    let mut alice = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let mut stranger = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let space = create_space(&mut alice).await;
    send_text(&mut alice, space, 0, b"members only").await;

    let pool = pg.pool(&pg.authority, 1);
    let mut db = pool.get().await.unwrap();
    let lock = db.transaction().await.unwrap();
    lock.batch_execute("LOCK TABLE journal_heads IN ACCESS EXCLUSIVE MODE")
        .await
        .unwrap();
    let (key, spaces) = (broker.key, [space]);
    let mut answer = Box::pin(feeds(&mut alice, &key, &spaces, &[]));
    let refusals = async {
        let mut said = Vec::new();
        for asked in [space, SpaceId::from_bytes(random16())] {
            let started = std::time::Instant::now();
            said.push(feeds(&mut stranger, &key, &[asked], &[]).await.err());
            assert!(started.elapsed() >= std::time::Duration::from_millis(250));
        }
        assert!(said[0].is_some());
        assert_eq!(said[0], said[1]);
    };
    tokio::select! {
        early = &mut answer => panic!("nothing could be read yet: {:?}", early.err()),
        () = refusals => {}
    }
    lock.rollback().await.unwrap();
    assert_eq!(answer.await.unwrap().logs[0].0, space);
    broker.stop().await;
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

fn space_cursor(snapshot: &FeedSnapshot, space: SpaceId) -> FeedCursor {
    *snapshot
        .cursors
        .iter()
        .find(|cursor| cursor.scope == Scope::Space(space))
        .expect("the space was read")
}

async fn burn_page(client: &mut Client, space: SpaceId) -> Frame {
    let query = rtk_broker::burn_feed::Query {
        witnessed: None,
        space,
        after: 0,
        nonce: [random16(), random16()].concat().try_into().unwrap(),
    };
    let frame = client.corr_frame(Frame {
        cap: rtk_proto::caps::SIGNATURE_BINDING.parse().unwrap(),
        op: "burn.sync".into(),
        corr: 0,
        body: rtk_codec::to_vec(&Signed::sign(query, &client.id.key).unwrap()).unwrap(),
    });
    client.call_frame(frame).await
}

async fn read_both(
    client: &mut Client,
    key: &rtk_crypto::VerifyingKey,
    space: SpaceId,
) -> (Result<(), Outcome>, Result<(), Outcome>) {
    let snapshot = feeds(client, key, &[space], &[]).await.map(|snapshot| {
        assert_eq!(snapshot.logs[0].0, space);
    });
    let reply = burn_page(client, space).await;
    let page = rtk_codec::from_slice::<Signed<rtk_broker::burn_feed::Page>>(&reply.body)
        .map_err(|_| refused(&reply))
        .map(|page| assert_eq!(page.verify(key).unwrap().query.space, space));
    (snapshot, page)
}

async fn roster_identity(env: Env) {
    let _others = PAUSES.read().await;
    let broker = env.start(Start::default()).await;
    let id = env.org.identity();
    let mut member = Client::connect(broker.addr, &env.ca, &id).await;
    let space = create_space(&mut member).await;
    assert_eq!(
        read_both(&mut member, &broker.key, space).await,
        (Ok(()), Ok(()))
    );

    let next = env.org.identity().key;
    let mut change = commit(&id, space, 0, Generation(1), &[], &[]);
    change.rotation = Some(Box::new(rtk_broker::wire::KeyRotation {
        rotation: rtk_identity::DeviceKeyRotation::sign(
            id.principal,
            id.device,
            &id.key,
            &next,
            now(),
        )
        .unwrap(),
        certificate: Signed::sign(
            rtk_proto::DeviceCertificate {
                device_key: next.verifying_key(),
                admitted_by: rtk_proto::Admitter::Device(id.device),
                ..id.certificate.statement.clone()
            },
            &next,
        )
        .unwrap(),
    }));
    open_or_refusal::<SendAccepted>(&member.call(&change).await).unwrap();
    assert_eq!(
        read_both(&mut member, &broker.key, space).await,
        (Ok(()), Ok(()))
    );
    member.close().await;

    // Neither the previous key under another principal nor an unadmitted key suffices.
    let mut other = env.org.identity();
    other.key = id.key.clone();
    for mut stranger in [other, env.org.device_of(id.principal)] {
        stranger.device = id.device;
        stranger.certificate = env.org.enrolled(
            stranger.principal,
            id.device,
            &stranger.key,
            rtk_types::ClientClass::Native,
        );
        let mut client = Client::connect(broker.addr, &env.ca, &stranger).await;
        for asked in [SpaceId::from_bytes(random16()), space] {
            assert_eq!(
                read_both(&mut client, &broker.key, asked).await,
                (Err(Outcome::NotFound), Err(Outcome::NotFound))
            );
        }
        client.close().await;
    }
    broker.stop().await;
}

async fn incremental(env: Env) {
    let _others = PAUSES.read().await;
    let alice_id = env.org.identity();
    let bob_id = env.org.identity();
    let handle = SecretHandleId::from_bytes(random16());
    let broker = env.start(Start::default()).await;
    let mut alice = Client::connect(broker.addr, &env.ca, &alice_id).await;
    let mut bob = Client::connect(broker.addr, &env.ca, &bob_id).await;
    let (space, _) = space_with(&mut alice, &mut [&mut bob]).await;
    let first = send_text(&mut alice, space, 1, b"burned first").await;
    let second = send_text(&mut alice, space, 1, b"burned second").await;
    open_or_refusal::<AuthorityAck>(&alice.call(&burn(&alice_id, space, &first)).await).unwrap();
    open_or_refusal::<SecretRevocationAck>(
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
    // The end of a generation is told apart from the end of the secret.
    open_or_refusal::<SecretRevocationAck>(
        &alice
            .call(&RevokeSubmit {
                id: RevocationId::from_bytes(random16()),
                target: RevocationTarget::SecretThrough {
                    space,
                    handle,
                    through: Generation(1),
                },
                compromised_since: None,
                requested_at: now(),
            })
            .await,
    )
    .unwrap();

    // A certified enrollment status is in the reader's own scope and is no event of it: the burns
    // and revocations beside it still arrive. Taking the status ends the session it is about.
    open_or_refusal::<AuthorityAck>(
        &alice
            .call(&env.org.principal_status(bob_id.principal, 1, false))
            .await,
    )
    .unwrap();
    drop(bob);
    let mut bob = Client::connect(broker.addr, &env.ca, &bob_id).await;

    // A burn no longer fails the feed: its notice is the burn head's evidence.
    let full = feeds(&mut bob, &broker.key, &[space], &[]).await.unwrap();
    assert!(full.feeds.is_some(), "a complete snapshot claims its heads");
    assert_eq!(full.burns.len(), 1);
    assert_eq!(
        (full.burns[0].space, full.burns[0].seq),
        (space, first.annotation.statement.seq)
    );
    // Whose secret it is, only its holders can read: the feed says who asked.
    assert_eq!(
        full.revoked_secrets,
        [None, Some(Generation(1))].map(|through| RevokedSecret {
            space,
            handle,
            issuer: alice_id.principal,
            through,
        })
    );
    // How far the log goes, so that a reader knows whether it missed a removal.
    let (named, head) = full.logs[0];
    assert_eq!((full.logs.len(), named), (1, space));
    assert!(head >= second.annotation.statement.seq);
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
    let removal = commit(
        &alice.id,
        space,
        1,
        rtk_types::Generation(1),
        &[],
        &[bob.id.device],
    );
    open_or_refusal::<SendAccepted>(&alice.call(&removal).await).unwrap();
    assert_eq!(
        feeds(&mut bob, &broker.key, &[space], &next.cursors)
            .await
            .err(),
        Some(Outcome::NotFound)
    );
    assert_eq!(
        refused(&burn_page(&mut bob, space).await),
        Outcome::NotFound
    );
    alice.close().await;
    bob.close().await;
    broker.stop().await;
}

#[tokio::test]
async fn feed_refresh_requires_a_roster_read_without_a_writer_session() {
    let _others = PAUSES.read().await;
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let (broker, primary, _) = counting::start(&env, Start::default()).await;
    let mut owner = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let mut outsider = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let space = create_space(&mut owner).await;
    let initial = feeds(&mut owner, &broker.key, &[space], &[]).await.unwrap();
    let calls = primary.apply_calls(Scope::Space(space));
    assert_eq!(
        feeds(&mut outsider, &broker.key, &[space], &[]).await.err(),
        Some(Outcome::NotFound)
    );
    primary.fail_next_register_read(space);
    assert_eq!(
        feeds(&mut owner, &broker.key, &[space], &initial.cursors)
            .await
            .err(),
        Some(Outcome::JournalUnavailable)
    );
    let fresh = feeds(&mut owner, &broker.key, &[space], &initial.cursors)
        .await
        .unwrap();
    assert_eq!(fresh.cursors, initial.cursors);
    let response = burn_page(&mut owner, space).await;
    let page: Signed<rtk_broker::burn_feed::Page> = rtk_codec::from_slice(&response.body).unwrap();
    assert_eq!(page.verify(&broker.key).unwrap().query.space, space);
    assert_eq!(primary.apply_calls(Scope::Space(space)), calls);
    owner.close().await;
    outsider.close().await;
    broker.stop().await;
}

#[tokio::test]
async fn a_refresh_in_flight_at_removal_cannot_disclose_a_later_burn() {
    let _alone = PAUSES.write().await;
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let (broker, _, journal) = counting::start(&env, Start::default()).await;
    let mut owner = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let mut member = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let (space, _) = space_with(&mut owner, &mut [&mut member]).await;
    let sent = send_text(&mut owner, space, 1, b"before departure").await;
    let initial = feeds(&mut member, &broker.key, &[space], &[])
        .await
        .unwrap();
    let removed = member.id.device;
    // The feed holds a head of the journal and has just found the device in the roster. A slow
    // journal lets the session look the device up on its own before that, which is not the moment.
    let (reading, read) = journal.hold_head(Scope::Space(space));
    let (entered, seen) = tokio::sync::oneshot::channel();
    let (release, released) = tokio::sync::oneshot::channel();
    rtk_env::failpoints::pause_once("broker.member_head", async move {
        let _ = entered.send(());
        let _ = released.await;
    });
    let change = async {
        reading.await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        read.send(()).unwrap();
        seen.await.unwrap();
        let removal = commit(
            &owner.id,
            space,
            1,
            rtk_types::Generation(1),
            &[],
            &[removed],
        );
        open_or_refusal::<SendAccepted>(&owner.call(&removal).await).unwrap();
        let request = burn(&owner.id, space, &sent);
        open_or_refusal::<AuthorityAck>(&owner.call(&request).await).unwrap();
        release.send(()).unwrap();
    };
    let spaces = [space];
    let (pending, ()) = tokio::time::timeout(WAIT, async {
        tokio::join!(
            feeds(&mut member, &broker.key, &spaces, &initial.cursors),
            change
        )
    })
    .await
    .unwrap();
    let snapshot = pending.unwrap();
    assert!(snapshot.burns.is_empty());
    assert_eq!(
        space_cursor(&snapshot, space),
        space_cursor(&initial, space)
    );
    assert_eq!(
        feeds(&mut member, &broker.key, &spaces, &[]).await.err(),
        Some(Outcome::NotFound)
    );
    let current = feeds(&mut owner, &broker.key, &spaces, &[]).await.unwrap();
    assert_eq!(current.burns.len(), 1);
    assert_eq!(current.burns[0].seq, sent.annotation.statement.seq);
    member.close().await;
    owner.close().await;
    broker.stop().await;
}

/// §4.5, §8.6. Both requests were signed before the rotation was sequenced.
/// Only the one decided within the in-flight allowance may delete anything.
async fn across_rotation(env: Env) {
    use rtk_broker::wire::{IdentityReceipt, IdentitySubmit};
    use rtk_identity::{DeviceKeyRotation, DeviceSetChange, IdentityEvent, IdentityRecord};
    use rtk_types::DurationMs;
    let _others = PAUSES.read().await;
    let alice_id = env.org.identity();
    let bob_id = env.org.identity();
    let clock = std::sync::Arc::new(rtk_env::ManualClock::new(now()));
    let broker = env
        .start(Start {
            clock: Some(clock.clone()),
            ..Start::default()
        })
        .await;
    let mut alice = Client::connect(broker.addr, &env.ca, &alice_id).await;
    let mut bob = Client::connect(broker.addr, &env.ca, &bob_id).await;
    let (space, _) = space_with(&mut alice, &mut [&mut bob]).await;
    let a = send_text(&mut alice, space, 1, b"first").await;
    let b = send_text(&mut alice, space, 1, b"second").await;
    let (first, second) = (burn(&alice_id, space, &a), burn(&alice_id, space, &b));
    let new =
        rtk_crypto::SigningKey::generate(&mut rtk_crypto::OsRng, rtk_crypto::KeyClass::Device);
    let rotated_at = alice_id
        .certificate
        .statement
        .issued_at
        .saturating_add(DurationMs::from_millis(1));
    let rotation = DeviceKeyRotation::sign(
        alice_id.principal,
        alice_id.device,
        &alice_id.key,
        &new,
        rotated_at,
    )
    .unwrap();
    let change = DeviceSetChange::KeyRotated {
        principal: alice_id.principal,
        rotation,
    };
    let event = IdentityEvent::Record(IdentityRecord::DeviceSet(change))
        .to_authority()
        .unwrap();
    clock.advance(DurationMs::from_secs(30));
    let reply = alice
        .call(&IdentitySubmit {
            event,
            authority: None,
        })
        .await;
    let receipt = open_or_refusal::<IdentityReceipt>(&reply).unwrap();
    assert!(first.request.statement.requested_at <= receipt.receipt.statement.sequenced_at);
    open_or_refusal::<AuthorityAck>(&alice.call(&first).await).unwrap();
    clock.advance(DurationMs::from_mins(6));
    assert_eq!(
        open_or_refusal::<AuthorityAck>(&alice.call(&second).await).err(),
        Some(Outcome::PolicyInputStale)
    );
}

#[tokio::test]
async fn member_pages_can_take_longer_than_the_visibility_check() {
    let _others = PAUSES.read().await;
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let (broker, _, journal) = counting::start(&env, Start::default()).await;
    let mut owner = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let space = create_space(&mut owner).await;
    let sent = send_text(&mut owner, space, 0, b"burn").await;
    let request = burn(&owner.id, space, &sent);
    open_or_refusal::<AuthorityAck>(&owner.call(&request).await).unwrap();
    let spaces = [space];
    let initial = feeds(&mut owner, &broker.key, &spaces, &[]).await.unwrap();
    assert_eq!(initial.burns.len(), 1);

    // With the journal settled, both handlers fetch the entries only after
    // checking the roster. Hold the actual page past the 250 ms lookup round.
    let slow_page = || {
        let (seen, release) = journal.hold_journal_read(Scope::Space(space));
        async move {
            tokio::time::timeout(WAIT, seen).await.unwrap().unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(400)).await;
            let _ = release.send(());
        }
    };
    let (burn, ()) = tokio::join!(burn_page(&mut owner, space), slow_page());
    let (snapshot, ()) = tokio::join!(feeds(&mut owner, &broker.key, &spaces, &[]), slow_page());
    let page = rtk_codec::from_slice::<Signed<rtk_broker::burn_feed::Page>>(&burn.body)
        .map(|page| page.verify(&broker.key).unwrap().query.space)
        .map_err(|_| refused(&burn));
    assert_eq!((page.as_ref().err(), snapshot.as_ref().err()), (None, None));
    assert_eq!(page.unwrap(), space);
    assert_eq!(snapshot.unwrap().cursors, initial.cursors);
    owner.close().await;
    broker.stop().await;
}

#[tokio::test]
async fn feed_visibility_is_bounded_until_every_space_is_known() {
    use std::time::Duration;
    let _others = PAUSES.read().await;
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let (broker, primary, _) = counting::start(&env, Start::default()).await;
    let mut owner = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let mut stranger = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let private = create_space(&mut owner).await;
    let missing = SpaceId::from_bytes(random16());
    let own = create_space(&mut stranger).await;
    for burn in [false, true] {
        for (member, space, stalled) in [
            (false, private, false),
            (false, missing, false),
            (true, private, true),
            (false, private, true),
            (false, missing, true),
        ] {
            let (client, first) = if member {
                (&mut owner, private)
            } else {
                (&mut stranger, own)
            };
            // Block both the handler and the independent roster check.
            let barriers = stalled.then(|| {
                [
                    primary.hold_next_register_read(space),
                    primary.hold_next_register_read(space),
                ]
            });
            let start = tokio::time::Instant::now();
            let answer = tokio::time::timeout(WAIT, async {
                if burn {
                    refused(&burn_page(client, space).await)
                } else {
                    let spaces = if member {
                        vec![space]
                    } else {
                        vec![first, space]
                    };
                    feeds(client, &broker.key, &spaces, &[])
                        .await
                        .err()
                        .unwrap()
                }
            })
            .await
            .unwrap();
            assert!(start.elapsed() >= Duration::from_millis(250));
            let expected = if stalled {
                Outcome::TargetUnavailable
            } else {
                Outcome::NotFound
            };
            assert_eq!(answer, expected, "member={member}, stalled={stalled}");
            if let Some(barriers) = barriers {
                for (mut seen, release) in barriers {
                    seen.try_recv().unwrap();
                    assert!(release.is_closed());
                }
            }
        }
    }
    owner.close().await;
    stranger.close().await;
    broker.stop().await;
}
