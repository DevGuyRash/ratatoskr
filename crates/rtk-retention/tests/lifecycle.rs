//! Composed public-API scenario: prepare, deliver, claim, burn, offline catch-up,
//! quote redaction, chain verification and audit checkpoint. Persistence remains the driver.
mod common;
use common::*;
use rtk_proto::*;
use rtk_retention::{audit::*, copy::*, derivatives::*, feed::*, integrity::*, policy::*};
use rtk_types::{BurnTrigger::*, DurationMs, Generation, Outcome, Seq, defaults};

#[test]
fn sequencer_endpoint_and_offline_quote_consumer_replay_the_same_burn() {
    let mut f = Fixture::new([ViewOnce, AtTime { at: day(1) }]);
    check_send(&f.envelope, &f.header.statement.burn_class, time(0)).unwrap();
    let target = f.annotation.statement.message_ref();
    let source = SourceClass {
        source: target,
        sequenced_at: time(0),
        burn: f.header.statement.burn_class.clone(),
        retention: f.header.statement.retention_class,
    };
    let (burn, retention) = inherit(std::slice::from_ref(&source), time(1)).unwrap();
    let reply = SourceClass {
        source: reference(2),
        sequenced_at: time(1),
        burn: HeaderBurnClass {
            triggers: burn,
            hide_until_floor: false,
        },
        retention,
    };
    check_quote_class(&reply, &source, &f.envelope).unwrap();
    let excerpt = Excerpt::Text("task input".into());
    let quote = Quote {
        excerpt_digest: excerpt_digest(&excerpt).unwrap(),
        excerpt,
    };
    let mut consumer_quotes = ManagedQuotes::default();
    let mut other_quotes = ManagedQuotes::default();
    consumer_quotes.track(reply.source, target, &quote).unwrap();
    other_quotes.track(reply.source, target, &quote).unwrap();
    let mut delivered = RecipientCopy::new(target, principal(2), time(0));
    let mut offline = RecipientCopy::new(target, principal(3), time(0));
    assert!(
        delivered
            .deliver(&f.envelope, &source.burn, time(0), TriggerFacts::default())
            .unwrap()
            .refusal
            .is_none()
    );
    let mut reads = ReadClaims::new(target, principal(2), &source.burn).unwrap();
    reads.claim(device(2)).unwrap();
    let permit = attempt(&mut reads, device(2)).unwrap();
    // The endpoint transaction records the attempt and its receipt before the dispatch.
    f.receipts
        .push(f.receipt(ReceiptKind::DispatchAttempted, time(2)));
    assert!(
        delivered
            .dispatch(
                &f.envelope,
                &source.burn,
                time(2),
                reads.facts(),
                Some(permit),
            )
            .unwrap()
            .refusal
            .is_none()
    );
    assert_eq!(
        reads.recover_unconfirmed(),
        Some(Outcome::ViewConsumedUnconfirmed)
    );
    let local_decision = delivered
        .evaluate(&f.envelope, &source.burn, time(3), reads.facts())
        .unwrap();
    assert_eq!(local_decision.state, CopyState::Burned);
    let local = verify_tombstone(
        &f.tombstone(
            BurnAuthorization::PerPrincipal {
                view_claims: vec![receipt_digest(&f.receipts[0]).unwrap()],
            },
            time(3),
        ),
        &f.context(),
    )
    .unwrap();
    let local_effects = BurnEffects::for_tombstone(&local, false).unwrap();
    assert!(!local_effects.remove_shared_ciphertext && !local_effects.remove_attachment_chunks);
    assert_eq!(
        consumer_quotes
            .apply_burn(&local, principal(2))
            .unwrap()
            .len(),
        1
    );
    assert!(
        other_quotes
            .apply_burn(&local, principal(3))
            .unwrap()
            .is_empty()
    );
    assert_eq!(offline.state(), CopyState::Sequenced);

    // Recipient 3 holds only the reply and goes offline. Freshness bounds exposure even
    // though it never received the target and has not yet learned its global burn.
    let mut feed = BurnFeed::new(space());
    let head = Signed::sign(
        BurnFeedHead {
            space: space(),
            journal: FeedHead {
                position: 0,
                hash: [0; 32],
            },
            through: Seq(2),
            at: time(3),
        },
        &f.broker,
    )
    .unwrap();
    feed.finish_sync(&head, &f.broker_public, time(3)).unwrap();
    let render = |feed: &BurnFeed, managed: &ManagedQuotes, now: rtk_types::Timestamp| {
        render_quote(
            QuoteContext {
                reply: &reply,
                target,
                quote: Some(&quote),
                held: None,
                feed,
                managed,
                max_staleness: defaults::BURN_SYNC_MAX_STALENESS,
                devices: &f.devices,
                broker_key: &f.broker_public,
            },
            now,
        )
        .unwrap()
    };
    assert_eq!(
        render(&feed, &other_quotes, time(3)),
        QuoteRendering::Unverified
    );
    assert_eq!(
        render(
            &feed,
            &other_quotes,
            time(DurationMs::from_mins(16).as_millis())
        ),
        QuoteRendering::Hidden(Outcome::QuoteHiddenSyncRequired)
    );

    // The sequencer burns globally at the signed time, irrespective of delivery/ack.
    assert!(
        offline
            .evaluate(&f.envelope, &source.burn, day(1), TriggerFacts::default())
            .unwrap()
            .refusal
            .is_none()
    );
    assert_eq!(offline.state(), CopyState::BurnedBeforeDelivery);
    let global = verify_tombstone(
        &f.tombstone(
            BurnAuthorization::TimeBased {
                sequenced_at: time(0),
                fired_at: day(1),
            },
            day(1),
        ),
        &f.context(),
    )
    .unwrap();
    let event = AuthorityEvent::Burn(global.notice().unwrap());
    let entry = JournalEntry::after(
        &feed.journal_head(),
        Generation(1),
        DedupKey([1; 32]),
        rtk_codec::to_vec(&event).unwrap(),
    )
    .unwrap();
    let wire = rtk_codec::to_vec(&entry).unwrap();
    let entry = decode_entry(&wire).unwrap();
    // Replay the durable authority entry before any catch-up delivery, then atomically
    // persist deletion/redaction/cursor effects and the confirmed head.
    let effects = feed.apply(&entry, Some(&global), true).unwrap().unwrap();
    assert!(effects.force_mls_update);
    assert_eq!(
        other_quotes
            .apply_burn(&global, principal(3))
            .unwrap()
            .len(),
        1
    );
    let head = Signed::sign(
        BurnFeedHead {
            space: space(),
            journal: FeedHead {
                position: 1,
                hash: entry.hash().0,
            },
            through: Seq(2),
            at: day(1),
        },
        &f.broker,
    )
    .unwrap();
    feed.finish_sync(&head, &f.broker_public, day(1)).unwrap();
    assert!(feed.catch_up_ready());
    assert_eq!(
        offline
            .deliver(&f.envelope, &source.burn, day(1), TriggerFacts::default())
            .unwrap()
            .refusal,
        Some(Outcome::BurnedBeforeDelivery)
    );
    assert_eq!(
        render(&feed, &other_quotes, day(1)),
        QuoteRendering::Hidden(Outcome::TargetBurned)
    );
    other_quotes.track(reply.source, target, &quote).unwrap();
    assert_eq!(
        render(&feed, &other_quotes, day(1)),
        QuoteRendering::Hidden(Outcome::TargetBurned)
    );

    let mut chain = SenderChain::new(space(), device(1));
    chain.append_tombstone(&global, &f.devices).unwrap();
    let checkpoint = Checkpoint {
        readmission: None,
        burns: None,
        later_holders: Vec::new(),
        space: space(),
        position: Seq(2),
        chain_heads: vec![chain.head()],
        epoch: 1,
        epoch_authenticator: [9; 32],
        signer: device(1),
    };
    let checkpoint = Signed::sign(checkpoint, &f.sender).unwrap();
    verify_checkpoint(&checkpoint, &f.devices, space(), 1, [9; 32]).unwrap();
    chain.compare_checkpoint(&checkpoint, &f.devices).unwrap();
    let mut audit = AuditLog::new(Scope::Space(space()));
    let record = audit
        .prepare(
            AuditEvent {
                kind: AuditKind::Burned,
                subject: AuditSubject::Message(target),
                actor: None,
                at: day(1),
                recorded_after_move: false,
            },
            Generation(1),
            &f.broker,
        )
        .unwrap();
    audit.apply(&record, &f.broker_public).unwrap();
    let witness_input = audit.signed_head(&f.broker).unwrap();
    witness_input.verify(&f.broker_public).unwrap();
    audit
        .check_witnessed_head(&witness_input.statement.head, &[], &f.broker_public)
        .unwrap();
}

#[test]
fn member_burn_projection_refuses_a_generation_rollback_at_the_next_position() {
    let f = Fixture::new([AtTime { at: time(10) }]);
    let first = BurnFeedRecord {
        head: JournalHead {
            scope: Scope::Space(space()),
            position: 1,
            generation: Generation(2),
            hash: EntryHash([61; 32]),
        },
        prev_hash: EntryHash::GENESIS,
        notice: None,
        proof: None,
        compacted: None,
    };
    let mut feed = BurnFeed::new(space());
    feed.apply_record(
        &Signed::sign(first.clone(), &f.broker).unwrap(),
        &f.broker_public,
        None,
        false,
    )
    .unwrap();
    let mut next = BurnFeedRecord {
        head: JournalHead {
            position: 2,
            generation: Generation(1),
            hash: EntryHash([62; 32]),
            ..first.head
        },
        prev_hash: first.head.hash,
        notice: None,
        proof: None,
        compacted: None,
    };
    assert!(
        feed.apply_record(
            &Signed::sign(next.clone(), &f.broker).unwrap(),
            &f.broker_public,
            None,
            false,
        )
        .is_err(),
        "the next signed position must still respect the sequencer fence (PRD §19, C3)"
    );
    assert_eq!(feed.journal_head(), first.head);
    next.head.generation = Generation(3);
    feed.apply_record(
        &Signed::sign(next.clone(), &f.broker).unwrap(),
        &f.broker_public,
        None,
        false,
    )
    .unwrap();
    assert_eq!(feed.journal_head(), next.head);
}

#[test]
fn member_burn_projection_authenticates_links_and_never_turns_a_notice_into_deletion_authority() {
    let f = Fixture::new([AtTime { at: time(10) }]);
    let tombstone = f.tombstone(
        BurnAuthorization::TimeBased {
            sequenced_at: time(0),
            fired_at: time(10),
        },
        time(10),
    );
    let verified = verify_tombstone(&tombstone, &f.context()).unwrap();
    let notice = verified.notice().unwrap();
    let event = AuthorityEvent::Burn(notice.clone());
    let entry = JournalEntry::after(
        &JournalHead::genesis(Scope::Space(space())),
        Generation(1),
        event.dedup_key().unwrap(),
        rtk_codec::to_vec(&event).unwrap(),
    )
    .unwrap();
    let record = Signed::sign(
        BurnFeedRecord {
            head: entry.head(),
            prev_hash: entry.prev_hash(),
            notice: Some(notice),
            proof: Some((tombstone, f.annotation.clone())),
            compacted: None,
        },
        &f.broker,
    )
    .unwrap();
    let mut feed = BurnFeed::new(space());
    let mut forged = record.clone();
    forged.statement.prev_hash = EntryHash([91; 32]);
    assert!(
        feed.apply_record(&forged, &f.broker_public, Some(&verified), true)
            .is_err()
    );
    let wrong_link = Signed::sign(forged.statement, &f.broker).unwrap();
    assert!(
        feed.apply_record(&wrong_link, &f.broker_public, Some(&verified), true)
            .is_err()
    );
    assert_eq!(feed.journal_head().position, 0);
    let mut skipped = record.statement.clone();
    skipped.head.position = 2;
    assert!(
        feed.apply_record(
            &Signed::sign(skipped, &f.broker).unwrap(),
            &f.broker_public,
            Some(&verified),
            true,
        )
        .is_err(),
        "a valid signature cannot authorize skipping a feed position"
    );
    let mut other_scope = record.statement.clone();
    other_scope.head.scope = Scope::Deployment;
    assert!(
        feed.apply_record(
            &Signed::sign(other_scope, &f.broker).unwrap(),
            &f.broker_public,
            Some(&verified),
            true,
        )
        .is_err(),
        "a valid signature cannot move a record into another feed"
    );
    let mut other_notice = record.statement.clone();
    other_notice.notice.as_mut().unwrap().space = rtk_types::SpaceId::from_bytes([92; 16]);
    other_notice.proof = None;
    assert!(
        feed.apply_record(
            &Signed::sign(other_notice, &f.broker).unwrap(),
            &f.broker_public,
            None,
            true,
        )
        .is_err(),
        "even a notice without deletion authority must belong to this space"
    );
    let later = verify_tombstone(
        &f.tombstone(
            BurnAuthorization::TimeBased {
                sequenced_at: time(0),
                fired_at: time(11),
            },
            time(11),
        ),
        &f.context(),
    )
    .unwrap();
    assert!(
        feed.apply_record(&record, &f.broker_public, Some(&later), true)
            .is_err(),
        "an independently verified tombstone must match this record's notice"
    );
    assert_eq!(feed.journal_head().position, 0);
    let mut metadata_only = feed.clone();
    assert!(
        metadata_only
            .apply_record(&record, &f.broker_public, None, true)
            .unwrap()
            .is_none()
    );
    assert_eq!(metadata_only.journal_head(), entry.head());
    let mut hidden = feed.clone();
    let mut omitted = record.statement.clone();
    omitted.notice = None;
    omitted.proof = None;
    hidden
        .apply_record(
            &Signed::sign(omitted, &f.broker).unwrap(),
            &f.broker_public,
            None,
            false,
        )
        .unwrap();
    assert_eq!(metadata_only.journal_head(), hidden.journal_head());
    assert_ne!(metadata_only.burn_checkpoint(1), hidden.burn_checkpoint(1));
    assert_eq!(metadata_only.burn_checkpoint(0), hidden.burn_checkpoint(0));
    assert_eq!(metadata_only.burn_checkpoint(2), None);
    let effects = feed
        .apply_record(&record, &f.broker_public, Some(&verified), true)
        .unwrap()
        .unwrap();
    assert_eq!(effects.target, f.annotation.statement.message_ref());
    assert!(effects.remove_shared_ciphertext);
    assert!(
        feed.apply_record(&record, &f.broker_public, Some(&verified), true)
            .is_err(),
        "a replay cannot apply deletion twice"
    );
}
