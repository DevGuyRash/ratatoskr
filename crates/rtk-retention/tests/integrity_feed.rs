mod common;
use common::*;
use rtk_proto::*;
use rtk_retention::{Error, feed::*, integrity::*, policy::BurnScope};
use rtk_types::{BurnTrigger::*, DurationMs, Generation, HasOutcome, Outcome, Seq, defaults};
use std::collections::BTreeSet;

#[test]
fn a_new_sequencer_can_burn_an_old_message_but_the_retired_signer_cannot() {
    let f = Fixture::new([AtTime { at: day(1) }]);
    let old = f.tombstone(
        BurnAuthorization::TimeBased {
            sequenced_at: time(0),
            fired_at: day(1),
        },
        day(1),
    );
    let key = rtk_crypto::SigningKey::generate(
        &mut rtk_crypto::SeededRng::from_u64(81),
        rtk_crypto::KeyClass::Broker,
    );
    let fresh = Signed::sign(old.statement.clone(), &key).unwrap();
    let mut context = f.context();
    let current = key.verifying_key();
    context.broker_key = &current;
    assert!(verify_tombstone(&fresh, &context).is_err());
    let terms = [(Seq(1), f.broker_public)];
    context.prior_sequencers = &terms;
    verify_tombstone(&fresh, &context).unwrap();
    assert!(verify_tombstone(&old, &context).is_err());
    let wrong = [(Seq(0), f.broker_public)];
    context.prior_sequencers = &wrong;
    assert!(verify_tombstone(&fresh, &context).is_err());
}

#[test]
fn all_seven_tombstone_authorizations_reject_forgery() {
    // 1. Time-based: bind both sequencer times and reject premature firing.
    let f = Fixture::new([AtTime { at: day(1) }]);
    let valid = f.tombstone(
        BurnAuthorization::TimeBased {
            sequenced_at: time(0),
            fired_at: day(1),
        },
        day(1),
    );
    verify_tombstone(&valid, &f.context()).unwrap();
    assert_contradicted(verify_tombstone(
        &f.tombstone(
            BurnAuthorization::TimeBased {
                sequenced_at: time(0),
                fired_at: time(1),
            },
            day(1),
        ),
        &f.context(),
    ));
    let mut forged = valid.clone();
    forged.statement.seq = Seq(2);
    assert_eq!(
        verify_tombstone(&forged, &f.context())
            .unwrap_err()
            .outcome(),
        Outcome::SignatureInvalid
    );

    // 2. Acknowledgments: every endpoint, signed, unique, subject-bound.
    let mut f = Fixture::new([AfterAck]);
    f.receipts
        .push(f.receipt(ReceiptKind::AcknowledgedByAgent, day(1)));
    let digest = receipt_digest(&f.receipts[0]).unwrap();
    verify_tombstone(
        &f.tombstone(
            BurnAuthorization::AcknowledgmentBased {
                acknowledgments: vec![digest],
            },
            day(1),
        ),
        &f.context(),
    )
    .unwrap();
    for refs in [vec![], vec![digest, digest]] {
        assert_contradicted(verify_tombstone(
            &f.tombstone(
                BurnAuthorization::AcknowledgmentBased {
                    acknowledgments: refs,
                },
                day(1),
            ),
            &f.context(),
        ));
    }
    f.endpoints.insert(device(3));
    assert_contradicted(verify_tombstone(
        &f.tombstone(
            BurnAuthorization::AcknowledgmentBased {
                acknowledgments: vec![digest],
            },
            day(1),
        ),
        &f.context(),
    ));

    // 3. Per principal: count attempts, not acknowledgments; never a global notice.
    let mut f = Fixture::new([AfterNReads { n: 2 }]);
    f.receipts = vec![
        f.receipt(ReceiptKind::DispatchAttempted, time(1)),
        f.receipt(ReceiptKind::DispatchAttempted, time(2)),
    ];
    let refs: Vec<_> = f
        .receipts
        .iter()
        .map(|r| receipt_digest(r).unwrap())
        .collect();
    let verified = verify_tombstone(
        &f.tombstone(
            BurnAuthorization::PerPrincipal {
                view_claims: refs.clone(),
            },
            time(2),
        ),
        &f.context(),
    )
    .unwrap();
    assert_eq!(verified.scope(), BurnScope::RecipientLocal);
    assert_eq!(verified.principal(), Some(principal(2)));
    assert!(matches!(
        verified.notice(),
        Err(Error::Refused(Outcome::PolicyDenied))
    ));
    assert_contradicted(verify_tombstone(
        &f.tombstone(
            BurnAuthorization::PerPrincipal {
                view_claims: vec![refs[0]],
            },
            time(2),
        ),
        &f.context(),
    ));
    let ack = f.receipt(ReceiptKind::AcknowledgedByAgent, time(2));
    f.receipts.push(ack);
    assert_contradicted(verify_tombstone(
        &f.tombstone(
            BurnAuthorization::PerPrincipal {
                view_claims: vec![refs[0], receipt_digest(&f.receipts[2]).unwrap()],
            },
            time(2),
        ),
        &f.context(),
    ));

    // 4. Explicit: signature AND historical effective burn right are required.
    let mut f = Fixture::new([]);
    let request = Signed::sign(
        BurnRequest {
            target: f.annotation.statement.message_ref(),
            requester: device(1),
            requested_at: day(1),
        },
        &f.sender,
    )
    .unwrap();
    let explicit = f.tombstone(BurnAuthorization::Explicit(request), day(1));
    verify_tombstone(&explicit, &f.context()).unwrap();
    f.burners.clear();
    assert_contradicted(verify_tombstone(&explicit, &f.context()));

    // 5. Ceiling: the current policy generation, not the header's historic generation.
    let f = Fixture::new([]);
    verify_tombstone(
        &f.tombstone(
            BurnAuthorization::Ceiling {
                policy_generation: Generation(1),
            },
            day(90),
        ),
        &f.context(),
    )
    .unwrap();
    for (generation, at) in [(Generation(2), day(90)), (Generation(1), day(89))] {
        assert_contradicted(verify_tombstone(
            &f.tombstone(
                BurnAuthorization::Ceiling {
                    policy_generation: generation,
                },
                at,
            ),
            &f.context(),
        ));
    }

    // 6. Request-close: signed, bound transitions plus the driver's authorized lifecycle.
    let f = Fixture::new([OnOperationalClose, OnDisputeClose]);
    let mut close_header = header([]);
    close_header.claimed_state_change = Some(StateChange::Cancel);
    let close_header = Signed::sign(close_header, &f.sender).unwrap();
    let close_annotation = annotation(&close_header, Seq(2), day(1), &f.broker);
    let mut accept_header = header([]);
    accept_header.claimed_state_change = Some(StateChange::Accept);
    let accept_header = Signed::sign(accept_header, &f.sender).unwrap();
    let accept_annotation = annotation(&accept_header, Seq(3), day(2), &f.broker);
    let states = [
        SequencedHeader {
            header: &close_header,
            annotation: &close_annotation,
        },
        SequencedHeader {
            header: &accept_header,
            annotation: &accept_annotation,
        },
    ];
    let close_digest = close_header.digest().unwrap();
    let accept_digest = accept_header.digest().unwrap();
    let mut close = RequestClosure {
        authenticated: Default::default(),
        request: f.header.statement.request_id,
        transitions: vec![close_digest],
        acceptance_or_lapse: None,
        window_end: None,
        operational_closed_at: day(1),
        dispute_closed_at: None,
    };
    let mut context = f.context();
    context.state_messages = &states;
    context.request_closure = Some(&close);
    verify_tombstone(
        &f.tombstone(
            BurnAuthorization::RequestClose {
                transitions: vec![close_digest],
                acceptance_or_lapse: None,
                window_end: None,
            },
            day(1),
        ),
        &context,
    )
    .unwrap();
    assert_contradicted(verify_tombstone(
        &f.tombstone(
            BurnAuthorization::RequestClose {
                transitions: vec![],
                acceptance_or_lapse: None,
                window_end: None,
            },
            day(1),
        ),
        &context,
    ));
    let operational_tombstone = f.tombstone(
        BurnAuthorization::RequestClose {
            transitions: vec![close_digest],
            acceptance_or_lapse: None,
            window_end: None,
        },
        day(1),
    );
    close.dispute_closed_at = Some(day(32));
    close.acceptance_or_lapse = Some(accept_digest);
    close.window_end = Some(day(32));
    let mut context = f.context();
    context.state_messages = &states;
    context.request_closure = Some(&close);
    let auth = BurnAuthorization::RequestClose {
        transitions: vec![close_digest],
        acceptance_or_lapse: Some(accept_digest),
        window_end: Some(day(32)),
    };
    verify_tombstone(&f.tombstone(auth.clone(), day(32)), &context).unwrap();
    verify_tombstone(&operational_tombstone, &context).unwrap();
    assert_contradicted(verify_tombstone(&f.tombstone(auth, day(31)), &context));
    assert_contradicted(verify_tombstone(
        &f.tombstone(
            BurnAuthorization::RequestClose {
                transitions: vec![close_digest],
                acceptance_or_lapse: Some(accept_digest),
                window_end: None,
            },
            day(32),
        ),
        &context,
    ));

    // 7. Space-close: authorized statement, signed and sequenced, for this space.
    let f = Fixture::new([OnSpaceClose]);
    let mut close_header = header([]);
    close_header.kind = rtk_types::Kind::Control;
    let close_header = Signed::sign(close_header, &f.sender).unwrap();
    let close_annotation = annotation(&close_header, Seq(2), day(1), &f.broker);
    let states = [SequencedHeader {
        header: &close_header,
        annotation: &close_annotation,
    }];
    let close_digest = close_header.digest().unwrap();
    let mut context = f.context();
    context.state_messages = &states;
    context.authorized_space_close = Some(close_digest);
    verify_tombstone(
        &f.tombstone(
            BurnAuthorization::SpaceClose {
                close_statement: *close_digest.as_bytes(),
            },
            day(1),
        ),
        &context,
    )
    .unwrap();
    assert_contradicted(verify_tombstone(
        &f.tombstone(
            BurnAuthorization::SpaceClose {
                close_statement: [3; 32],
            },
            day(1),
        ),
        &context,
    ));
    context.authorized_space_close = None;
    assert_contradicted(verify_tombstone(
        &f.tombstone(
            BurnAuthorization::SpaceClose {
                close_statement: *close_digest.as_bytes(),
            },
            day(1),
        ),
        &context,
    ));
}
fn assert_contradicted<T>(result: Result<T, Error>) {
    assert!(matches!(result, Err(Error::Contradicted(_))));
}

#[test]
fn floor_and_secret_expiry_verified_with_sequencer_time() {
    let mut f = Fixture::new([]);
    f.envelope = envelope(7, Some(90));
    let body = secret_body(&mut f, day(1));
    let mut c = f.context();
    c.secret_body = Some(&body);
    let auth = BurnAuthorization::TimeBased {
        sequenced_at: time(0),
        fired_at: day(1),
    };
    assert_contradicted(verify_tombstone(&f.tombstone(auth.clone(), day(1)), &c));
    let tombstone = f.tombstone(auth, day(7));
    verify_tombstone(&tombstone, &c).unwrap();
    c.secret_body = None;
    assert_eq!(
        verify_tombstone(&tombstone, &c).unwrap_err().outcome(),
        Outcome::PolicyInputStale
    );
}

#[test]
fn sender_chain_detects_dropped_middle_and_withheld_final_across_burns() {
    let f = Fixture::new([AtTime { at: day(1) }]);
    let mut chain = SenderChain::new(space(), device(1));
    let mut headers = Vec::new();
    for seq in 1..=4 {
        let mut h = header([AtTime { at: day(1) }]);
        h.prev_link = chain.head().link;
        let h = Signed::sign(h, &f.sender).unwrap();
        append_chain(&mut chain, Seq(seq), &h, &f).unwrap();
        headers.push(h);
    }
    let mut verifier = SenderChain::new(space(), device(1));
    append_chain(&mut verifier, Seq(1), &headers[0], &f).unwrap();
    assert_contradicted(append_chain(&mut verifier, Seq(3), &headers[2], &f));
    let checkpoint = Checkpoint {
        readmission: None,
        burns: None,
        later_holders: Vec::new(),
        space: space(),
        position: Seq(4),
        chain_heads: vec![chain.head()],
        epoch: 1,
        epoch_authenticator: [1; 32],
        signer: device(1),
    };
    assert!(matches!(
        verifier.compare_checkpoint(
            &Signed::sign(checkpoint.clone(), &f.sender).unwrap(),
            &f.devices
        ),
        Err(Error::Unverifiable(_))
    ));
    for (i, h) in headers.iter().enumerate().skip(1) {
        let annotation = annotation(h, Seq(i as u64 + 1), time(0), &f.broker);
        let mut c = f.context();
        c.annotation = &annotation;
        c.effective_burn = &h.statement.burn_class;
        let t = Signed::sign(
            Tombstone {
                seq: annotation.statement.seq,
                signed_header: h.clone(),
                burn_authorization: BurnAuthorization::TimeBased {
                    sequenced_at: time(0),
                    fired_at: day(1),
                },
                time: day(1),
            },
            &f.broker,
        )
        .unwrap();
        verifier
            .append_tombstone(&verify_tombstone(&t, &c).unwrap(), &f.devices)
            .unwrap();
    }
    verifier
        .compare_checkpoint(
            &Signed::sign(checkpoint.clone(), &f.sender).unwrap(),
            &f.devices,
        )
        .unwrap();
    assert_eq!(verifier.head(), chain.head());
}

#[test]
fn checkpoints_require_all_members_and_compaction_resumes_chain() {
    let f = Fixture::new([AtTime { at: day(1) }]);
    let t = verify_tombstone(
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
    let mut chain = SenderChain::new(space(), device(1));
    chain.append_tombstone(&t, &f.devices).unwrap();
    let checkpoint = Checkpoint {
        readmission: None,
        burns: None,
        later_holders: Vec::new(),
        space: space(),
        position: Seq(1),
        chain_heads: vec![chain.head()],
        epoch: 1,
        epoch_authenticator: [4; 32],
        signer: device(1),
    };
    let first = Signed::sign(checkpoint.clone(), &f.sender).unwrap();
    let second = Signed::sign(
        Checkpoint {
            signer: device(2),
            ..checkpoint.clone()
        },
        &f.recipient,
    )
    .unwrap();
    let members = BTreeSet::from([principal(1), principal(2)]);
    assert!(matches!(
        covering_checkpoint(
            std::slice::from_ref(&first),
            &members,
            &f.devices,
            space(),
            1,
            [4; 32]
        ),
        Err(Error::CompactionPending)
    ));
    let proof =
        covering_checkpoint(&[first, second], &members, &f.devices, space(), 1, [4; 32]).unwrap();
    let compact = compact_tombstones(true, &proof, &chain, &[t]).unwrap();
    assert_eq!(
        compact,
        vec![CompactTombstone {
            seq: Seq(1),
            link: chain.head().link
        }]
    );
    assert_eq!(
        SenderChain::resume(&proof, device(99))
            .unwrap_err()
            .outcome(),
        Outcome::PolicyInputStale
    );
    let mut resumed = SenderChain::resume(&proof, device(1)).unwrap();
    let mut next = header([]);
    next.prev_link = chain.head().link;
    let next = Signed::sign(next, &f.sender).unwrap();
    append_chain(&mut resumed, Seq(2), &next, &f).unwrap();
    append_chain(&mut chain, Seq(2), &next, &f).unwrap();
    assert_eq!(chain.head(), resumed.head());
    let old = verify_tombstone(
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
    assert_eq!(
        compact_tombstones(true, &proof, &chain, std::slice::from_ref(&old)).unwrap(),
        compact
    );
    chain = rtk_codec::from_slice(&rtk_codec::to_vec(&chain).unwrap()).unwrap();
    let live_head = chain.head();
    chain.prune(&proof).unwrap();
    assert_eq!(chain.head(), live_head);
    assert!(matches!(
        compact_tombstones(true, &proof, &chain, &[old]),
        Err(Error::Unverifiable(_))
    ));
    let mut next = header([]);
    next.prev_link = live_head.link;
    append_chain(
        &mut chain,
        Seq(3),
        &Signed::sign(next, &f.sender).unwrap(),
        &f,
    )
    .unwrap();

    let mut fork = checkpoint.clone();
    fork.epoch_authenticator = [5; 32];
    assert_contradicted(compare_checkpoints(
        &Signed::sign(checkpoint.clone(), &f.sender).unwrap(),
        &Signed::sign(fork, &f.sender).unwrap(),
        &f.devices,
    ));
    let mut fork = checkpoint.clone();
    fork.chain_heads[0].link = ChainLink([0; 32]);
    assert_contradicted(compare_checkpoints(
        &Signed::sign(checkpoint.clone(), &f.sender).unwrap(),
        &Signed::sign(fork, &f.sender).unwrap(),
        &f.devices,
    ));
    assert!(checkpoint_required(
        time(10),
        Some(time(9)),
        DurationMs::from_millis(10),
        false,
        true
    ));
    assert!(checkpoint_required(
        time(10),
        Some(time(0)),
        DurationMs::from_millis(10),
        false,
        false
    ));
}

fn burn_entry(f: &Fixture) -> (VerifiedTombstone, JournalEntry) {
    let t = verify_tombstone(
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
    let event = AuthorityEvent::Burn(t.notice().unwrap());
    let entry = JournalEntry::after(
        &JournalHead::genesis(Scope::Space(space())),
        Generation(1),
        DedupKey([1; 32]),
        rtk_codec::to_vec(&event).unwrap(),
    )
    .unwrap();
    (t, entry)
}

#[test]
fn burn_feed_is_ordered_first_in_catchup_and_every_gate_checks_freshness() {
    let f = Fixture::new([AtTime { at: day(1) }]);
    let (t, entry) = burn_entry(&f);
    let mut feed = BurnFeed::new(space());
    assert!(!feed.catch_up_ready());
    let signed_head = Signed::sign(
        BurnFeedHead {
            space: space(),
            journal: FeedHead {
                position: 1,
                hash: entry.hash().0,
            },
            through: Seq(10),
            at: day(1),
        },
        &f.broker,
    )
    .unwrap();
    assert!(matches!(
        feed.finish_sync(&signed_head, &f.broker_public, day(1)),
        Err(Error::Unverifiable(_))
    ));
    let mut legacy = feed.clone();
    assert!(legacy.apply(&entry, None, false).unwrap().is_none());
    assert!(!legacy.catch_up_ready());
    legacy
        .finish_sync(&signed_head, &f.broker_public, day(1))
        .unwrap();
    assert!(legacy.catch_up_ready());
    let effects = feed.apply(&entry, Some(&t), true).unwrap().unwrap();
    assert!(
        effects.remove_shared_ciphertext
            && effects.remove_attachment_chunks
            && effects.force_mls_update
    );
    assert!(!feed.catch_up_ready());
    feed.finish_sync(&signed_head, &f.broker_public, day(1))
        .unwrap();
    assert!(feed.catch_up_ready());
    for action in [
        GatedAction::Quote { reply: Seq(10) },
        GatedAction::Egress,
        GatedAction::BridgePost,
        GatedAction::Notify,
        GatedAction::GatewayDerivative,
    ] {
        feed.check_gate(
            action,
            day(1).saturating_add(defaults::BURN_SYNC_MAX_STALENESS),
            defaults::BURN_SYNC_MAX_STALENESS,
        )
        .unwrap();
        assert!(
            feed.check_gate(
                action,
                day(1).saturating_add(DurationMs::from_mins(16)),
                defaults::BURN_SYNC_MAX_STALENESS
            )
            .is_err()
        );
        assert_eq!(
            feed.check_gate(action, day(1), DurationMs::from_hours(25))
                .unwrap_err()
                .outcome()
                .to_string(),
            "bound-violated:burn-sync-max-staleness"
        );
    }
    assert_eq!(
        feed.check_gate(
            GatedAction::Quote { reply: Seq(11) },
            day(1),
            defaults::BURN_SYNC_MAX_STALENESS
        )
        .unwrap_err()
        .outcome(),
        Outcome::QuoteHiddenSyncRequired
    );
    assert_contradicted(feed.apply(&entry, Some(&t), false));
}

/// The broker's clock may be a minute ahead of the reader's (§3.9). Such a head opens the gates at
/// once, and for fifteen minutes from its date. Position and hash say which head it is, so an older
/// or another one gains nothing by a later date.
#[test]
fn a_head_dated_a_minute_ahead_opens_the_gates_and_orders_nothing() {
    let f = Fixture::new([AtTime { at: day(1) }]);
    let (t, entry) = burn_entry(&f);
    let mut feed = BurnFeed::new(space());
    feed.apply(&entry, Some(&t), false).unwrap();
    let minute = defaults::CLOCK_LEAD;
    let head = |position, hash, at| {
        let journal = FeedHead { position, hash };
        let through = Seq(10);
        let space = space();
        let head = BurnFeedHead {
            space,
            journal,
            through,
            at,
        };
        Signed::sign(head, &f.broker).unwrap()
    };
    let now = day(1);
    let ahead = now.saturating_add(minute);
    let finish = |feed: &mut BurnFeed, head| feed.finish_sync(&head, &f.broker_public, now);
    assert!(finish(&mut feed, head(0, [0; 32], ahead)).is_err());
    assert_contradicted(finish(&mut feed, head(1, [9; 32], ahead)));
    assert!(!feed.catch_up_ready());
    finish(&mut feed, head(1, entry.hash().0, ahead)).unwrap();
    let gate = |now| feed.check_gate(GatedAction::Egress, now, defaults::BURN_SYNC_MAX_STALENESS);
    gate(now).unwrap();
    let last = ahead.saturating_add(defaults::BURN_SYNC_MAX_STALENESS);
    gate(last).unwrap();
    assert!(gate(last.saturating_add(DurationMs::from_millis(1))).is_err());
}

#[test]
fn nonburn_authority_positions_explain_sparse_burns_but_missing_entries_do_not() {
    let f = Fixture::new([AtTime { at: day(1) }]);
    let (t, entry) = burn_entry(&f);
    let event = AuthorityEvent::PolicyGeneration {
        space: space(),
        generation: Generation(2),
        policy: vec![1],
    };
    let second = JournalEntry::after(
        &entry.head(),
        Generation(1),
        DedupKey([2; 32]),
        rtk_codec::to_vec(&event).unwrap(),
    )
    .unwrap();
    let mut feed = BurnFeed::new(space());
    assert_contradicted(feed.apply(&second, None, false));
    feed.apply(&entry, Some(&t), false).unwrap();
    assert!(feed.apply(&second, None, false).unwrap().is_none());
    assert_eq!(feed.journal_head().position, 2);
    let decoded = decode_entry(&rtk_codec::to_vec(&second).unwrap()).unwrap();
    assert_eq!(decoded, second);
}

#[test]
fn feed_high_water_mark_survives_applying_another_authority_entry() {
    let f = Fixture::new([AtTime { at: day(1) }]);
    let (t, entry) = burn_entry(&f);
    let mut feed = BurnFeed::new(space());
    let initial = Signed::sign(
        BurnFeedHead {
            space: space(),
            journal: FeedHead {
                position: 0,
                hash: [0; 32],
            },
            through: Seq(10),
            at: day(1),
        },
        &f.broker,
    )
    .unwrap();
    feed.finish_sync(&initial, &f.broker_public, day(1))
        .unwrap();
    feed.apply(&entry, Some(&t), false).unwrap();
    let regressed = Signed::sign(
        BurnFeedHead {
            space: space(),
            journal: FeedHead {
                position: 1,
                hash: entry.hash().0,
            },
            through: Seq(1),
            at: time(0),
        },
        &f.broker,
    )
    .unwrap();
    assert_contradicted(feed.finish_sync(&regressed, &f.broker_public, day(1)));
}

#[test]
fn compaction_does_not_admit_a_signed_header_from_a_different_chain_branch() {
    let f = Fixture::new([AtTime { at: day(1) }]);
    let mut chain = SenderChain::new(space(), device(1));
    append_chain(&mut chain, Seq(1), &f.header, &f).unwrap();
    let checkpoint = Checkpoint {
        readmission: None,
        burns: None,
        later_holders: Vec::new(),
        space: space(),
        position: Seq(1),
        chain_heads: vec![chain.head()],
        epoch: 1,
        epoch_authenticator: [4; 32],
        signer: device(1),
    };
    let signed = Signed::sign(checkpoint, &f.sender).unwrap();
    let proof = covering_checkpoint(
        &[signed],
        &BTreeSet::from([principal(1)]),
        &f.devices,
        space(),
        1,
        [4; 32],
    )
    .unwrap();
    let mut fork = f.header.statement.clone();
    fork.content_commitment = rtk_crypto::ContentCommitment([5; 32]);
    let fork = Signed::sign(fork, &f.sender).unwrap();
    let annotation = annotation(&fork, Seq(1), time(0), &f.broker);
    let mut c = f.context();
    c.annotation = &annotation;
    let t = Signed::sign(
        Tombstone {
            seq: Seq(1),
            signed_header: fork.clone(),
            burn_authorization: BurnAuthorization::TimeBased {
                sequenced_at: time(0),
                fired_at: day(1),
            },
            time: day(1),
        },
        &f.broker,
    )
    .unwrap();
    let verified = verify_tombstone(&t, &c).unwrap();
    assert_contradicted(compact_tombstones(true, &proof, &chain, &[verified]));
}

#[test]
fn incomplete_verification_inputs_and_clock_skew_are_stale_not_contradicted() {
    let mut f = Fixture::new([AfterAck]);
    let receipt = f.receipt(ReceiptKind::AcknowledgedByAgent, day(1));
    let t = f.tombstone(
        BurnAuthorization::AcknowledgmentBased {
            acknowledgments: vec![receipt_digest(&receipt).unwrap()],
        },
        day(1),
    );
    assert_eq!(
        verify_tombstone(&t, &f.context()).unwrap_err().outcome(),
        Outcome::PolicyInputStale
    );
    f.receipts.push(receipt);
    let mut devices = f.devices.clone();
    devices.remove(&device(1));
    let mut c = f.context();
    c.devices = &devices;
    assert_eq!(
        verify_tombstone(&t, &c).unwrap_err().outcome(),
        Outcome::PolicyInputStale
    );
    let mut feed = BurnFeed::new(space());
    let head = Signed::sign(
        BurnFeedHead {
            space: space(),
            journal: FeedHead {
                position: 0,
                hash: feed.journal_head().hash.0,
            },
            through: Seq(0),
            at: time(1001).saturating_add(defaults::CLOCK_LEAD),
        },
        &f.broker,
    )
    .unwrap();
    assert_eq!(
        feed.finish_sync(&head, &f.broker_public, time(1000))
            .unwrap_err()
            .outcome(),
        Outcome::PolicyInputStale
    );
    assert!(!feed.catch_up_ready());
    let checkpoint = Signed::sign(
        Checkpoint {
            readmission: None,
            burns: None,
            later_holders: Vec::new(),
            space: space(),
            position: Seq(1),
            chain_heads: vec![],
            epoch: 2,
            epoch_authenticator: [1; 32],
            signer: device(1),
        },
        &f.sender,
    )
    .unwrap();
    assert_eq!(
        verify_checkpoint(&checkpoint, &f.devices, space(), 1, [1; 32])
            .unwrap_err()
            .outcome(),
        Outcome::PolicyInputStale
    );
}

#[test]
fn checkpoint_comparison_uses_the_covered_prefix_of_a_live_chain() {
    let f = Fixture::new([]);
    let mut chain = SenderChain::new(space(), device(1));
    append_chain(&mut chain, Seq(1), &f.header, &f).unwrap();
    let checkpoint = Checkpoint {
        readmission: None,
        burns: None,
        later_holders: Vec::new(),
        space: space(),
        position: Seq(1),
        chain_heads: vec![chain.head()],
        epoch: 1,
        epoch_authenticator: [1; 32],
        signer: device(1),
    };
    let mut h = header([]);
    h.prev_link = chain.head().link;
    append_chain(&mut chain, Seq(4), &Signed::sign(h, &f.sender).unwrap(), &f).unwrap();
    chain
        .compare_checkpoint(
            &Signed::sign(checkpoint.clone(), &f.sender).unwrap(),
            &f.devices,
        )
        .unwrap();
}

#[test]
fn feed_resumes_after_its_cursor_and_preserves_the_confirmed_high_water_mark() {
    let f = Fixture::new([AtTime { at: day(1) }]);
    let (t, first) = burn_entry(&f);
    let mut feed = BurnFeed::new(space());
    feed.apply(&first, Some(&t), false).unwrap();
    let first_head = Signed::sign(
        BurnFeedHead {
            space: space(),
            journal: FeedHead {
                position: 1,
                hash: first.hash().0,
            },
            through: Seq(10),
            at: day(1),
        },
        &f.broker,
    )
    .unwrap();
    feed.finish_sync(&first_head, &f.broker_public, day(1))
        .unwrap();
    let mut resumed =
        BurnFeed::resume(rtk_codec::from_slice(&rtk_codec::to_vec(&feed).unwrap()).unwrap())
            .unwrap();
    assert_eq!(resumed.journal_head(), feed.journal_head());
    assert!(resumed.notice(&t.target().unwrap()).is_some());
    assert!(!resumed.catch_up_ready());
    let second = JournalEntry::after(
        &resumed.journal_head(),
        Generation(1),
        DedupKey([2; 32]),
        rtk_codec::to_vec(&AuthorityEvent::RoleDowngrade {
            space: space(),
            role: "member".into(),
            version: 2,
            document: vec![],
        })
        .unwrap(),
    )
    .unwrap();
    resumed.apply(&second, None, false).unwrap();
    let signed = |through| {
        Signed::sign(
            BurnFeedHead {
                space: space(),
                journal: FeedHead {
                    position: 2,
                    hash: second.hash().0,
                },
                through,
                at: day(1),
            },
            &f.broker,
        )
        .unwrap()
    };
    assert_eq!(
        resumed.finish_sync(&signed(Seq(9)), &f.broker_public, day(1)),
        Err(Error::Refused(Outcome::BrokerRecordRegressed))
    );
    assert_eq!(resumed.confirmed_head(), Some(&first_head.statement));
    assert!(!resumed.catch_up_ready());
    resumed
        .finish_sync(&signed(Seq(11)), &f.broker_public, day(1))
        .unwrap();
    assert!(resumed.catch_up_ready());
    assert_eq!(
        resumed.finish_sync(&signed(Seq(10)), &f.broker_public, day(1)),
        Err(Error::Refused(Outcome::BrokerRecordRegressed))
    );
    assert!(!resumed.catch_up_ready());
    assert_contradicted(resumed.finish_sync(&signed(Seq(0)), &f.broker_public, day(1)));
}

/// §19: a broker that lost messages of a space says that its deletions are complete, and nothing
/// about the length. That opens no gate, and moves no floor.
#[test]
fn the_head_of_a_closed_space_completes_the_deletions_and_opens_nothing() {
    let f = Fixture::new([AtTime { at: day(1) }]);
    let (t, first) = burn_entry(&f);
    let mut feed = BurnFeed::new(space());
    let closed = |hash, at| {
        let head = ClosedFeedHead {
            space: space(),
            journal: FeedHead { position: 1, hash },
            at,
        };
        Signed::sign(head, &f.broker).unwrap()
    };
    let head = closed(first.hash().0, day(1));
    assert!(matches!(
        feed.finish_closed(&head, &f.broker_public, day(1)),
        Err(Error::Unverifiable(_))
    ));
    feed.apply(&first, Some(&t), false).unwrap();
    assert_contradicted(feed.finish_closed(&closed([9; 32], day(1)), &f.broker_public, day(1)));
    assert_contradicted(feed.finish_closed(
        &closed(first.hash().0, time(0)),
        &f.broker_public,
        day(1),
    ));
    feed.finish_closed(&head, &f.broker_public, day(1)).unwrap();
    assert!(!feed.catch_up_ready());
    assert_eq!(feed.confirmed_head(), None);
}

#[test]
fn trigger_decisions_check_the_actual_receipts_target_and_policy_generation() {
    let mut f = Fixture::new([AfterAck]);
    f.receipts
        .push(f.receipt(ReceiptKind::AcknowledgedByAgent, time(1)));
    let auth = BurnAuthorization::AcknowledgmentBased {
        acknowledgments: vec![receipt_digest(&f.receipts[0]).unwrap()],
    };
    let facts = verify_trigger_authorization(&f.header, &auth, &f.context(), time(1)).unwrap();
    let mut wrong = rtk_retention::copy::RecipientCopy::new(reference(99), principal(2), time(0));
    assert_eq!(
        wrong
            .evaluate(&f.envelope, &f.header.statement.burn_class, time(1), facts)
            .unwrap_err()
            .outcome(),
        Outcome::TargetMismatch
    );
    let mut copy = rtk_retention::copy::RecipientCopy::new(
        f.annotation.statement.message_ref(),
        principal(2),
        time(0),
    );
    let held = f.envelope.legal_hold(DurationMs::from_days(1)).unwrap();
    assert_eq!(
        copy.evaluate(&held, &f.header.statement.burn_class, time(1), facts)
            .unwrap_err()
            .outcome(),
        Outcome::PolicyInputStale
    );
    f.endpoints.insert(device(3));
    assert_eq!(
        verify_trigger_authorization(&f.header, &auth, &f.context(), time(1))
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    f.endpoints.remove(&device(3));
    f.receipts[0].signature = rtk_crypto::Signature::from_bytes(&[0; 64]);
    assert_eq!(
        verify_trigger_authorization(&f.header, &auth, &f.context(), time(1))
            .unwrap_err()
            .outcome(),
        Outcome::PolicyInputStale
    );
}

#[test]
fn sender_chain_binds_broker_sequence_and_treats_exact_replay_as_idempotent() {
    let f = Fixture::new([]);
    let mut chain = SenderChain::new(space(), device(1));
    let mut forged = f.annotation.clone();
    forged.statement.seq = Seq(2);
    assert_eq!(
        chain
            .append(
                SequencedHeader {
                    header: &f.header,
                    annotation: &forged
                },
                &f.devices,
                &f.broker_public
            )
            .unwrap_err()
            .outcome(),
        Outcome::SignatureInvalid
    );
    let mut wrong = f.annotation.statement.clone();
    wrong.header_digest = rtk_types::HeaderDigest::from_bytes([9; 32]);
    let wrong = Signed::sign(wrong, &f.broker).unwrap();
    assert_eq!(
        chain
            .append(
                SequencedHeader {
                    header: &f.header,
                    annotation: &wrong
                },
                &f.devices,
                &f.broker_public
            )
            .unwrap_err()
            .outcome(),
        Outcome::TargetMismatch
    );
    assert_eq!(chain.head().position, 0);
    chain
        .append(
            SequencedHeader {
                header: &f.header,
                annotation: &f.annotation,
            },
            &f.devices,
            &f.broker_public,
        )
        .unwrap();
    let head = chain.head();
    chain
        .append(
            SequencedHeader {
                header: &f.header,
                annotation: &f.annotation,
            },
            &f.devices,
            &f.broker_public,
        )
        .unwrap();
    assert_eq!(chain.head(), head);
}

#[test]
fn nonburn_authority_events_must_belong_to_the_feed_scope() {
    let mut feed = BurnFeed::new(space());
    let before = feed.journal_head();
    let event = AuthorityEvent::RoleDowngrade {
        space: rtk_types::SpaceId::from_bytes([99; 16]),
        role: "member".into(),
        version: 1,
        document: vec![],
    };
    let entry = JournalEntry::after(
        &before,
        Generation(1),
        DedupKey([1; 32]),
        rtk_codec::to_vec(&event).unwrap(),
    )
    .unwrap();
    assert!(feed.apply(&entry, None, false).is_err());
    assert_eq!(feed.journal_head(), before);
}
