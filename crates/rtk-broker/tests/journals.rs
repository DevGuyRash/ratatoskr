//! The authority and execution-evidence journals (§19, §10.3): a crash between a journal append
//! and its application is repaired before the restarted broker serves; a broken authority chain
//! starts the broker fail-closed with cursor reads only; an incomplete evidence journal marks
//! the open E2/E3 requests `outcome-unknown: evidence-gap` and refuses new attempts; an
//! unavailable journal refuses E2/E3 at runtime and starts with cursor reads only. Crashes are real process
//! aborts at named failpoints. Every scenario runs on SQLite and on PostgreSQL.

mod common;

use common::*;
use rtk_broker::ServingMode;
use rtk_broker::wire::{
    AuthorityAck, DecidedRemoval, IdentityReceipt, IdentitySubmit, KtCurrent, KtPublication,
    KtPublish, KtPublished, KtRead, MemberRevoke, PolicyChange, RemovalGround, RevokeSubmit,
    SpaceCreate,
};
use rtk_proto::{AttemptAck, CursorEnd, CursorRead, RevocationId, RevocationTarget, Scope};
use rtk_types::{EffectClass, Generation, Outcome, PrincipalId, Seq, UnknownReason};

on_both! {
    an_authenticated_declassification_is_collected_once_at_acceptance => declassified;
    an_older_primary_never_serves_even_after_restore => older_layout;
    a_crash_between_append_and_apply_is_repaired_before_serving => crash_after_append;
    a_broken_authority_chain_starts_fail_closed_with_cursor_reads_only => broken_authority_chain;
    an_incomplete_evidence_journal_fails_closed_and_marks_evidence_gaps => evidence_gap;
    a_return_journals_an_open_request_even_in_a_space_closed_by_a_gap => closed_return;
    partner_marks_survive_a_narrower_inspection_and_replay_until_reconciled => partner_marks;
    a_return_starts_when_the_primary_knows_later_leases_than_the_journals => later_leases;
    a_gap_list_names_no_request_that_is_marked_no_more => settled_gaps;
    only_positive_keyed_outcomes_retire_the_restore_mark => keyed_lookup;
    a_restore_over_local_journals_only_lets_members_read => local_restore;
    an_open_restore_stays_open_over_an_ordinary_restart => restore_stays_open;
    a_restored_broker_in_its_owners_daemon_lets_messages_flow => embedded_restore;
    an_authority_expels_a_member_and_nobody_else_can => expelled;
    the_device_a_person_decides_on_is_removed_only_on_a_decision => decided_removal;
    a_device_a_recovery_removed_still_objects_to_it => appealed;
    a_recovered_device_objects_to_the_recovery_published_with_its_own => recovered_twice;
    an_objection_reaches_the_next_recovery_with_a_stolen_code => recovered_again;
    only_the_authority_announces_a_recovery => recovery_by_a_device;
    each_recovery_takes_the_code_the_last_one_brought => recovery_codes;
    only_changes_that_count_for_readers_spend_codes_or_add_objectors => recorded_codes;
    a_rotated_key_cannot_admit_another_device => rotated_key_owner;
    a_listed_key_stays_taken_without_a_journal_admission => listed_without_admission;
    a_linked_device_keeps_its_original_key_when_first_listed_after_rotation => linked_before_listing;
    order_review_recovery_after_reversed_changes => reversed_changes;
    a_settled_code_stays_in_force_without_the_device_that_settled => recovery_settled;
    a_recovery_is_contested_also_once_the_log_drops_its_device => recovery_dropped;
    an_entry_that_no_reader_can_read_is_not_journaled => unreadable;
    an_unavailable_journal_refuses_e2_e3_and_allows_cursor_reads => journal_unavailable;
    a_journal_behind_its_witnessed_head_starts_fail_closed => behind_witness;
    the_audit_log_goes_on_with_the_new_messages_of_a_restored_primary => audit_after_restore;
    a_restored_primary_gets_the_members_of_its_spaces_back => members_after_restore;
    a_lost_key_transparency_log_comes_back_from_its_journal => kt_log_lost;
    a_forged_key_transparency_record_is_refused_and_admits_nobody => kt_record_forged;
    a_log_restored_with_its_own_journal_is_not_served_as_the_current_one => kt_restored_locally;
    a_server_that_another_replaced_leaves_the_key_transparency_log_usable => kt_two_servers;
    a_crash_between_a_key_transparency_record_and_the_log_is_completed => kt_crash;
    a_first_lease_the_journal_did_not_take_is_tried_again => first_lease_failed;
}

/// Use real SQL journals and primary locks. Only the placement in independent
/// failure domains is simulated here. Local-only restore is tested separately.
async fn start_recovery(env: &Env, stores: Stores, options: Start) -> TestBroker {
    use counting::Counting;
    if let Some(pg) = &env.pg {
        let primary = rtk_store_pg::PostgresPrimaryStore::from_pool(pg.pool(&stores.primary, 16))
            .await
            .unwrap();
        let authority =
            rtk_store_pg::PostgresJournalStore::from_pool(pg.pool(&stores.authority, 8), &primary)
                .await
                .unwrap();
        let evidence =
            rtk_store_pg::PostgresJournalStore::from_pool(pg.pool(&stores.evidence, 8), &primary)
                .await
                .unwrap();
        env.run(
            primary,
            Counting::independent(authority),
            Counting::independent(evidence),
            options,
            true,
            env.seed,
            &stores.state,
            None,
        )
        .await
        .unwrap()
    } else {
        let primary = rtk_store::SqlitePrimaryStore::open(env.path(&stores.primary)).unwrap();
        let authority = rtk_store::SqliteJournalStore::open(env.path(&stores.authority)).unwrap();
        let evidence = rtk_store::SqliteJournalStore::open(env.path(&stores.evidence)).unwrap();
        env.run(
            primary,
            Counting::independent(authority),
            Counting::independent(evidence),
            options,
            false,
            env.seed,
            &stores.state,
            None,
        )
        .await
        .unwrap()
    }
}

async fn filled(env: &Env, heads: &rtk_broker::WitnessedHeads) {
    use rtk_store::{Recovery, RecoveryId, RecoveryTarget};
    let mut record = Recovery {
        id: RecoveryId(random16()),
        target: RecoveryTarget {
            log: rtk_crypto::sha256(
                &rtk_codec::to_vec(&(&heads.origin, &heads.log_key, &heads.policy)).unwrap(),
            ),
            authority: heads.authority.iter().map(|h| h.journal_head).collect(),
            evidence: heads.evidence.iter().map(|h| h.journal_head).collect(),
        },
        whole: false,
    };
    async fn publish(journal: impl rtk_store::JournalStore, record: &mut Recovery) {
        journal.save_recovery(record).await.unwrap();
        record.whole = true;
        journal.save_recovery(record).await.unwrap();
    }
    if let Some(pg) = &env.pg {
        let primary = rtk_store_pg::PostgresPrimaryStore::from_pool(pg.pool(&pg.primary, 2))
            .await
            .unwrap();
        let evidence =
            rtk_store_pg::PostgresJournalStore::from_pool(pg.pool(&pg.evidence, 2), &primary)
                .await
                .unwrap();
        publish(evidence, &mut record).await;
    } else {
        publish(
            rtk_store::SqliteJournalStore::open(env.path("evidence.db")).unwrap(),
            &mut record,
        )
        .await;
    }
}

/// §19 step 4. Start with a completed copy but an unreadable checkpoint.
/// Repair it, repeat the return, then replay the journal into an older primary.
async fn partner_marks(env: Env) {
    use rtk_proto::{
        AttemptAppend, CeremonyChannel, CeremonyClass, CeremonyConfirmation, CeremonyDecision,
        EvidenceEvent, GapResolution, Proposal, ReconciliationCeremony, ReconciliationRecord,
        Resolution, Signed,
    };
    let broker = env.start(Start::default()).await;
    let id = env.org.identity();
    let mut owner = Client::connect(broker.addr, &env.ca, &id).await;
    let mut member = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let (space, _) = space_with(&mut owner, &mut [&mut member]).await;
    let scope = Scope::Space(space);
    let closed = request_and_claim(&mut owner, space, EffectClass::E2).await;
    let done = Spec::claim(closed, rtk_proto::StateChange::Complete, Generation(1));
    open_or_refusal::<rtk_proto::SendAccepted>(
        &owner.call(&message(&id, space, 1, &done, b"done")).await,
    )
    .unwrap();
    let request = request_and_claim(&mut owner, space, EffectClass::E3).await;
    let attempted = attempt(&id, space, request, Generation(1), EffectClass::E3);
    let ack = open_or_refusal::<AttemptAck>(&owner.call(&attempted).await).unwrap();
    owner.close().await;
    member.close().await;
    broker.stop().await;

    let backup = older_primary(&env).await;
    let head = env.journal_head(Db::Evidence, scope).await;
    assert_eq!(head.position, 1);
    let heads = witnessed_pair(&[], &[head], &log_key(7));
    filled(&env, &heads).await;
    let pending = env.path("state/partner-recovery.rce");
    let note = rtk_codec::to_vec(&heads).unwrap();
    std::fs::write(&pending, &note).unwrap();
    let options = || Start {
        witnessed: Some(heads.clone()),
        ..Start::default()
    };
    let report = || std::fs::read_to_string(env.path("state/partner-gaps.txt")).unwrap();
    env.execute(
        Db::Evidence,
        "UPDATE journal_heads SET position=0 WHERE scope=$1",
        &[scope_bytes(scope)],
    )
    .await;
    // Both the imported head and a later checkpoint see the same short journal.
    let mut later = head;
    later.generation = head.generation.next().unwrap();
    // The helper reuses signing keys but issues new declarations. Keep
    // the original pins for both sets of signatures.
    let checkpoint = rtk_broker::WitnessedHeads {
        policy: heads.policy.clone(),
        ..witnessed_pair(&[], &[later], &log_key(7))
    };
    let failed = start_recovery(
        &env,
        Stores::main(&env),
        Start {
            witnessed: Some(checkpoint),
            ..Start::default()
        },
    )
    .await;
    assert_ne!(failed.mode, ServingMode::Serving);
    let behind = (
        rtk_store::JournalKind::Evidence,
        scope,
        rtk_store::RestoreFailure::BehindWitness,
    );
    assert_eq!(
        failed
            .report
            .failures
            .iter()
            .filter(|f| **f == behind)
            .count(),
        1
    );
    assert!(pending.exists());
    assert!(report().contains(&closed.to_string()));
    failed.stop().await;
    env.execute(
        Db::Evidence,
        "UPDATE journal_heads SET position=1 WHERE scope=$1",
        &[scope_bytes(scope)],
    )
    .await;

    for _ in 0..2 {
        std::fs::write(&pending, &note).unwrap();
        let returned = start_recovery(&env, Stores::main(&env), options()).await;
        assert_eq!(returned.mode, ServingMode::Serving);
        assert!(!pending.exists());
        assert_eq!(returned.report.evidence_gaps.len(), 2);
        let saved = report();
        for affected in [request, closed] {
            assert!(
                saved.contains(&format!("space={space} request={affected} ")),
                "{saved}"
            );
        }
        returned.stop().await;
        assert_eq!(env.journal_head(Db::Evidence, scope).await.position, 2);
    }

    let gap = GapResolution {
        destination: None,
        space,
        request,
        attempt: Some(ack.attempt_id),
        resolution: Resolution::ConfirmedDone,
        previous: None,
    };
    let time = now();
    let proposal = Proposal {
        id: rtk_types::ProposalId::from_bytes(random16()),
        class: CeremonyClass::AcknowledgeEvidenceGap,
        principal: id.principal,
        created_at: time,
        expiry: time.saturating_add(rtk_types::DurationMs::from_hours(1)),
        decision: Vec::new(),
    };
    let confirmation = Signed::sign(
        CeremonyConfirmation {
            proposal: proposal.id,
            class: proposal.class,
            decision: CeremonyDecision::Confirm,
            channel: CeremonyChannel::SeparateDevice,
            device: id.device,
            confirmed_at: time,
            rendered: rtk_proto::rendered_digest(
                &proposal,
                &gap.render(proposal.id, proposal.expiry),
            )
            .unwrap(),
        },
        &id.key,
    )
    .unwrap();
    let resolution = ReconciliationRecord {
        attempt_id: ack.attempt_id,
        request_id: request,
        effect_id: rtk_crypto::effect_id(&space, &request, b"step-1"),
        resolution: gap.resolution,
        reconciler: id.device,
        time,
        next_attempt_epoch: None,
        ceremony: Some(Box::new(ReconciliationCeremony {
            destination: None,
            posture: Some(vec![1].into()),
            created_at: time,
            expiry: proposal.expiry,
            confirmation,
            previous: None,
        })),
    };
    let broker = env.start(options()).await;
    let mut owner = Client::connect(broker.addr, &env.ca, &id).await;
    // The same request and key cannot turn a decision about a discarded
    // attempt into an ordinary resolution on a live broker.
    let mut archived = resolution.clone();
    let destination = rtk_types::SpaceId::from_bytes(random16());
    let proof = archived.ceremony.as_mut().unwrap();
    proof.destination = Some(destination);
    let mut confirmation = proof.confirmation.statement.clone();
    let review = GapResolution {
        destination: Some(destination),
        ..gap
    };
    confirmation.rendered =
        rtk_proto::rendered_digest(&proposal, &review.render(proposal.id, proposal.expiry))
            .unwrap();
    proof.confirmation = Signed::sign(confirmation, &id.key).unwrap();
    archived
        .verify_ceremony(space, &id.key.verifying_key())
        .unwrap();
    let mut changed = archived.clone();
    changed.attempt_id = rtk_types::AttemptId::from_bytes(random16());
    assert!(
        changed
            .verify_ceremony(space, &id.key.verifying_key())
            .is_err()
    );
    let event = EvidenceEvent::Reconciliation(Signed::sign(archived, &id.key).unwrap());
    assert!(matches!(
        open_or_refusal::<AttemptAck>(
            &owner
                .call(&AttemptAppend {
                    space,
                    event,
                    approvals_through: None
                })
                .await
        ),
        Err(Outcome::PolicyDenied)
    ));
    let event = EvidenceEvent::Reconciliation(Signed::sign(resolution, &id.key).unwrap());
    let settled = open_or_refusal::<AttemptAck>(
        &owner
            .call(&AttemptAppend {
                space,
                event,
                approvals_through: None,
            })
            .await,
    )
    .unwrap();
    assert_eq!(settled.position, 3);
    owner.close().await;
    broker.stop().await;

    // This whole primary predates both the return and the subsequent reconciliation.
    let restored = start_recovery(&env, backup, options()).await;
    let gaps = restored.report.evidence_gaps.clone();
    restored.stop().await;
    assert!(
        !gaps.iter().any(|(_, gap)| gap.request_id == request),
        "recreated a reconciled gap"
    );
    assert!(!report().contains(&request.to_string()));
    assert_eq!(env.journal_head(Db::Evidence, scope).await.position, 3);

    // A backup can predate even the claim mirrored in a partner's journal.
    for sql in [
        "DELETE FROM journal_state WHERE kind='evidence' AND scope=$1",
        "DELETE FROM journal_progress WHERE kind='evidence' AND scope=$1",
    ] {
        env.execute(Db::Primary, sql, &[scope_bytes(scope)]).await;
    }
    env.execute(
        Db::Primary,
        "DELETE FROM claims WHERE key=$1",
        &[SqlParam::Bytes(closed.as_bytes().to_vec())],
    )
    .await;
    let replayed = env.start(options()).await;
    assert_eq!(replayed.mode, ServingMode::Serving);
    assert_eq!(
        replayed.report.evidence_gaps,
        vec![(space, rtk_store::EvidenceGap::new(closed))]
    );
    let mut owner = Client::connect(replayed.addr, &env.ca, &id).await;
    use rtk_broker::endpoint_evidence::{
        EVIDENCE_GAP, EvidencePage, GapRequest, SyncRequest, evidence_event,
    };
    let query = Signed::sign(
        SyncRequest {
            space,
            nonce: [15; 32],
            after: 1,
        },
        &id.key,
    )
    .unwrap();
    let frame = owner.corr_frame(rtk_proto::Frame {
        cap: rtk_proto::caps::SIGNATURE_BINDING.parse().unwrap(),
        op: "endpoint.evidence".into(),
        corr: 0,
        body: rtk_codec::to_vec(&query).unwrap(),
    });
    let answer = owner.call_frame(frame).await;
    let page: EvidencePage = rtk_codec::from_slice(&answer.body).unwrap();
    assert_eq!(
        page.head.verify(&replayed.key).unwrap().gaps,
        std::collections::BTreeSet::from([closed])
    );
    assert_eq!(page.entries.len(), 2);
    assert!(evidence_event(&page.entries[0]).unwrap().is_none());
    assert!(matches!(
        evidence_event(&page.entries[1]).unwrap(),
        Some(EvidenceEvent::Reconciliation(_))
    ));
    for (request, marked) in [(closed, true), (request, false)] {
        let query = Signed::sign(GapRequest { space, request }, &id.key).unwrap();
        let frame = owner.corr_frame(rtk_proto::Frame {
            cap: rtk_proto::caps::SIGNATURE_BINDING.parse().unwrap(),
            op: EVIDENCE_GAP.into(),
            corr: 0,
            body: rtk_codec::to_vec(&query).unwrap(),
        });
        let answer = owner.call_frame(frame).await;
        assert_eq!(rtk_codec::from_slice::<bool>(&answer.body).unwrap(), marked);
    }
    owner.close().await;
    replayed.stop().await;
}

/// The restore closes a space during authority replay. Its open E3 still needs
/// a durable evidence mark before the partner return can finish (§19).
async fn closed_return(env: Env) {
    let id = env.org.identity();
    let broker = env.start(Start::default()).await;
    let mut owner = Client::connect(broker.addr, &env.ca, &id).await;
    let mut member = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let (space, _) = space_with(&mut owner, &mut [&mut member]).await;
    let request = request_and_claim(&mut owner, space, EffectClass::E3).await;
    owner.close().await;
    member.close().await;
    broker.stop().await;
    let backup = older_primary(&env).await;

    let broker = env.start(Start::default()).await;
    let mut owner = Client::connect(broker.addr, &env.ca, &id).await;
    let lost = send_text(&mut owner, space, 1, b"lost").await;
    let gone = send_text(&mut owner, space, 1, b"deleted").await;
    delete_message(&mut owner, &gone).await;
    owner.close().await;
    broker.stop().await;

    let scope = Scope::Space(space);
    let authority = env.journal_head(Db::Authority, scope).await;
    let evidence = env.journal_head(Db::Evidence, scope).await;
    let heads = witnessed_pair(&[authority], &[evidence], &log_key(7));
    filled(&env, &heads).await;
    // This directory has no local return note. The record on the shared
    // evidence store must stop even an inspection before ordinary startup.
    let path = write_config(&env, &env.path("candidate"), "");
    let mut candidate = rtk_broker::BrokerConfig::load(&path).unwrap();
    candidate.state.successor = std::num::NonZeroU32::new(2);
    let error = rtk_broker::succession_offer(&candidate, space)
        .await
        .err()
        .unwrap();
    assert!(
        error.to_string().contains("finish the partner return"),
        "{error}"
    );
    let pending = env.path("state/partner-recovery.rce");
    std::fs::write(&pending, rtk_codec::to_vec(&heads).unwrap()).unwrap();
    for _ in 0..2 {
        let options = Start {
            witnessed: Some(heads.clone()),
            ..Start::default()
        };
        let returned = start_recovery(&env, backup.clone(), options).await;
        assert_eq!(returned.mode, ServingMode::Serving);
        assert!(!pending.exists());
        assert_eq!(
            returned.report.closed_spaces,
            [(space, lost.annotation.statement.message_ref().seq)]
        );
        assert_eq!(
            returned.report.evidence_gaps,
            [(space, rtk_store::EvidenceGap::new(request))]
        );
        returned.stop().await;
        assert_eq!(
            env.journal_head(Db::Evidence, scope).await.position,
            evidence.position + 1
        );
    }
}

/// The backup was made after two more starts than the partner's copy knows. Nothing but messages
/// happened in between, so no journal entry is missing.
async fn later_leases(env: Env) {
    let id = env.org.identity();
    let broker = env.start(Start::default()).await;
    let mut owner = Client::connect(broker.addr, &env.ca, &id).await;
    let mut member = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let (space, _) = space_with(&mut owner, &mut [&mut member]).await;
    let request = request_and_claim(&mut owner, space, EffectClass::E3).await;
    owner.close().await;
    member.close().await;
    broker.stop().await;
    let scope = Scope::Space(space);
    let held = [
        env.journal_head(Db::Authority, scope).await,
        env.journal_head(Db::Evidence, scope).await,
    ];
    let send = async |addr, text: &[u8]| {
        let mut owner = Client::connect(addr, &env.ca, &id).await;
        let sent = open_or_refusal::<rtk_proto::SendAccepted>(
            &owner
                .call(&message(&id, space, 1, &Spec::text(), text))
                .await,
        );
        owner.close().await;
        sent.unwrap()
    };
    for text in [b"one", b"two"] {
        let broker = env.start(Start::default()).await;
        send(broker.addr, text).await;
        broker.stop().await;
    }
    for (db, held) in [Db::Authority, Db::Evidence].into_iter().zip(held) {
        let now = env.journal_head(db, scope).await;
        assert_eq!((now.position, now.hash), (held.position, held.hash));
        assert!(
            now.generation.0 >= held.generation.0 + 2,
            "{now:?} {held:?}"
        );
        let changed = env
            .execute(
                db,
                "UPDATE journal_heads SET generation=$1 WHERE scope=$2",
                &[SqlParam::Int(held.generation.0 as i64), scope_bytes(scope)],
            )
            .await;
        assert_eq!(changed, 1);
    }
    let heads = witnessed_pair(&[held[0]], &[held[1]], &log_key(7));
    let options = || Start {
        witnessed: Some(heads.clone()),
        ..Start::default()
    };
    std::fs::write(
        env.path("state/partner-recovery.rce"),
        rtk_codec::to_vec(&heads).unwrap(),
    )
    .unwrap();
    filled(&env, &heads).await;
    let local = env.start(options()).await;
    assert_eq!(local.mode, ServingMode::FailClosed);
    local.stop().await;
    let returned = start_recovery(&env, Stores::main(&env), options()).await;
    assert_eq!(returned.mode, ServingMode::Serving);
    assert_eq!(
        returned.report.evidence_gaps,
        vec![(space, rtk_store::EvidenceGap::new(request))]
    );
    send(returned.addr, b"returned").await;
    returned.stop().await;

    // Another holder took the very generation that comes next by the journals alone.
    let next = env
        .journal_head(Db::Authority, scope)
        .await
        .generation
        .max(env.journal_head(Db::Evidence, scope).await.generation)
        .0
        + 1;
    let changed = env
        .execute(
            Db::Primary,
            "UPDATE sequencer SET generation=$1,holder_id=$2 WHERE space_id=$3",
            &[
                SqlParam::Int(next as i64),
                SqlParam::Bytes(vec![9; 32]),
                SqlParam::Bytes(space.as_bytes().to_vec()),
            ],
        )
        .await;
    assert_eq!(changed, 1);
    let broker = env.start(options()).await;
    let sent = send(broker.addr, b"after another holder").await;
    assert!(sent.annotation.statement.generation.0 > next);
    broker.stop().await;
}

/// Every mark is reconciled, and the list from the return is still there.
async fn settled_gaps(env: Env) {
    env.start(Start::default()).await.stop().await;
    let list = env.path("state/partner-gaps.txt");
    std::fs::write(&list, "evidence-gap space=s request=r outcome=o\n").unwrap();
    let broker = env.start(Start::default()).await;
    assert_eq!(broker.mode, ServingMode::Serving);
    assert!(broker.report.evidence_gaps.is_empty());
    broker.stop().await;
    assert_eq!(std::fs::read_to_string(&list).unwrap(), "");
}

async fn older_layout(env: Env) {
    use rtk_types::HasOutcome;

    let path = write_config(&env, &env.path("broker"), "");
    let config = rtk_broker::BrokerConfig::load(&path).unwrap();
    let original = std::fs::read_to_string(&path).unwrap();
    let future = format!("format_version = 2\n{original}");
    let error = rtk_broker::BrokerConfig::parse(&future).unwrap_err();
    assert_eq!(error.outcome(), Outcome::CapabilityAbsent);
    assert!(error.to_string().contains("newer version"));
    let broker = rtk_broker::launch(&config, false).await.unwrap();
    broker.shutdown().await;
    let destination = env.path("replacement");
    let mut replacement =
        rtk_broker::BrokerConfig::load(&write_config(&env, &destination, "")).unwrap();
    replacement.state.successor = std::num::NonZeroU32::new(1);
    for change in [
        "UPDATE rtk_journal_layout SET version=0",
        "DELETE FROM rtk_journal_layout",
        "INSERT INTO rtk_journal_layout VALUES(1),(2)",
    ] {
        env.execute(Db::Authority, change, &[]).await;
        let error = rtk_broker::launch(&config, false).await.err().unwrap();
        assert_eq!(error.outcome(), Outcome::CapabilityAbsent);
        let message = error.explanation().unwrap();
        assert!(message.contains("journal") && message.contains("exactly one positive version"));
        assert!(!message.contains("primary"));
    }
    env.execute(Db::Authority, "DELETE FROM rtk_journal_layout", &[])
        .await;
    env.execute(
        Db::Authority,
        "INSERT INTO rtk_journal_layout VALUES(2)",
        &[],
    )
    .await;
    env.execute(Db::Primary, "UPDATE rtk_primary_layout SET version=99", &[])
        .await;
    let error = rtk_broker::launch(&config, false).await.err().unwrap();
    assert_eq!(error.outcome(), Outcome::CapabilityAbsent);
    assert!(error.to_string().contains("newer version"));
    // An otherwise current primary can also carry an incompatible revision.
    for change in [
        "UPDATE rtk_primary_layout SET version=0",
        "DROP TABLE rtk_primary_layout",
    ] {
        env.execute(Db::Primary, change, &[]).await;
        // The operator inspects the external primary before claiming its fresh directory.
        let space = rtk_types::SpaceId::from_bytes([7; 16]);
        let error = rtk_broker::succession_offer(&replacement, space)
            .await
            .err()
            .unwrap();
        assert_eq!(error.outcome(), Outcome::CapabilityAbsent);
        assert!(error.to_string().contains("development build"));
        assert!(matches!(
            rtk_broker::place::standing(&destination).unwrap(),
            rtk_broker::place::Standing::Unclaimed
        ));
        for restored in [false, true] {
            let error = rtk_broker::launch(&config, restored).await.err().unwrap();
            assert_eq!(error.outcome(), Outcome::CapabilityAbsent);
            assert!(error.to_string().contains("development build"));
            assert!(error.to_string().contains("Set it up anew"));
        }
    }
}

/// A link service that serves every link, a frame service that answers every frame, and a sink
/// that takes every frame: a fail-closed broker must reach none of them.
#[derive(Default)]
struct Everything {
    calls: std::sync::atomic::AtomicUsize,
}

impl rtk_broker::LinkService for Everything {
    fn serve(
        &self,
        _: rtk_broker::LinkRequest,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = rtk_broker::LinkAnswer> + Send + '_>>
    {
        self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Box::pin(async {
            rtk_broker::LinkAnswer::Served(rtk_broker::LinkResponse {
                content_type: "text/plain".into(),
                body: bytes::Bytes::from_static(b"served"),
            })
        })
    }
}

impl rtk_broker::FrameService for Everything {
    fn handle(
        &self,
        request: rtk_broker::ServiceRequest,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Vec<rtk_proto::Frame>> + Send + '_>>
    {
        self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Box::pin(async move { vec![request.frame] })
    }
}

impl rtk_broker::FrameSink for Everything {
    fn key(&self) -> Vec<u8> {
        b"everything".to_vec()
    }

    fn deliver(
        &self,
        _: rtk_types::DeviceId,
        _: Vec<rtk_proto::Frame>,
        _: rtk_broker::Authority,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = bool> + Send + '_>> {
        self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Box::pin(async { true })
    }
}

fn scope_bytes(scope: Scope) -> SqlParam {
    SqlParam::Bytes(rtk_codec::to_vec(&scope).unwrap())
}

/// A broker process aborts right after a revocation's durable journal append, before the
/// primary applied it (AT-JNL-3). The restarted broker applies the entry before it serves
/// anything: the revoked device cannot open a session, and the requester's retry of the same
/// request gets the journal's earlier result.
async fn crash_after_append(env: Env) {
    let state = env.path("broker");
    let config = write_config(&env, &state, "");
    let laptop_id = env.org.identity();
    let phone_id = env.org.device_of(laptop_id.principal);

    let process = Process::spawn(&config, Some("journal.after_append=crash"), false).await;
    assert_eq!(process.mode, "Serving");
    let mut laptop = Client::connect(process.addr, &env.ca, &laptop_id).await;
    let phone = Client::connect(process.addr, &env.ca, &phone_id).await;
    let revoke = RevokeSubmit {
        id: RevocationId::from_bytes(random16()),
        target: RevocationTarget::Device {
            principal: laptop_id.principal,
            device: phone_id.device,
        },
        compromised_since: None,
        requested_at: now(),
    };
    assert!(
        laptop.try_call(&revoke).await.is_none(),
        "the broker died before acknowledging"
    );
    let mut process = process;
    let status = process.exit().await;
    assert!(!status.success(), "aborted at the failpoint");
    drop(phone);

    // Durable in the authority journal, not applied to the primary.
    let scope = scope_bytes(Scope::Principal(laptop_id.principal));
    let appended = env
        .query_count(
            Db::Authority,
            "SELECT count(*) FROM journal_entries WHERE scope = $1",
            std::slice::from_ref(&scope),
        )
        .await;
    assert_eq!(appended, 1, "the append is durable");
    let applied = env
        .query_count(
            Db::Primary,
            "SELECT count(*) FROM journal_progress WHERE kind = 'authority' AND scope = $1 AND position > 0",
            std::slice::from_ref(&scope),
        )
        .await;
    assert_eq!(applied, 0, "the primary had not applied it");

    let process = Process::spawn(&config, None, false).await;
    assert_eq!(process.mode, "Serving");
    let refused = Client::establish(process.addr, &env.ca, &phone_id, Binding::Exporter)
        .await
        .err();
    assert_eq!(
        refused,
        Some(Outcome::PolicyDenied),
        "the revocation is in force before anything is served"
    );
    let mut laptop = Client::connect(process.addr, &env.ca, &laptop_id).await;
    let reply = laptop.call(&revoke).await;
    let ack: AuthorityAck = open_or_refusal(&reply).unwrap();
    assert!(ack.deduplicated, "the retry gets the earlier result");
    assert_eq!(ack.position, 1);
    let appended = env
        .query_count(
            Db::Authority,
            "SELECT count(*) FROM journal_entries WHERE scope = $1",
            &[scope],
        )
        .await;
    assert_eq!(appended, 1, "applied once, appended once");
    laptop.close().await;
    process.stop().await;
}

/// An authority journal with an entry missing from its hash chain cannot be shown complete: the
/// broker starts fail-closed (AT-RST-3, AT-RST-4). Sessions, cursor reads, resumes and
/// attachment reads work; everything else is refused `outcome-unknown: evidence-gap` and reaches nothing:
/// sends, space creation, authority events, receipts, denials, push registration, attachment
/// writes, the frames of registered services, socketless members (no webhook, bridge post or
/// notice), and the public surfaces derived from the authority journal (no link is served, and
/// no directory listing or feed is published).
async fn broken_authority_chain(env: Env) {
    let everything = std::sync::Arc::new(Everything::default());
    let l1: rtk_types::CapabilityId = "link.l1".parse().unwrap();
    let options = || Start {
        links: Some(everything.clone()),
        services: vec![(l1.clone(), "link.create", everything.clone())],
        ..Start::default()
    };
    let broker = env.start(options()).await;
    let alice_id = env.org.identity();
    let bob_id = env.org.identity();
    let mut alice = Client::connect(broker.addr, &env.ca, &alice_id).await;
    let mut bob = Client::connect(broker.addr, &env.ca, &bob_id).await;
    let (space, added) = space_with(&mut alice, &mut [&mut bob]).await;
    let sent = send_text(&mut alice, space, 1, b"before the damage").await;
    let chunk = vec![3u8; 64];
    let blob = rtk_crypto::sha256(&chunk);
    let put = rtk_broker::blob::BlobPut {
        cards: None,
        space,
        blob,
        index: 0,
        chunk: chunk.clone(),
    };
    open_or_refusal::<rtk_broker::wire::Accepted>(&alice.call(&put).await).unwrap();
    let seal = rtk_broker::blob::BlobSeal {
        space,
        blob,
        chunks: 1,
    };
    open_or_refusal::<rtk_broker::wire::Accepted>(&alice.call(&seal).await).unwrap();
    let mut policy = rtk_broker::SpacePolicy::new_private(alice_id.principal);
    policy.generation = Generation(2);
    policy.max_hops = 4;
    let reply = alice.call(&PolicyChange { space, policy }).await;
    let ack: AuthorityAck = open_or_refusal(&reply).unwrap();
    assert_eq!(ack.position, 3, "after the creation and the commit");
    alice.close().await;
    bob.close().await;
    broker.stop().await;

    let removed = env
        .execute(
            Db::Authority,
            "DELETE FROM journal_entries WHERE scope = $1 AND position = 2",
            &[scope_bytes(Scope::Space(space))],
        )
        .await;
    assert_eq!(removed, 1);

    let broker = env.start(options()).await;
    assert_eq!(broker.mode, ServingMode::FailClosed);
    assert!(
        broker
            .report
            .failures
            .iter()
            .any(|(_, scope, _)| *scope == Scope::Space(space)),
        "the report names the broken scope: {:?}",
        broker.report.failures
    );
    let mut bob =
        Client::connect_offering(broker.addr, &env.ca, &bob_id, std::slice::from_ref(&l1)).await;
    let read = bob.frame(&CursorRead {
        space,
        after: Seq(added - 1),
        max: 16,
    });
    let corr = read.corr;
    bob.send_frames(vec![read]).await;
    let mut frames = Vec::new();
    while frames
        .last()
        .and_then(|f: &rtk_proto::Frame| f.open::<CursorEnd>().ok())
        .is_none()
    {
        frames.push(bob.response(corr).await.expect("the cursor read completes"));
    }
    assert!(
        Item::from_frame(&frames[0]).is_some(),
        "cursor reads are served"
    );
    let read: Vec<Item> = frames.iter().filter_map(Item::from_frame).collect();
    assert!(
        read.iter()
            .any(|item| item.seq() == sent.annotation.statement.seq.0),
        "the stored message is readable"
    );
    resume(&mut bob, space, added).await;
    // Catch-up delivers the policy notice sequenced before the damage first, then the message.
    let got = items(&mut bob, 2, WAIT).await;
    assert!(
        got.iter()
            .any(|item| item.body() == Some(b"before the damage".to_vec())),
        "a resume catches up from the stored log: {got:?}"
    );
    let chunk_read = bob
        .call(&rtk_broker::blob::BlobGet {
            space,
            blob,
            index: 0,
        })
        .await;
    let unavailable = |reply: &rtk_proto::Frame, what: &str| {
        assert_eq!(
            refused(reply),
            Outcome::OutcomeUnknown {
                reason: Some(UnknownReason::EvidenceGap)
            },
            "{what}"
        );
    };
    unavailable(&chunk_read, "an attachment read");
    unavailable(
        &bob.call(&message(&bob_id, space, 1, &Spec::text(), b"no"))
            .await,
        "a send",
    );
    unavailable(
        &bob.call(&SpaceCreate {
            space: rtk_types::SpaceId::from_bytes(random16()),
            epoch: 0,
            policy: rtk_broker::SpacePolicy::new_private(bob_id.principal),
            retention: None,
        })
        .await,
        "a space creation",
    );
    let revoke = RevokeSubmit {
        id: RevocationId::from_bytes(random16()),
        target: RevocationTarget::Principal(bob_id.principal),
        compromised_since: None,
        requested_at: now(),
    };
    unavailable(&bob.call(&revoke).await, "an authority event");
    unavailable(
        &bob.call(&rtk_broker::blob::BlobPut {
            cards: None,
            space,
            blob: [4; 32],
            index: 0,
            chunk: vec![1],
        })
        .await,
        "an attachment write",
    );
    unavailable(
        &bob.call(&rtk_broker::blob::BlobDelete { space, blob })
            .await,
        "an attachment delete",
    );
    unavailable(
        &bob.call(&rtk_broker::wire::PushRegister {
            platform: rtk_broker::wire::PushPlatform::Fcm,
            token: b"token".to_vec(),
        })
        .await,
        "a push registration",
    );
    let receipt = rtk_proto::Receipt::new(
        rtk_proto::ReceiptKind::DeliveredToEndpoint,
        rtk_proto::ReceiptSubject::Message(rtk_types::MessageRef {
            space,
            seq: sent.annotation.statement.seq,
            header_digest: sent.annotation.statement.header_digest,
        }),
        rtk_proto::Issuer::Device(bob_id.device),
        now(),
    )
    .unwrap();
    unavailable(
        &bob.call(&rtk_proto::Receipts {
            receipts: vec![rtk_proto::Signed::sign(receipt, &bob_id.key).unwrap()],
        })
        .await,
        "receipts",
    );
    let service = bob.corr_frame(rtk_proto::Frame {
        cap: l1.clone(),
        op: "link.create".into(),
        corr: 0,
        body: Vec::new(),
    });
    unavailable(&bob.call_frame(service).await, "a service frame");
    bob.close().await;

    // Live delivery is suppressed in recovery. Even a live client
    // must get its requested cursor page in the POST itself.
    let mut https = Https::new(broker.addr, &env.ca);
    https.establish(&alice_id).await.unwrap();
    let cursor = CursorRead {
        space,
        after: Seq(added),
        max: 16,
    };
    let batch = vec![rtk_proto::Frame::wrap(7, &cursor).unwrap()];
    let reply = https
        .authed(
            "POST",
            "/v1/frames?live=1",
            rtk_codec::to_vec(&batch).unwrap(),
        )
        .await;
    assert_eq!(reply.status, 200);
    let page: Vec<rtk_proto::Frame> = rtk_codec::from_slice(&reply.body).unwrap();
    assert!(page.iter().all(|frame| frame.corr == 7));
    assert!(
        page.iter()
            .filter_map(Item::from_frame)
            .any(|item| item.body().as_deref() == Some(b"before the damage"))
    );
    assert_eq!(
        page.last().unwrap().open::<CursorEnd>().unwrap().space,
        space
    );

    for path in [
        "/l/anything",
        "/v1/directory?q=",
        &format!(
            "/v1/feeds/{}.json",
            data_encoding::HEXLOWER.encode(space.as_bytes())
        ),
    ] {
        let reply = https.request("GET", path, Vec::new(), &[]).await;
        assert_eq!(reply.status, 503, "{path}");
        assert_eq!(reply.body, b"outcome-unknown: evidence-gap", "{path}");
    }
    let sink = broker
        .running
        .attach_sink(
            rtk_broker::PoolClass::Webhooks,
            &env.org.identity(),
            Vec::new(),
            everything.clone(),
        )
        .await;
    assert_eq!(
        sink.err(),
        Some(Outcome::OutcomeUnknown {
            reason: Some(UnknownReason::EvidenceGap)
        }),
        "no member webhook"
    );
    assert_eq!(
        everything.calls.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "no link, service or sink was reached"
    );
    broker.stop().await;
}

/// §19 step 4. Use the actual primary restore marker, then submit the same
/// kind of signed outcome for E2 and E3. The non-holder reads both heads.
async fn keyed_lookup(env: Env) {
    use rtk_broker::endpoint_evidence::{EvidencePage, SyncRequest};
    use rtk_proto::{AttemptAppend, EvidenceEvent, Frame, OutcomeRecord, OutcomeStatus, Signed};
    let broker = env.start(Start::default()).await;
    let owner = env.org.identity();
    let holder = env.org.identity();
    let mut alice = Client::connect(broker.addr, &env.ca, &owner).await;
    let mut bob = Client::connect(broker.addr, &env.ca, &holder).await;
    let (space, _) = space_with(&mut alice, &mut [&mut bob]).await;
    let mut outcomes = Vec::new();
    let mut pending = std::collections::BTreeSet::new();
    for class in [EffectClass::E3, EffectClass::E2] {
        let request = request_and_claim(&mut bob, space, class).await;
        pending.insert(request);
        let event = attempt(&holder, space, request, Generation(1), class);
        open_or_refusal::<AttemptAck>(&bob.call(&event).await).unwrap();
        let EvidenceEvent::Attempt(a) = event.event else {
            unreachable!()
        };
        let record = &a.record().statement;
        outcomes.push(OutcomeRecord {
            attempt_id: record.attempt_id,
            effect_id: record.effect_id,
            request_id: request,
            claim_generation: Generation(1),
            executor: holder.device,
            time: now(),
            status: OutcomeStatus::Done,
            details_seq: Some(Seq(1)),
            disclosure_state: None,
        });
    }
    let primary = Stores::main(&env).primary;
    if let Some(pg) = &env.pg {
        let db = rtk_store_pg::PostgresPrimaryStore::from_pool(pg.pool(&primary, 4))
            .await
            .unwrap();
        rtk_store::mark_evidence_gaps(&db, space, rtk_types::Timestamp::UNIX_EPOCH)
            .await
            .unwrap();
    } else {
        let db = rtk_store::SqlitePrimaryStore::open(env.path(&primary)).unwrap();
        rtk_store::mark_evidence_gaps(&db, space, rtk_types::Timestamp::UNIX_EPOCH)
            .await
            .unwrap();
    }
    for step in 0..=2 {
        if step > 0 {
            let record = outcomes[step - 1].clone();
            if step == 2 {
                pending.remove(&record.request_id);
            }
            let result = AttemptAppend {
                approvals_through: None,
                space,
                event: EvidenceEvent::Outcome(Signed::sign(record, &holder.key).unwrap()),
            };
            open_or_refusal::<AttemptAck>(&bob.call(&result).await).unwrap();
        }
        let sync = SyncRequest {
            space,
            nonce: [random16(), random16()].concat().try_into().unwrap(),
            after: 0,
        };
        let frame = alice.corr_frame(Frame {
            cap: rtk_proto::caps::SIGNATURE_BINDING.parse().unwrap(),
            op: "endpoint.evidence".into(),
            corr: 0,
            body: rtk_codec::to_vec(&Signed::sign(sync, &owner.key).unwrap()).unwrap(),
        });
        let page: EvidencePage =
            rtk_codec::from_slice(&alice.call_frame(frame).await.body).unwrap();
        let head = page.head.verify(&broker.key).unwrap();
        assert!(head.claims.is_empty());
        assert_eq!(head.gaps, pending);
    }
    alice.close().await;
    bob.close().await;
    broker.stop().await;

    // The restart report and the signed reply must agree after the positive lookup.
    let restarted = env.start(Start::default()).await;
    assert_eq!(
        restarted.report.evidence_gaps,
        vec![(space, rtk_store::EvidenceGap::new(outcomes[0].request_id))]
    );
    restarted.stop().await;
}

/// An execution-evidence journal that lost its tail cannot be shown complete (§19 steps 3 and 4,
/// AT-RST-6): the broker starts fail-closed like for the authority journal, and every open
/// E2/E3 request is marked `outcome-unknown: evidence-gap` in the restore report (and no E1
/// request). Attempts and sends are refused with the evidence gap, cursor reads are served.
async fn evidence_gap(env: Env) {
    let broker = env.start(Start::default()).await;
    let alice_id = env.org.identity();
    let bob_id = env.org.identity();
    let mut alice = Client::connect(broker.addr, &env.ca, &alice_id).await;
    let mut bob = Client::connect(broker.addr, &env.ca, &bob_id).await;
    let (space, added) = space_with(&mut alice, &mut [&mut bob]).await;
    let closed = request_and_claim(&mut bob, space, EffectClass::E3).await;
    let done = Spec::claim(closed, rtk_proto::StateChange::Complete, Generation(1));
    open_or_refusal::<rtk_proto::SendAccepted>(
        &bob.call(&message(&bob_id, space, 1, &done, b"done")).await,
    )
    .unwrap();
    let open = Spec::request(EffectClass::E3);
    open_or_refusal::<rtk_proto::SendAccepted>(
        &bob.call(&message(&bob_id, space, 1, &open, b"open")).await,
    )
    .unwrap();
    // An entry after the first closure establishes its order. A witness
    // signs that head only after another request has closed.
    let before = request_and_claim(&mut bob, space, EffectClass::E3).await;
    let first = attempt(&bob_id, space, before, Generation(1), EffectClass::E3);
    open_or_refusal::<AttemptAck>(&bob.call(&first).await).unwrap();
    let head = env.journal_head(Db::Evidence, Scope::Space(space)).await;
    let attempted = request_and_claim(&mut bob, space, EffectClass::E3).await;
    let reply = bob
        .call(&attempt(
            &bob_id,
            space,
            attempted,
            Generation(1),
            EffectClass::E3,
        ))
        .await;
    let ack: AttemptAck = open_or_refusal(&reply).unwrap();
    assert_eq!(ack.position, 2, "acknowledged once durable in the journal");
    let late = Spec::claim(attempted, rtk_proto::StateChange::Complete, Generation(1));
    open_or_refusal::<rtk_proto::SendAccepted>(
        &bob.call(&message(&bob_id, space, 1, &late, b"late")).await,
    )
    .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    let anchors = witnessed_pair(&[], &[head], &log_key(7));
    let claimed = request_and_claim(&mut bob, space, EffectClass::E2).await;
    let e1 = request_and_claim(&mut bob, space, EffectClass::E1).await;
    alice.close().await;
    bob.close().await;
    broker.stop().await;

    let removed = env
        .execute(
            Db::Evidence,
            "DELETE FROM journal_entries WHERE scope = $1 AND position = 2",
            &[scope_bytes(Scope::Space(space))],
        )
        .await;
    assert_eq!(removed, 1, "the evidence journal lost its tail");

    let broker = env
        .start(Start {
            witnessed: Some(anchors),
            ..Start::default()
        })
        .await;
    assert_eq!(broker.mode, ServingMode::FailClosed);
    let gap = Outcome::OutcomeUnknown {
        reason: Some(UnknownReason::EvidenceGap),
    };
    let mut marked: Vec<_> = broker
        .report
        .evidence_gaps
        .iter()
        .map(|(s, g)| {
            assert_eq!(*s, space);
            assert_eq!(g.outcome, gap);
            assert_eq!(g.outcome.to_string(), "outcome-unknown: evidence-gap");
            g.request_id
        })
        .collect();
    marked.sort();
    let mut expected = vec![before, attempted, claimed, open.request];
    expected.sort();
    assert_eq!(marked, expected, "every open E2/E3 request, and no E1 one");
    assert!(!marked.contains(&e1));

    let mut alice = Client::connect(broker.addr, &env.ca, &alice_id).await;
    let mut bob = Client::connect(broker.addr, &env.ca, &bob_id).await;
    let reply = bob
        .call(&attempt(
            &bob_id,
            space,
            attempted,
            Generation(1),
            EffectClass::E3,
        ))
        .await;
    assert_eq!(
        refused(&reply),
        Outcome::OutcomeUnknown {
            reason: Some(UnknownReason::EvidenceGap)
        },
        "never re-executed"
    );
    let reply = alice
        .call(&message(&alice_id, space, 1, &Spec::text(), b"no"))
        .await;
    assert_eq!(
        refused(&reply),
        Outcome::OutcomeUnknown {
            reason: Some(UnknownReason::EvidenceGap)
        },
        "no dispatch"
    );
    let read = bob
        .call(&CursorRead {
            space,
            after: Seq(added),
            max: 16,
        })
        .await;
    assert!(
        Item::from_frame(&read).is_some() || read.open::<CursorEnd>().is_ok(),
        "cursor reads are served"
    );
    alice.close().await;
    bob.close().await;
    broker.stop().await;
}

/// The change to the next recovery code that the recovery of `device` with `code` announces, and that
/// next code.
fn spent(
    code: &rtk_crypto::SigningKey,
    device: &Identity,
) -> (rtk_identity::SpentCode, rtk_crypto::SigningKey) {
    let next = rtk_crypto::SigningKey::generate(
        &mut rtk_crypto::OsRng,
        rtk_crypto::KeyClass::RecoverySigner,
    );
    let rotation = rtk_identity::RecoveryKeyRotation {
        role: None,
        controllers: None,
        backup_key: None,
        principal: device.principal,
        new_key: next.verifying_key(),
        rotated_at: now(),
        old_key: None,
    };
    let spent = rtk_identity::SpentCode {
        signer: code.verifying_key(),
        device_signature: device
            .key
            .sign(rtk_identity::DEVICE_SET_RECOVERY_KEY_ROTATION, &rotation)
            .unwrap(),
        rotation: rtk_proto::Signed::sign(rotation, code).unwrap(),
    };
    (spent, next)
}

/// The key of a further device takes away no device that holds the principal's controllers, with
/// whatever program it is used: only that device's own confirmation of exactly this removal, or the
/// device the principal began on, on its administrator's word.
async fn decided_removal(env: Env) {
    use rtk_identity::{
        ControllerHolding, ControllerRecovery, DeviceStanding, HostMark, IdentityEvent,
        IdentityRecord, RecoveredControllers, RecoveryAnnouncement, render_device_removal,
    };
    use rtk_proto::{
        Admitter, CeremonyChannel, CeremonyClass, CeremonyConfirmation, CeremonyDecision,
        ControllerSet, KeyMaterial, Proposal, Signed, rendered_digest,
    };
    let broker = env.start(Start::default()).await;
    let founder = env.org.identity();
    let principal = founder.principal;
    let admitted = || {
        let mut device = env.org.device_of(principal);
        device.certificate = certificate(
            principal,
            device.device,
            &device.key,
            Admitter::Device(founder.device),
            &founder.key,
        );
        device.credential = founder.credential.clone();
        device
    };
    let (phone, mut tablet, mut further) = (admitted(), admitted(), admitted());
    // A device that rotated its key admitted that key itself (§4.5), which makes it no founder and
    // does not keep the administrator from removing it.
    for device in [&mut tablet, &mut further] {
        device.certificate = certificate(
            principal,
            device.device,
            &device.key,
            Admitter::Device(device.device),
            &device.key,
        );
    }
    // The recovery code brought this one, in the place of another that was lost (§4.6).
    let code = rtk_crypto::SigningKey::generate(
        &mut rtk_crypto::OsRng,
        rtk_crypto::KeyClass::RecoverySigner,
    );
    let mut returned = admitted();
    returned.certificate = certificate(
        principal,
        returned.device,
        &returned.key,
        Admitter::RecoverySigner(principal),
        &code,
    );
    let controllers = [(); 3].map(|()| {
        rtk_crypto::SigningKey::generate(&mut rtk_crypto::OsRng, rtk_crypto::KeyClass::Controller)
    });
    let mut entry = kt_entry_of(
        principal,
        &founder.credential,
        &[&founder, &phone, &tablet, &further, &returned].map(|device| &device.certificate),
    );
    entry.controller_set = Some(
        ControllerSet::new(
            1,
            controllers
                .iter()
                .map(|key| KeyMaterial::Ed25519(key.verifying_key()))
                .collect(),
            1,
            2,
        )
        .unwrap(),
    );
    let mut session = Client::connect(broker.addr, &env.ca, &founder).await;
    let stated =
        |device: &Identity, machine: &str, agents, key: Option<&rtk_crypto::SigningKey>| {
            let holding = |key: &rtk_crypto::SigningKey| {
                let holding = ControllerHolding {
                    principal,
                    device: device.device,
                    key: key.verifying_key(),
                };
                Signed::sign(holding, key).unwrap()
            };
            let standing = DeviceStanding {
                principal,
                device: device.device,
                // A device on the kernel that runs an agent is not apart from it.
                host: HostMark::new(
                    principal,
                    Some(machine.as_bytes()),
                    Some(machine.as_bytes()),
                ),
                serves_agents: agents,
                controllers: key.into_iter().map(holding).collect(),
                classes: None,
                at: now(),
            };
            Signed::sign(standing, &device.key).unwrap()
        };
    let named = ControllerRecovery {
        principal,
        device: returned.device,
        set: ControllerSet::new(
            1,
            vec![KeyMaterial::Ed25519(controllers[2].verifying_key())],
            1,
            1,
        )
        .unwrap(),
        at: now(),
    };
    let announced =
        RecoveryAnnouncement::recovered_with(&returned.certificate.statement, named.set.clone());
    let recovery = IdentityRecord::Recovery {
        announcement: Signed::sign(announced, &returned.key).unwrap(),
        authority: None,
        certificate: Some(returned.certificate.clone()),
        controllers: Some(RecoveredControllers {
            named: Signed::sign(named, &code).unwrap(),
            standing: stated(&returned, "new phone", false, Some(&controllers[2])),
        }),
        code: Some(spent(&code, &returned).0),
    };
    // The daemon the principal began on states itself before anything else is journaled.
    let standing = IdentityRecord::DeviceStanding;
    let mut journal = 0;
    let digest = listed(&env, &mut session, &[&founder], None, 0)
        .await
        .unwrap();
    for record in [
        standing(stated(&founder, "server", true, None)),
        recovery,
        standing(stated(&phone, "phone", false, Some(&controllers[0]))),
        standing(stated(&tablet, "tablet", false, Some(&controllers[1]))),
        standing(stated(&further, "server", true, None)),
    ] {
        let authority = record
            .is_recovery_by_code()
            .then(|| env.org.authority_access(principal, now()));
        let event = IdentityEvent::Record(record).to_authority().unwrap();
        let reply = session.call(&IdentitySubmit { event, authority }).await;
        let receipt = open_or_refusal::<IdentityReceipt>(&reply).unwrap().receipt;
        journal = receipt.statement.position;
    }
    let publication = env.org.sign_as_authority(KtPublication {
        org: env.org.id,
        entry,
        previous: Some(digest),
        journal,
        issued_at: now(),
    });
    let reply = session.call(&KtPublish { publication }).await;
    open_or_refusal::<KtPublished>(&reply).unwrap();

    let revocation = |device: &Identity| RevokeSubmit {
        id: RevocationId::from_bytes(random16()),
        target: RevocationTarget::Device {
            principal,
            device: device.device,
        },
        compromised_since: None,
        requested_at: now(),
    };
    let signed_until = |signer: &Identity, removed: &Identity, decision, channel, expiry| {
        let proposal = Proposal {
            id: rtk_types::ProposalId::from_bytes(random16()),
            class: CeremonyClass::DeviceLinking,
            principal,
            decision: Vec::new(),
            created_at: now(),
            expiry,
        };
        let shown = render_device_removal(principal, removed.device, expiry);
        let confirmation = CeremonyConfirmation {
            proposal: proposal.id,
            class: proposal.class,
            decision,
            rendered: rendered_digest(&proposal, &shown).unwrap(),
            channel,
            // Whoever signs says that it is the device to be removed.
            device: phone.device,
            confirmed_at: now()
                .checked_sub(rtk_types::DurationMs::from_mins(1))
                .unwrap(),
        };
        RemovalGround::Confirmed {
            confirmation: Box::new(Signed::sign(confirmation, &signer.key).unwrap()),
            expiry,
        }
    };
    let confirmed = |signer: &Identity, removed: &Identity, decision, channel| {
        signed_until(
            signer,
            removed,
            decision,
            channel,
            now().saturating_add(rtk_types::DurationMs::from_mins(5)),
        )
    };
    let (yes, apart) = (CeremonyDecision::Confirm, CeremonyChannel::SeparateDevice);
    let mut stolen = Client::connect(broker.addr, &env.ca, &further).await;
    let reply = stolen.call(&revocation(&phone)).await;
    assert_eq!(refused(&reply), Outcome::SeparationRequired);
    // Nor by journaling the removal itself, which revokes the device as well.
    let removal = rtk_identity::DeviceSetRemoval {
        ground: None,
        principal,
        device: phone.device,
        removed_at: now(),
    };
    let removed = IdentityRecord::DeviceSet(rtk_identity::DeviceSetChange::Removed {
        removal: Signed::sign(removal, &further.key).unwrap(),
        signer: further.key.verifying_key(),
    });
    let reply = stolen
        .call(&IdentitySubmit {
            event: IdentityEvent::Record(removed).to_authority().unwrap(),
            authority: None,
        })
        .await;
    assert_eq!(refused(&reply), Outcome::SeparationRequired);
    let expired = signed_until(&phone, &phone, yes, apart.clone(), now());
    let mut extended = expired.clone();
    if let RemovalGround::Confirmed { expiry, .. } = &mut extended {
        *expiry = now().saturating_add(rtk_types::DurationMs::from_mins(5));
    }
    for ground in [
        expired,
        extended,
        // The principal did not begin on it, so no administrator speaks through it.
        RemovalGround::Administrator,
        // Its own key under the phone's name, and the phone's word about something else.
        confirmed(&further, &phone, yes, apart.clone()),
        confirmed(&phone, &further, yes, apart.clone()),
        confirmed(&phone, &phone, CeremonyDecision::Decline, apart.clone()),
        confirmed(&phone, &phone, yes, CeremonyChannel::SharedShell),
    ] {
        let reply = stolen
            .call(&DecidedRemoval {
                revocation: revocation(&phone),
                ground: Some(ground),
                removal: None,
            })
            .await;
        assert_eq!(refused(&reply), Outcome::SeparationRequired);
    }
    let still = Client::connect(broker.addr, &env.ca, &phone).await;
    still.close().await;
    // The device a recovery brought is protected in the same way.
    let reply = stolen.call(&revocation(&returned)).await;
    assert_eq!(refused(&reply), Outcome::SeparationRequired);
    let reply = stolen
        .call(&DecidedRemoval {
            revocation: revocation(&returned),
            ground: Some(RemovalGround::Administrator),
            removal: None,
        })
        .await;
    assert_eq!(refused(&reply), Outcome::SeparationRequired);

    // The person agreed on the phone: whoever carries that may record it.
    let reply = stolen
        .call(&DecidedRemoval {
            revocation: revocation(&phone),
            ground: Some(confirmed(&phone, &phone, yes, apart)),
            removal: None,
        })
        .await;
    open_or_refusal::<AuthorityAck>(&reply).unwrap();
    // Neither did the founding device admit these two. It speaks for the administrator all the same.
    for device in [&tablet, &returned] {
        let reply = session
            .call(&DecidedRemoval {
                revocation: revocation(device),
                ground: Some(RemovalGround::Administrator),
                removal: None,
            })
            .await;
        open_or_refusal::<AuthorityAck>(&reply).unwrap();
    }
    // A device that holds no controller goes as before.
    let reply = session.call(&revocation(&further)).await;
    open_or_refusal::<AuthorityAck>(&reply).unwrap();
}

/// Whoever recovers with a stolen code removes the other devices at once, and they get no session any
/// more. The broker still takes their objection to that recovery, and nothing else from them (§4.6).
/// From then on the recovered device removes nobody, and the device with the controllers takes it out.
async fn appealed(env: Env) {
    use rtk_broker::wire::{IdentityLogEntry, RecoveryAppeal, RecoveryRead};
    use rtk_identity::{
        ControllerHolding, DeviceControllerVeto, DeviceKeyRotation, DeviceSetChange,
        DeviceSetRemoval, DeviceStanding, HostMark, IdentityEvent, IdentityRecord,
        RecoveryAnnouncement, RecoveryEventKind, recovery_event,
    };
    use rtk_proto::{Admitter, ControllerSet, KeyMaterial, Signed};
    let clock = std::sync::Arc::new(rtk_env::ManualClock::new(now()));
    let broker = env
        .start(Start {
            clock: Some(clock.clone()),
            ..Start::default()
        })
        .await;
    let founder = env.org.identity();
    let principal = founder.principal;
    let device = |admitted_by, signer: &rtk_crypto::SigningKey| {
        let mut device = env.org.device_of(principal);
        device.certificate =
            certificate(principal, device.device, &device.key, admitted_by, signer);
        device.credential = founder.credential.clone();
        device
    };
    let linked = || device(Admitter::Device(founder.device), &founder.key);
    let (phone, further, earlier) = (linked(), linked(), linked());
    let code = rtk_crypto::SigningKey::generate(
        &mut rtk_crypto::OsRng,
        rtk_crypto::KeyClass::RecoverySigner,
    );
    let thief = device(Admitter::RecoverySigner(principal), &code);
    let controller =
        rtk_crypto::SigningKey::generate(&mut rtk_crypto::OsRng, rtk_crypto::KeyClass::Controller);
    let set = ControllerSet::new(
        1,
        vec![KeyMaterial::Ed25519(controller.verifying_key())],
        1,
        1,
    )
    .unwrap();
    let publication = |devices: &[&Identity], previous, journal| {
        let certificates: Vec<_> = devices.iter().map(|device| &device.certificate).collect();
        let mut entry = kt_entry_of(principal, &founder.credential, &certificates);
        entry.controller_set = Some(set.clone());
        let digest = rtk_broker::wire::kt_entry_digest(&entry).unwrap();
        let publication = env.org.sign_as_authority(KtPublication {
            org: env.org.id,
            entry,
            previous,
            journal,
            issued_at: now(),
        });
        (KtPublish { publication }, digest)
    };
    let mut session = Client::connect(broker.addr, &env.ca, &founder).await;
    let (publish, digest) = publication(&[&founder, &phone, &further, &earlier], None, 0);
    let reply = session.call(&publish).await;
    open_or_refusal::<KtPublished>(&reply).unwrap();
    let holding = ControllerHolding {
        principal,
        device: phone.device,
        key: controller.verifying_key(),
    };
    let standing = DeviceStanding {
        principal,
        device: phone.device,
        host: HostMark::new(principal, Some(b"phone"), None),
        serves_agents: false,
        controllers: vec![Signed::sign(holding, &controller).unwrap()],
        classes: None,
        at: now(),
    };
    let submit = |record: IdentityRecord| IdentitySubmit {
        event: IdentityEvent::Record(record).to_authority().unwrap(),
        authority: None,
    };
    let standing = IdentityRecord::DeviceStanding(Signed::sign(standing, &phone.key).unwrap());
    let reply = session.call(&submit(standing)).await;
    open_or_refusal::<IdentityReceipt>(&reply).unwrap();
    let revocation = |device: &Identity| RevokeSubmit {
        id: RevocationId::from_bytes(random16()),
        target: RevocationTarget::Device {
            principal,
            device: device.device,
        },
        compromised_since: None,
        requested_at: now(),
    };
    // One device was removed before all this.
    let reply = session.call(&revocation(&earlier)).await;
    open_or_refusal::<AuthorityAck>(&reply).unwrap();

    let announced = IdentityRecord::Recovery {
        announcement: Signed::sign(
            RecoveryAnnouncement::recovered(&thief.certificate.statement),
            &thief.key,
        )
        .unwrap(),
        authority: None,
        certificate: Some(thief.certificate.clone()),
        controllers: None,
        code: Some(spent(&code, &thief).0),
    };
    let announced = IdentitySubmit {
        authority: Some(env.org.authority_access(principal, now())),
        ..submit(announced)
    };
    let reply = session.call(&announced).await;
    let receipt = open_or_refusal::<IdentityReceipt>(&reply).unwrap().receipt;
    // Two devices rotate their keys after that, one of them twice. In the log each then is its own
    // admitter (§4.5).
    let mut position = receipt.statement.position;
    let mut rotated = async |device: &Identity| {
        let mut later = env.org.device_of(principal);
        later.device = device.device;
        later.credential = device.credential.clone();
        later.certificate = certificate(
            principal,
            device.device,
            &later.key,
            Admitter::Device(device.device),
            &later.key,
        );
        let rotation =
            DeviceKeyRotation::sign(principal, device.device, &device.key, &later.key, now())
                .unwrap();
        let change = DeviceSetChange::KeyRotated {
            principal,
            rotation,
        };
        let reply = session
            .call(&submit(IdentityRecord::DeviceSet(change)))
            .await;
        let receipt = open_or_refusal::<IdentityReceipt>(&reply).unwrap().receipt;
        position = receipt.statement.position;
        later
    };
    let between = rotated(&further).await;
    let further = rotated(&between).await;
    let thief = rotated(&thief).await;
    let (publish, _) = publication(
        &[&founder, &phone, &further, &thief],
        Some(digest),
        position,
    );
    let reply = session.call(&publish).await;
    open_or_refusal::<KtPublished>(&reply).unwrap();
    let mut stolen = Client::connect(broker.addr, &env.ca, &thief).await;
    // The broker journals what the remover signed with the revocation, and takes it from nobody else.
    let decided = |signer: &rtk_crypto::SigningKey| {
        let removal = DeviceSetRemoval {
            ground: None,
            principal,
            device: founder.device,
            removed_at: now(),
        };
        DecidedRemoval {
            revocation: revocation(&founder),
            ground: None,
            removal: Some(Signed::sign(removal, signer).unwrap()),
        }
    };
    let reply = stolen.call(&decided(&phone.key)).await;
    assert_eq!(refused(&reply), Outcome::PolicyDenied);
    let reply = stolen.call(&decided(&thief.key)).await;
    open_or_refusal::<AuthorityAck>(&reply).unwrap();

    let https = Https::new(broker.addr, &env.ca);
    let appeal = async |appeal: RecoveryAppeal| {
        let body = rtk_codec::to_vec(&appeal).unwrap();
        let reply = https.request("POST", "/v1/recovery", body, &[]).await;
        (reply.status == 200)
            .then(|| rtk_codec::from_slice::<Vec<IdentityLogEntry>>(&reply.body).unwrap())
    };
    let read = |device: &Identity, after| {
        let read = RecoveryRead {
            principal,
            after,
            at: now(),
        };
        RecoveryAppeal::Read(Signed::sign(read, &device.key).unwrap())
    };
    let stranger = env.org.identity();
    for nobody in [&stranger, &earlier, &thief] {
        assert!(
            appeal(read(nobody, 0))
                .await
                .is_none_or(|entries| entries.is_empty())
        );
    }
    // With the recovery comes every other change of the device set.
    let entries = appeal(read(&founder, 0)).await.unwrap();
    let rest = read(&founder, receipt.statement.position);
    assert_eq!(appeal(rest).await.unwrap(), entries[1..]);
    let end = read(&founder, entries[4].receipt.statement.position);
    assert!(appeal(end).await.unwrap().is_empty());
    assert_eq!(entries.len(), 5);
    assert_eq!(entries[0].receipt, receipt);
    let rtk_proto::AuthorityEvent::IdentityRecord { record, .. } = &entries[4].event else {
        panic!("no identity record");
    };
    assert!(matches!(
        IdentityRecord::decode(record),
        Ok(IdentityRecord::DeviceSet(DeviceSetChange::Removed { removal, .. }))
            if removal.statement.device == founder.device
    ));

    let event = recovery_event(
        principal,
        RecoveryEventKind::RecoveredWithRecoveryKey,
        Some(thief.device),
        None,
        thief.certificate.statement.issued_at,
        receipt.statement.sequenced_at,
        rtk_types::defaults::CONTROLLER_OBJECTION_WINDOW,
    )
    .unwrap();
    let object = |device: &Identity, change| {
        let veto = DeviceControllerVeto {
            signer: device.key.verifying_key(),
            principal,
            change,
        };
        RecoveryAppeal::Object(Signed::sign(veto, &device.key).unwrap())
    };
    let remove = |device: &Identity, removed: &Identity| {
        let removal = DeviceSetRemoval {
            ground: None,
            principal,
            device: removed.device,
            removed_at: now(),
        };
        RecoveryAppeal::Remove {
            removal: Signed::sign(removal, &device.key).unwrap(),
            credential: Box::new(founder.credential.clone()),
        }
    };
    let digest = event.digest().unwrap();
    // What the recovered device itself journals against its recovery is no objection.
    let own = DeviceControllerVeto {
        signer: thief.key.verifying_key(),
        principal,
        change: digest,
    };
    let own = IdentityRecord::DeviceVeto(Signed::sign(own, &thief.key).unwrap());
    let reply = stolen.call(&submit(own)).await;
    open_or_refusal::<IdentityReceipt>(&reply).unwrap();
    for refused in [
        object(&earlier, digest),
        object(&thief, digest),
        object(&stranger, digest),
        object(&founder, [7; 32]),
        // Nobody objected yet, so there is nothing to settle.
        remove(&phone, &thief),
    ] {
        assert!(appeal(refused).await.is_none());
    }
    for device in [&founder, &between, &further] {
        assert_eq!(appeal(object(device, digest)).await.unwrap().len(), 1);
    }

    let reply = stolen.call(&revocation(&further)).await;
    assert_eq!(refused(&reply), Outcome::PolicyDenied);
    // Only the device with the controllers removes the one that recovery brought, and only that one.
    assert!(appeal(remove(&further, &thief)).await.is_none());
    assert!(appeal(remove(&phone, &further)).await.is_none());
    assert_eq!(appeal(remove(&phone, &thief)).await.unwrap().len(), 1);
    // By then it is out: its open session has ended, and it gets no other (§4.7).
    assert_eq!(stolen.ended(WAIT).await, Some(Some(Outcome::PolicyDenied)));
    let again = Client::establish(broker.addr, &env.ca, &thief, Binding::Exporter).await;
    assert_eq!(again.err(), Some(Outcome::PolicyDenied));

    // Whoever objects too late is told so, and nobody else learns that there was anything.
    // The clock stands still, so each entry is a millisecond later than the one before it: a second
    // more takes the time past the window's end.
    clock.advance(rtk_types::defaults::CONTROLLER_OBJECTION_WINDOW);
    clock.advance(rtk_types::DurationMs::from_secs(1));
    for (late, status) in [(&phone, 410), (&stranger, 404)] {
        let body = rtk_codec::to_vec(&object(late, digest)).unwrap();
        let reply = https.request("POST", "/v1/recovery", body, &[]).await;
        assert_eq!(reply.status, status);
    }
}

/// The recovery of `device` with `code`: what announces it, and the next code.
fn recovery(
    device: &mut Identity,
    founder: &Identity,
    code: &rtk_crypto::SigningKey,
) -> (rtk_identity::IdentityRecord, rtk_crypto::SigningKey) {
    let admitted_by = rtk_proto::Admitter::RecoverySigner(founder.principal);
    device.certificate = certificate(
        founder.principal,
        device.device,
        &device.key,
        admitted_by,
        code,
    );
    device.credential = founder.credential.clone();
    let (spent, next) = spent(code, device);
    let announcement = rtk_identity::RecoveryAnnouncement::recovered(&device.certificate.statement);
    let record = rtk_identity::IdentityRecord::Recovery {
        announcement: rtk_proto::Signed::sign(announcement, &device.key).unwrap(),
        authority: None,
        certificate: Some(device.certificate.clone()),
        controllers: None,
        code: Some(spent),
    };
    (record, next)
}

/// What the broker answers on `record` from a device in `session`, as it is or as its authority.
async fn offered(
    env: &Env,
    session: &mut Client,
    record: rtk_identity::IdentityRecord,
    as_authority: bool,
) -> Result<rtk_proto::Signed<rtk_broker::wire::IdentitySequenced>, Outcome> {
    let authority = as_authority.then(|| env.org.authority_access(record.principal(), now()));
    let event = rtk_identity::IdentityEvent::Record(record)
        .to_authority()
        .unwrap();
    let reply = session.call(&IdentitySubmit { event, authority }).await;
    open_or_refusal::<IdentityReceipt>(&reply).map(|reply| reply.receipt)
}

/// Journal `record` in `session` as its authority, and return where and when.
async fn journaled(
    env: &Env,
    session: &mut Client,
    record: rtk_identity::IdentityRecord,
) -> (u64, rtk_types::Timestamp) {
    let receipt = offered(env, session, record, true).await.unwrap();
    (receipt.statement.position, receipt.statement.sequenced_at)
}

/// Where the journal of the principal of `session` ends.
async fn journal_end(session: &mut Client) -> u64 {
    let read = rtk_broker::wire::IdentityLogRead {
        principal: session.id.principal,
        after: 0,
        authority: None,
        space: None,
        org: None,
    };
    let reply = session.call(&read).await;
    open_or_refusal::<rtk_broker::wire::IdentityLog>(&reply)
        .unwrap()
        .through
}

/// The log names `devices` now, as of `journal`: the digest of that entry, or why it was refused.
async fn listed(
    env: &Env,
    session: &mut Client,
    devices: &[&Identity],
    previous: Option<[u8; 32]>,
    journal: u64,
) -> Result<[u8; 32], Outcome> {
    let certificates: Vec<_> = devices.iter().map(|device| &device.certificate).collect();
    let entry = kt_entry_of(devices[0].principal, &devices[0].credential, &certificates);
    let digest = rtk_broker::wire::kt_entry_digest(&entry).unwrap();
    let publication = env.org.sign_as_authority(KtPublication {
        org: env.org.id,
        entry,
        previous,
        journal,
        issued_at: now(),
    });
    let reply = session.call(&KtPublish { publication }).await;
    open_or_refusal::<KtPublished>(&reply).map(|_| digest)
}

/// What the broker answers `by`, without a session, on its objection to the recovery of `device` that
/// was journaled `at`.
async fn objects(
    env: &Env,
    address: std::net::SocketAddr,
    by: &Identity,
    device: &Identity,
    at: rtk_types::Timestamp,
) -> u16 {
    let event = rtk_identity::recovery_event(
        by.principal,
        rtk_identity::RecoveryEventKind::RecoveredWithRecoveryKey,
        Some(device.device),
        None,
        device.certificate.statement.issued_at,
        at,
        rtk_types::defaults::CONTROLLER_OBJECTION_WINDOW,
    )
    .unwrap();
    let veto = rtk_identity::DeviceControllerVeto {
        signer: by.key.verifying_key(),
        principal: by.principal,
        change: event.digest().unwrap(),
    };
    let veto = rtk_proto::Signed::sign(veto, &by.key).unwrap();
    let body = rtk_codec::to_vec(&rtk_broker::wire::RecoveryAppeal::Object(veto)).unwrap();
    let https = Https::new(address, &env.ca);
    https
        .request("POST", "/v1/recovery", body, &[])
        .await
        .status
}

fn removal_of(device: &Identity) -> RevokeSubmit {
    RevokeSubmit {
        id: RevocationId::from_bytes(random16()),
        target: RevocationTarget::Device {
            principal: device.principal,
            device: device.device,
        },
        compromised_since: None,
        requested_at: now(),
    }
}

fn recovery_code() -> rtk_crypto::SigningKey {
    rtk_crypto::SigningKey::generate(&mut rtk_crypto::OsRng, rtk_crypto::KeyClass::RecoverySigner)
}

/// §4.6: the thief's first recovery removes a device, which objects. The code that recovery brought
/// gets the thief no further: the next device it brings removes nobody either.
async fn recovered_again(env: Env) {
    let broker = env.start(Start::default()).await;
    let founder = env.org.identity();
    let mut laptop = env.org.device_of(founder.principal);
    laptop.certificate = certificate(
        founder.principal,
        laptop.device,
        &laptop.key,
        rtk_proto::Admitter::Device(founder.device),
        &founder.key,
    );
    laptop.credential = founder.credential.clone();
    let mut session = Client::connect(broker.addr, &env.ca, &founder).await;
    let all = [&founder, &laptop];
    let digest = listed(&env, &mut session, &all, None, 0).await.unwrap();

    let mut first = env.org.device_of(founder.principal);
    let (record, next) = recovery(&mut first, &founder, &recovery_code());
    let (position, at) = journaled(&env, &mut session, record).await;
    let all = [&founder, &laptop, &first];
    let digest = listed(&env, &mut session, &all, Some(digest), position)
        .await
        .unwrap();
    let mut thief = Client::connect(broker.addr, &env.ca, &first).await;
    let reply = thief.call(&removal_of(&laptop)).await;
    open_or_refusal::<AuthorityAck>(&reply).unwrap();
    assert_eq!(objects(&env, broker.addr, &laptop, &first, at).await, 200);

    let mut second = env.org.device_of(founder.principal);
    let (record, _) = recovery(&mut second, &founder, &next);
    let (position, _) = journaled(&env, &mut session, record).await;
    let all = [&founder, &first, &second];
    listed(&env, &mut session, &all, Some(digest), position)
        .await
        .unwrap();
    let mut thief = Client::connect(broker.addr, &env.ca, &second).await;
    let reply = thief.call(&removal_of(&founder)).await;
    assert_eq!(refused(&reply), Outcome::PolicyDenied);
}

/// §4.6: a device of the person announces no recovery by code, in whatever dress, and the journal does
/// not move. Its authority does, and the recovered device then gets the first receipt for the same
/// bytes. A surviving device goes on announcing a replacement.
async fn recovery_by_a_device(env: Env) {
    use rtk_identity::{
        AnnouncementSigner, DeviceSetChange, IdentityRecord, RecoveryAnnouncement,
        RecoveryEventKind,
    };
    use rtk_proto::Signed;
    let broker = env.start(Start::default()).await;
    let founder = env.org.identity();
    let mut session = Client::connect(broker.addr, &env.ca, &founder).await;
    let digest = listed(&env, &mut session, &[&founder], None, 0)
        .await
        .unwrap();
    let code = recovery_code();
    let mut device = env.org.device_of(founder.principal);
    let (genuine, _) = recovery(&mut device, &founder, &code);
    let IdentityRecord::Recovery {
        announcement,
        certificate,
        controllers,
        code: spent,
        ..
    } = genuine.clone()
    else {
        panic!("no recovery");
    };
    let replacement = RecoveryAnnouncement {
        kind: RecoveryEventKind::NewDevice,
        signer: AnnouncementSigner::Device(founder.device),
        approving_device: Some(founder.device),
        ..announcement.statement.clone()
    };
    let replacement = Signed::sign(replacement, &founder.key).unwrap();
    let bare = |announcement: &Signed<RecoveryAnnouncement>| IdentityRecord::Recovery {
        announcement: announcement.clone(),
        authority: None,
        certificate: None,
        controllers: None,
        code: None,
    };
    let admitted = IdentityRecord::DeviceSet(DeviceSetChange::Admitted {
        proof: rtk_identity::DeviceProof::Enrollment,
        certificate: certificate.clone().unwrap(),
        signer: code.verifying_key(),
    });
    for disguised in [
        genuine.clone(),
        IdentityRecord::Recovery {
            announcement: announcement.clone(),
            authority: Some(env.org.anchor.authorities[0].clone()),
            certificate: certificate.clone(),
            controllers: controllers.clone(),
            code: spent.clone(),
        },
        IdentityRecord::Recovery {
            announcement: replacement.clone(),
            authority: None,
            certificate,
            controllers,
            code: spent,
        },
        bare(&announcement),
        admitted.clone(),
    ] {
        let answer = offered(&env, &mut session, disguised, false).await;
        assert_eq!(answer.err(), Some(Outcome::PolicyDenied));
        assert_eq!(journal_end(&mut session).await, 0);
    }
    // Not even its authority lets a device in beside its announcement.
    let answer = offered(&env, &mut session, admitted, true).await;
    assert_eq!(answer.err(), Some(Outcome::PolicyDenied));
    offered(&env, &mut session, bare(&replacement), false)
        .await
        .unwrap();

    let first = offered(&env, &mut session, genuine.clone(), true)
        .await
        .unwrap();
    let position = first.statement.position;
    listed(
        &env,
        &mut session,
        &[&founder, &device],
        Some(digest),
        position,
    )
    .await
    .unwrap();
    let mut recovered = Client::connect(broker.addr, &env.ca, &device).await;
    let again = offered(&env, &mut recovered, genuine, false).await.unwrap();
    assert_eq!(again.statement, first.statement);
    assert_eq!(journal_end(&mut recovered).await, position);
    use rtk_retention::audit::{AuditKind, AuditLog, AuditSubject};
    // The bare replacement announcement made neither change. A second
    // publication of the founder and a replay of the recovery add nothing.
    for (scope, kind, subject) in [
        (
            kt_scope(&broker),
            AuditKind::DeviceAdded,
            AuditSubject::Device(device.device),
        ),
        (
            Scope::Principal(founder.principal),
            AuditKind::Recovery,
            AuditSubject::Principal(founder.principal),
        ),
    ] {
        let mut chain = AuditLog::new(scope);
        let events: Vec<_> = broker
            .running
            .audit_records(scope)
            .await
            .unwrap()
            .iter()
            .map(|r| chain.apply(r, &broker.key).unwrap())
            .filter(|event| event.kind == kind)
            .collect();
        assert_eq!(
            events
                .iter()
                .filter(|event| event.subject == subject)
                .count(),
            1
        );
        assert_eq!(
            events.len(),
            if kind == AuditKind::DeviceAdded { 2 } else { 1 }
        );
    }
}

/// §4.6: a code admits one device. The broker learns the first code from the first recovery, or that it
/// was used up from a change that a device of the person agreed to, and takes no other after that.
async fn recovery_codes(env: Env) {
    use rtk_identity::{DEVICE_SET_RECOVERY_KEY_ROTATION, DeviceSetChange, IdentityRecord};
    let broker = env.start(Start::default()).await;
    let founder = env.org.identity();
    let mut session = Client::connect(broker.addr, &env.ca, &founder).await;
    listed(&env, &mut session, &[&founder], None, 0)
        .await
        .unwrap();
    let fresh = || env.org.device_of(founder.principal);
    let code = recovery_code();
    let mut first = fresh();
    let (record, next) = recovery(&mut first, &founder, &code);
    journaled(&env, &mut session, record).await;
    let end = journal_end(&mut session).await;
    let mut under_its_id = fresh();
    under_its_id.device = first.device;
    for (device, code, refusal) in [
        (&mut fresh(), &code, Outcome::PolicyInputStale),
        (&mut fresh(), &recovery_code(), Outcome::PolicyInputStale),
        (&mut under_its_id, &next, Outcome::DeviceDuplicate),
    ] {
        let (record, _) = recovery(device, &founder, code);
        let answer = offered(&env, &mut session, record, true).await;
        assert_eq!(answer.err(), Some(refusal));
        assert_eq!(journal_end(&mut session).await, end);
    }
    let (record, _) = recovery(&mut fresh(), &founder, &next);
    journaled(&env, &mut session, record).await;

    // Somebody else's code was changed before any recovery.
    let other = env.org.identity();
    let mut session = Client::connect(broker.addr, &env.ca, &other).await;
    listed(&env, &mut session, &[&other], None, 0)
        .await
        .unwrap();
    let fresh = || env.org.device_of(other.principal);
    let (code, next) = (recovery_code(), recovery_code());
    let rotation = rtk_identity::RecoveryKeyRotation {
        role: None,
        controllers: None,
        backup_key: None,
        principal: other.principal,
        new_key: next.verifying_key(),
        rotated_at: now(),
        old_key: None,
    };
    let changed = |by: &rtk_crypto::SigningKey, code: &rtk_crypto::SigningKey| {
        IdentityRecord::DeviceSet(DeviceSetChange::RecoveryRotated {
            device_signature: by
                .sign(DEVICE_SET_RECOVERY_KEY_ROTATION, &rotation)
                .unwrap(),
            rotation: rtk_proto::Signed::sign(rotation.clone(), code).unwrap(),
            signer: other.key.verifying_key(),
        })
    };
    offered(&env, &mut session, changed(&other.key, &code), false)
        .await
        .unwrap();
    // One that no device agreed to counts for no reader, so it uses up nothing here either.
    let nobody = env.org.identity();
    offered(&env, &mut session, changed(&nobody.key, &next), false)
        .await
        .unwrap();
    let (record, _) = recovery(&mut fresh(), &other, &code);
    let answer = offered(&env, &mut session, record, true).await;
    assert_eq!(answer.err(), Some(Outcome::PolicyInputStale));
    let (record, _) = recovery(&mut fresh(), &other, &next);
    journaled(&env, &mut session, record).await;
}

/// §4.6: a device and the code settle a contested recovery, and the code that comes of it stays in force
/// once the log no longer names that device.
async fn recovery_settled(env: Env) {
    use rtk_identity::{
        DEVICE_SET_RECOVERY_KEY_ROTATION, DeviceSetRecoveryRemoval, DeviceSetRemoval,
        IdentityRecord, RecoveryKeyRotation, RecoverySettlement,
    };
    use rtk_proto::Signed;
    let broker = env.start(Start::default()).await;
    let founder = env.org.identity();
    let mut laptop = env.org.device_of(founder.principal);
    laptop.certificate = certificate(
        founder.principal,
        laptop.device,
        &laptop.key,
        rtk_proto::Admitter::Device(founder.device),
        &founder.key,
    );
    laptop.credential = founder.credential.clone();
    let mut session = Client::connect(broker.addr, &env.ca, &founder).await;
    let all = [&founder, &laptop];
    let digest = listed(&env, &mut session, &all, None, 0).await.unwrap();
    let mut first = env.org.device_of(founder.principal);
    let (record, brought) = recovery(&mut first, &founder, &recovery_code());
    let (_, at) = journaled(&env, &mut session, record).await;
    assert_eq!(objects(&env, broker.addr, &laptop, &first, at).await, 200);

    let settled = recovery_code();
    let (principal, device) = (founder.principal, first.device);
    let consent = DeviceSetRecoveryRemoval {
        role: None,
        principal,
        device,
        removed_at: now(),
    };
    let removal = DeviceSetRemoval {
        ground: None,
        principal,
        device,
        removed_at: now(),
    };
    let rotation = RecoveryKeyRotation {
        role: None,
        controllers: None,
        backup_key: None,
        principal,
        new_key: settled.verifying_key(),
        rotated_at: now(),
        old_key: None,
    };
    let settlement = RecoverySettlement {
        removal: Signed::sign(removal, &laptop.key).unwrap(),
        signer: laptop.key.verifying_key(),
        consent: Signed::sign(consent, &brought).unwrap(),
        device_signature: laptop
            .key
            .sign(DEVICE_SET_RECOVERY_KEY_ROTATION, &rotation)
            .unwrap(),
        rotation: Signed::sign(rotation, &brought).unwrap(),
    };
    let settlement = IdentityRecord::Settlement(Box::new(settlement));
    let mut own = Client::connect(broker.addr, &env.ca, &laptop).await;
    offered(&env, &mut own, settlement, false).await.unwrap();
    let reply = session.call(&removal_of(&laptop)).await;
    open_or_refusal::<AuthorityAck>(&reply).unwrap();
    let end = journal_end(&mut session).await;
    listed(&env, &mut session, &[&founder], Some(digest), end)
        .await
        .unwrap();

    let fresh = || env.org.device_of(principal);
    let (record, _) = recovery(&mut fresh(), &founder, &brought);
    let answer = offered(&env, &mut session, record, true).await;
    assert_eq!(answer.err(), Some(Outcome::PolicyInputStale));
    let (record, _) = recovery(&mut fresh(), &founder, &settled);
    journaled(&env, &mut session, record).await;
}

/// §4.6: the objection to the first of two recoveries counts against the second also once the log no
/// longer names the first one's device: the second removes no device and does not end the principal.
async fn recovery_dropped(env: Env) {
    let broker = env.start(Start::default()).await;
    let founder = env.org.identity();
    let mut session = Client::connect(broker.addr, &env.ca, &founder).await;
    let digest = listed(&env, &mut session, &[&founder], None, 0)
        .await
        .unwrap();
    let mut first = env.org.device_of(founder.principal);
    let (record, next) = recovery(&mut first, &founder, &recovery_code());
    let (_, at) = journaled(&env, &mut session, record).await;
    let mut second = env.org.device_of(founder.principal);
    let (record, _) = recovery(&mut second, &founder, &next);
    journaled(&env, &mut session, record).await;
    let all = [&founder, &first, &second];
    let end = journal_end(&mut session).await;
    let digest = listed(&env, &mut session, &all, Some(digest), end)
        .await
        .unwrap();
    assert_eq!(objects(&env, broker.addr, &founder, &first, at).await, 200);
    let reply = session.call(&removal_of(&first)).await;
    open_or_refusal::<AuthorityAck>(&reply).unwrap();
    let end = journal_end(&mut session).await;
    listed(&env, &mut session, &[&founder, &second], Some(digest), end)
        .await
        .unwrap();

    let mut thief = Client::connect(broker.addr, &env.ca, &second).await;
    let everything = RevokeSubmit {
        target: RevocationTarget::Principal(founder.principal),
        ..removal_of(&founder)
    };
    for refused_one in [removal_of(&founder), everything] {
        let reply = thief.call(&refused_one).await;
        assert_eq!(refused(&reply), Outcome::PolicyDenied);
    }
}

/// Every reader of a journal stops at an entry it cannot read, so the broker takes none: neither what
/// is no record nor a record about somebody else (§4.6).
async fn unreadable(env: Env) {
    let broker = env.start(Start::default()).await;
    let founder = env.org.identity();
    let stranger = env.org.identity();
    let mut session = Client::connect(broker.addr, &env.ca, &founder).await;
    let veto = rtk_identity::DeviceControllerVeto {
        signer: founder.key.verifying_key(),
        principal: stranger.principal,
        change: [7; 32],
    };
    let veto = rtk_proto::Signed::sign(veto, &founder.key).unwrap();
    let elsewhere = rtk_identity::IdentityRecord::DeviceVeto(veto);
    for record in [vec![0xff; 32], Vec::new(), elsewhere.encode().unwrap()] {
        let submit = IdentitySubmit {
            event: rtk_proto::AuthorityEvent::IdentityRecord {
                principal: founder.principal,
                record,
            },
            authority: None,
        };
        let reply = session.call(&submit).await;
        assert_eq!(refused(&reply), Outcome::Malformed);
    }
    let own = rtk_identity::DeviceControllerVeto {
        signer: founder.key.verifying_key(),
        principal: founder.principal,
        change: [7; 32],
    };
    let invalid = rtk_proto::Signed::sign(own.clone(), &stranger.key).unwrap();
    assert_eq!(
        offered(
            &env,
            &mut session,
            rtk_identity::IdentityRecord::DeviceVeto(invalid),
            false
        )
        .await,
        Err(Outcome::SignatureInvalid)
    );
    let own = rtk_proto::Signed::sign(own, &founder.key).unwrap();
    let own = rtk_identity::IdentityRecord::DeviceVeto(own);
    offered(&env, &mut session, own, false).await.unwrap();
}

/// Two recoveries are announced before the log names the device of either. The second one removes the
/// first, which may still object: it was there before (§4.6).
async fn recovered_twice(env: Env) {
    use rtk_broker::wire::RecoveryAppeal;
    use rtk_identity::{
        DeviceControllerVeto, IdentityEvent, IdentityRecord, RecoveryAnnouncement,
        RecoveryEventKind, recovery_event,
    };
    use rtk_proto::{Admitter, Signed};
    let broker = env.start(Start::default()).await;
    let founder = env.org.identity();
    let principal = founder.principal;
    let mut session = Client::connect(broker.addr, &env.ca, &founder).await;
    let digest = listed(&env, &mut session, &[&founder], None, 0)
        .await
        .unwrap();
    let mut position = 0;
    let mut recover = async |code: &rtk_crypto::SigningKey| {
        let mut device = env.org.device_of(principal);
        device.certificate = certificate(
            principal,
            device.device,
            &device.key,
            Admitter::RecoverySigner(principal),
            code,
        );
        device.credential = founder.credential.clone();
        let (spent, next) = spent(code, &device);
        let statement = &device.certificate.statement;
        let record = IdentityRecord::Recovery {
            announcement: Signed::sign(RecoveryAnnouncement::recovered(statement), &device.key)
                .unwrap(),
            authority: None,
            certificate: Some(device.certificate.clone()),
            controllers: None,
            code: Some(spent),
        };
        let submit = IdentitySubmit {
            event: IdentityEvent::Record(record).to_authority().unwrap(),
            authority: Some(env.org.authority_access(principal, now())),
        };
        let reply = session.call(&submit).await;
        let receipt = open_or_refusal::<IdentityReceipt>(&reply).unwrap().receipt;
        position = receipt.statement.position;
        (device, next, receipt.statement.sequenced_at)
    };
    let code = rtk_crypto::SigningKey::generate(
        &mut rtk_crypto::OsRng,
        rtk_crypto::KeyClass::RecoverySigner,
    );
    let (first, next, _) = recover(&code).await;
    let (second, _, at) = recover(&next).await;
    let entry = kt_entry_of(
        principal,
        &founder.credential,
        &[&founder, &first, &second].map(|device| &device.certificate),
    );
    let publication = env.org.sign_as_authority(KtPublication {
        org: env.org.id,
        entry,
        previous: Some(digest),
        journal: position,
        issued_at: now(),
    });
    let reply = session.call(&KtPublish { publication }).await;
    open_or_refusal::<KtPublished>(&reply).unwrap();
    let mut stolen = Client::connect(broker.addr, &env.ca, &second).await;
    let revoke = RevokeSubmit {
        id: RevocationId::from_bytes(random16()),
        target: RevocationTarget::Device {
            principal,
            device: first.device,
        },
        compromised_since: None,
        requested_at: now(),
    };
    let reply = stolen.call(&revoke).await;
    open_or_refusal::<AuthorityAck>(&reply).unwrap();

    let event = recovery_event(
        principal,
        RecoveryEventKind::RecoveredWithRecoveryKey,
        Some(second.device),
        None,
        second.certificate.statement.issued_at,
        at,
        rtk_types::defaults::CONTROLLER_OBJECTION_WINDOW,
    )
    .unwrap();
    let veto = DeviceControllerVeto {
        signer: first.key.verifying_key(),
        principal,
        change: event.digest().unwrap(),
    };
    let objection = RecoveryAppeal::Object(Signed::sign(veto, &first.key).unwrap());
    let https = Https::new(broker.addr, &env.ca);
    let body = rtk_codec::to_vec(&objection).unwrap();
    let reply = https.request("POST", "/v1/recovery", body, &[]).await;
    assert_eq!(reply.status, 200);
}

/// The identity authority that certified a principal expels it (§4.1, §4.7), and nobody else does:
/// neither another member nor the authority of another access. The expelled one stays out over a
/// restart.
async fn expelled(env: Env) {
    let broker = env.start(Start::default()).await;
    let operator = env.org.identity();
    let member = env.org.identity();
    let other = env.org.identity();
    let mut session = Client::connect(broker.addr, &env.ca, &operator).await;
    for identity in [&operator, &member, &other] {
        let entry = kt_entry_of(
            identity.principal,
            &identity.credential,
            &[&identity.certificate],
        );
        let publication = env.org.sign_as_authority(KtPublication {
            org: env.org.id,
            entry,
            previous: None,
            journal: 0,
            issued_at: now(),
        });
        let reply = session.call(&KtPublish { publication }).await;
        open_or_refusal::<KtPublished>(&reply).unwrap();
    }
    let expel = |access: PrincipalId, target: PrincipalId| MemberRevoke {
        access: env.org.authority_access(access, now()),
        credential: member.credential.clone(),
        expulsion: env.org.sign_as_authority(rtk_identity::Expulsion {
            principal: target,
            org: env.org.id,
            at: now(),
            device: None,
        }),
    };
    // Access to one principal expels no other.
    let reply = session
        .call(&expel(other.principal, member.principal))
        .await;
    assert_eq!(refused(&reply), Outcome::PolicyDenied);
    // Another member asks without the authority's word.
    let reply = session
        .call(&RevokeSubmit {
            id: RevocationId::from_bytes(random16()),
            target: RevocationTarget::Principal(member.principal),
            compromised_since: None,
            requested_at: now(),
        })
        .await;
    assert_eq!(refused(&reply), Outcome::PolicyDenied);
    // The principal about to be expelled is the only administrator.
    let mut owner = Client::connect(broker.addr, &env.ca, &member).await;
    let (space, _) = space_with(&mut owner, &mut [&mut session]).await;
    let removal = commit(&operator, space, 1, Generation(1), &[], &[member.device]);
    assert_eq!(
        refused(&session.call(&removal).await),
        Outcome::PolicyDenied
    );
    owner.close().await;
    let still = Client::connect(broker.addr, &env.ca, &member).await;
    still.close().await;

    // It listed itself. Nobody else could unlist it afterwards (§13.1).
    let mut listed = Client::connect(broker.addr, &env.ca, &member).await;
    let card = principal_card(&member, 1, rtk_types::WakeTier::B, "reviewer");
    let reply = listed.call(&rtk_broker::wire::CardPublish { card }).await;
    open_or_refusal::<rtk_broker::wire::CardAck>(&reply).unwrap();
    listed.close().await;
    let cards = async |broker: &TestBroker| {
        let reply = Https::new(broker.addr, &env.ca)
            .request("GET", "/v1/directory?q=reviewer", Vec::new(), &[])
            .await;
        rtk_codec::from_slice::<Vec<rtk_proto::Signed<rtk_proto::Card>>>(&reply.body)
            .unwrap()
            .len()
    };
    assert_eq!(cards(&broker).await, 1);

    let decision = expel(member.principal, member.principal);
    let reply = session.call(&decision).await;
    let ack = open_or_refusal::<AuthorityAck>(&reply).unwrap();
    assert_eq!(cards(&broker).await, 0);
    // Nobody takes an expelled principal off probation (§13.3).
    let released = env.org.principal_status(member.principal, 1, false);
    assert_eq!(
        refused(&session.call(&released).await),
        Outcome::PolicyDenied
    );
    // The issuer goes away without submitting a second frame. The very entry
    // that barred the member must carry its signed expulsion.
    session.close().await;
    let mut session = Client::connect(broker.addr, &env.ca, &operator).await;
    let reply = session
        .call(&rtk_broker::wire::IdentityLogRead {
            principal: member.principal,
            after: ack.position - 1,
            authority: Some(env.org.authority_access(member.principal, now())),
            space: None,
            org: None,
        })
        .await;
    let log = open_or_refusal::<rtk_broker::wire::IdentityLog>(&reply).unwrap();
    assert_eq!(log.entries.len(), 1);
    assert_eq!(
        log.entries[0].event,
        rtk_identity::IdentityEvent::Record(rtk_identity::IdentityRecord::Expulsion {
            expulsion: decision.expulsion.clone(),
            authority: decision.access.authority.clone(),
        })
        .to_authority()
        .unwrap()
    );
    let again = session.call(&decision).await;
    assert!(
        open_or_refusal::<AuthorityAck>(&again)
            .unwrap()
            .deduplicated
    );
    open_or_refusal::<rtk_proto::SendAccepted>(&session.call(&removal).await).unwrap();
    // The members of its spaces read the authority's word in its journal. The authority of another
    // access puts none there.
    let word = |access: PrincipalId| {
        let access = env.org.authority_access(access, now());
        let expulsion = env.org.sign_as_authority(rtk_identity::Expulsion {
            device: None,
            principal: member.principal,
            org: env.org.id,
            at: now(),
        });
        let record = rtk_identity::IdentityRecord::Expulsion {
            expulsion,
            authority: access.authority.clone(),
        };
        IdentitySubmit {
            event: rtk_identity::IdentityEvent::Record(record)
                .to_authority()
                .unwrap(),
            authority: Some(access),
        }
    };
    let reply = session.call(&word(other.principal)).await;
    assert_eq!(refused(&reply), Outcome::PolicyDenied);
    let reply = session.call(&word(member.principal)).await;
    open_or_refusal::<IdentityReceipt>(&reply).unwrap();
    session.close().await;
    broker.stop().await;
    let broker = env.start(Start::default()).await;
    assert_eq!(cards(&broker).await, 0);
    // Expulsion also withdraws the device's log entry. After a restart the certificate
    // therefore fails admission before the separate revocation check.
    let mut session = Client::connect(broker.addr, &env.ca, &operator).await;
    let current: KtCurrent = open_or_refusal(
        &session
            .call(&KtRead {
                principal: member.principal,
            })
            .await,
    )
    .unwrap();
    let entry = current.entry.unwrap();
    assert!(entry.devices.is_empty());
    assert!(entry.custodian_keys.is_empty());
    session.close().await;
    assert_eq!(
        Client::establish(broker.addr, &env.ca, &member, Binding::Exporter)
            .await
            .err(),
        Some(Outcome::NotAdmitted)
    );
    broker.stop().await;
}

/// A restore from a backup over journals that live in no independent store cannot show that the
/// authority journal is complete (§19 step 3): a member removed after the backup would be back. So
/// members read and nothing else is accepted, neither a message nor an authority event nor an
/// attempt, and every open E2/E3 request is marked `outcome-unknown: evidence-gap`.
async fn local_restore(env: Env) {
    let broker = env.start(Start::default()).await;
    let alice_id = env.org.identity();
    let bob_id = env.org.identity();
    let mut alice = Client::connect(broker.addr, &env.ca, &alice_id).await;
    let mut bob = Client::connect(broker.addr, &env.ca, &bob_id).await;
    let (space, added) = space_with(&mut alice, &mut [&mut bob]).await;
    let open = request_and_claim(&mut bob, space, EffectClass::E3).await;
    let e1 = request_and_claim(&mut bob, space, EffectClass::E1).await;
    alice.close().await;
    bob.close().await;
    broker.stop().await;

    let broker = env
        .start(Start {
            restored: true,
            ..Start::default()
        })
        .await;
    assert_eq!(broker.mode, ServingMode::FailClosed);
    let marked: Vec<_> = broker
        .report
        .evidence_gaps
        .iter()
        .map(|(_, gap)| gap.request_id)
        .collect();
    assert_eq!(marked, vec![open], "the open E2/E3 request, and not {e1:?}");
    let mut alice = Client::connect(broker.addr, &env.ca, &alice_id).await;
    let mut bob = Client::connect(broker.addr, &env.ca, &bob_id).await;
    let reply = bob
        .call(&attempt(
            &bob_id,
            space,
            open,
            Generation(1),
            EffectClass::E3,
        ))
        .await;
    assert_eq!(
        refused(&reply),
        Outcome::OutcomeUnknown {
            reason: Some(UnknownReason::EvidenceGap)
        },
        "never re-executed"
    );
    let reply = alice
        .call(&SpaceCreate {
            space: rtk_types::SpaceId::from_bytes(random16()),
            epoch: 0,
            policy: rtk_broker::SpacePolicy::new_private(alice_id.principal),
            retention: None,
        })
        .await;
    assert_eq!(
        refused(&reply),
        Outcome::OutcomeUnknown {
            reason: Some(UnknownReason::EvidenceGap)
        },
        "no authority event"
    );
    let revoke = RevokeSubmit {
        id: RevocationId::from_bytes(random16()),
        target: RevocationTarget::Principal(alice_id.principal),
        compromised_since: None,
        requested_at: now(),
    };
    assert_eq!(
        refused(&alice.call(&revoke).await),
        Outcome::OutcomeUnknown {
            reason: Some(UnknownReason::EvidenceGap)
        }
    );
    let reply = alice
        .call(&message(&alice_id, space, 1, &Spec::text(), b"no"))
        .await;
    assert_eq!(
        refused(&reply),
        Outcome::OutcomeUnknown {
            reason: Some(UnknownReason::EvidenceGap)
        },
        "no message"
    );
    let read = bob
        .call(&CursorRead {
            space,
            after: Seq(added),
            max: 16,
        })
        .await;
    assert!(
        Item::from_frame(&read).is_some() || read.open::<CursorEnd>().is_ok(),
        "cursor reads are served"
    );
    alice.close().await;
    bob.close().await;
    broker.stop().await;
}

/// The exception of §5.1: a broker inside its owner's own daemon lets their messages flow. Effects
/// and authority changes stay closed there too.
async fn embedded_restore(env: Env) {
    let broker = env.start(Start::default()).await;
    let alice_id = env.org.identity();
    let bob_id = env.org.identity();
    let mut alice = Client::connect(broker.addr, &env.ca, &alice_id).await;
    let mut bob = Client::connect(broker.addr, &env.ca, &bob_id).await;
    let (space, _) = space_with(&mut alice, &mut [&mut bob]).await;
    let open = request_and_claim(&mut bob, space, EffectClass::E3).await;
    let (chunks, file) = rtk_crypto::seal_attachment(&mut rtk_crypto::OsRng, b"a file").unwrap();
    let put = rtk_broker::blob::BlobPut {
        cards: None,
        space,
        blob: file.ciphertext_hash,
        index: 0,
        chunk: chunks[0].clone(),
    };
    open_or_refusal::<rtk_broker::wire::Accepted>(&alice.call(&put).await).unwrap();
    let seal = rtk_broker::blob::BlobSeal {
        space,
        blob: put.blob,
        chunks: 1,
    };
    open_or_refusal::<rtk_broker::wire::Accepted>(&alice.call(&seal).await).unwrap();
    alice.close().await;
    bob.close().await;
    broker.stop().await;

    let broker = env
        .start(Start {
            restored: true,
            embedded: true,
            ..Start::default()
        })
        .await;
    assert_eq!(broker.mode, ServingMode::EvidenceGap);
    let mut alice = Client::connect(broker.addr, &env.ca, &alice_id).await;
    let mut bob = Client::connect(broker.addr, &env.ca, &bob_id).await;
    let gap = Outcome::OutcomeUnknown {
        reason: Some(UnknownReason::EvidenceGap),
    };
    let again = attempt(&bob_id, space, open, Generation(1), EffectClass::E3);
    assert_eq!(refused(&bob.call(&again).await), gap, "never re-executed");
    let revoke = RevokeSubmit {
        id: RevocationId::from_bytes(random16()),
        target: RevocationTarget::Principal(alice_id.principal),
        compromised_since: None,
        requested_at: now(),
    };
    assert_eq!(refused(&alice.call(&revoke).await), gap);
    // Nothing can be deleted here either. A message that has reached its end is held back, and what
    // follows it goes on.
    let short = altered_header(&alice.id, space, &Spec::text(), b"over soon", |header| {
        header.burn_class.triggers =
            rtk_types::BurnClass::new([rtk_types::BurnTrigger::AfterDuration {
                after: rtk_types::DurationMs::from_millis(500),
            }]);
    });
    let short = message_with(short, space, 1, b"over soon");
    open_or_refusal::<rtk_proto::SendAccepted>(&alice.call(&short).await).unwrap();
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    resume(&mut bob, space, 0).await;
    let sent = send_text(&mut alice, space, 1, b"messages flow").await;
    let got = items_through(&mut bob, sent.annotation.statement.seq.0, WAIT).await;
    assert!(
        got.iter()
            .all(|item| item.body() != Some(b"over soon".to_vec()))
    );
    assert_eq!(
        got.last().and_then(Item::body),
        Some(b"messages flow".to_vec())
    );
    // T-EMB-4. Files stay shut meanwhile, also to their uploader.
    let get = rtk_broker::blob::BlobGet {
        space,
        blob: put.blob,
        index: 0,
    };
    assert_eq!(refused(&alice.call(&get).await), gap);
    assert_eq!(refused(&alice.call(&put).await), gap);
    let delete = rtk_broker::blob::BlobDelete {
        space,
        blob: put.blob,
    };
    assert_eq!(refused(&alice.call(&delete).await), gap);
    // Delivery evidence flows with the messages (§5.1, §9.2), a burn claim among it.
    let receipts = [
        rtk_proto::ReceiptKind::DeliveredToEndpoint,
        rtk_proto::ReceiptKind::Burned,
    ]
    .map(|kind| {
        let receipt = rtk_proto::Receipt::new(
            kind,
            rtk_proto::ReceiptSubject::Message(sent.annotation.statement.message_ref()),
            rtk_proto::Issuer::Device(bob_id.device),
            now(),
        )
        .unwrap();
        rtk_proto::Signed::sign(receipt, &bob_id.key).unwrap()
    })
    .to_vec();
    open_or_refusal::<rtk_broker::wire::Accepted>(
        &bob.call(&rtk_proto::Receipts {
            receipts: receipts.clone(),
        })
        .await,
    )
    .unwrap();
    let page: rtk_broker::wire::KeptReports = open_or_refusal(
        &alice
            .call(&rtk_broker::wire::ReportsRead { space, taken: 0 })
            .await,
    )
    .unwrap();
    for signed in receipts {
        assert!(
            page.reports
                .contains(&rtk_broker::wire::Report::Receipt(signed))
        );
    }
    alice.close().await;
    bob.close().await;
    broker.stop().await;
}

/// Starting the broker again proves nothing that the restore did not, so a restart without the
/// flag does not open what the restore left closed.
async fn restore_stays_open(env: Env) {
    let config = write_config(&env, &env.path("broker"), "");
    let process = Process::spawn(&config, None, false).await;
    assert_eq!(process.mode, "Serving");
    process.stop().await;
    for restored in [true, false, false] {
        let process = Process::spawn(&config, None, restored).await;
        assert_eq!(process.mode, "FailClosed", "started with {restored}");
        process.stop().await;
    }
}

/// The audit log lies apart from the primary and is not put back with it (§9.3, §19). The restored
/// primary gives new messages the numbers that lost ones had, and each of them is still recorded.
async fn audit_after_restore(env: Env) {
    use rtk_retention::audit::{AuditKind, AuditLog, AuditSubject};
    let alice = env.org.identity();
    let broker = env.start(Start::default()).await;
    let mut client = Client::connect(broker.addr, &env.ca, &alice).await;
    let space = create_space(&mut client).await;
    let scope = Scope::Space(space);
    let kept = send_text(&mut client, space, 0, b"in the backup").await;
    broker.running.audit_records(scope).await.unwrap();
    client.close().await;
    broker.stop().await;
    let older = older_primary(&env).await;

    let broker = env.start(Start::default()).await;
    let mut client = Client::connect(broker.addr, &env.ca, &alice).await;
    let mut lost = Vec::new();
    for body in [b"lost one", b"lost two"] {
        lost.push(send_text(&mut client, space, 0, body).await);
    }
    let recorded = broker.running.audit_records(scope).await.unwrap();
    client.close().await;
    broker.stop().await;

    let broker = env
        .start_with(&older, env.seed, Start::default(), None)
        .await;
    let mut client = Client::connect(broker.addr, &env.ca, &alice).await;
    let new = send_text(&mut client, space, 0, b"after the restore").await;
    assert_eq!(
        new.annotation.statement.seq, lost[0].annotation.statement.seq,
        "the restored primary gives the number again"
    );
    let records = broker.running.audit_records(scope).await.unwrap();
    assert!(records.starts_with(&recorded), "nothing recorded changes");
    let mut chain = AuditLog::new(scope);
    let sent: Vec<_> = records
        .into_iter()
        .map(|record| chain.apply(&record, &broker.key).unwrap())
        .filter_map(|event| match (event.kind, event.subject) {
            (AuditKind::Sent, AuditSubject::Message(target)) => Some(target.seq),
            _ => None,
        })
        .collect();
    let seq = |accepted: &rtk_proto::SendAccepted| accepted.annotation.statement.seq;
    // Once each, whether they are still there or not, and the new one behind them.
    assert!(
        sent.ends_with(&[seq(&kept), seq(&lost[0]), seq(&lost[1]), seq(&new)]),
        "{sent:?}"
    );
    client.close().await;
    broker.stop().await;
}

/// Two spaces from after the backup and before it. The new one comes back with its creator and the
/// member it was given, who go on in it. A member who was removed from the old one stays removed,
/// and the commit that did it leaves no gap (§19).
async fn members_after_restore(env: Env) {
    let [owner_id, member_id, leaver_id] = [(); 3].map(|()| env.org.identity());
    let broker = env.start(Start::default()).await;
    let mut owner = Client::connect(broker.addr, &env.ca, &owner_id).await;
    let mut member = Client::connect(broker.addr, &env.ca, &member_id).await;
    let mut leaver = Client::connect(broker.addr, &env.ca, &leaver_id).await;
    let (old, _) = space_with(&mut owner, &mut [&mut member, &mut leaver]).await;
    let kept = send_text(&mut leaver, old, 1, b"in the backup").await;
    for client in [owner, member, leaver] {
        client.close().await;
    }
    broker.stop().await;
    let older = older_primary(&env).await;

    let broker = env.start(Start::default()).await;
    let mut owner = Client::connect(broker.addr, &env.ca, &owner_id).await;
    let mut member = Client::connect(broker.addr, &env.ca, &member_id).await;
    let mut leaver = Client::connect(broker.addr, &env.ca, &leaver_id).await;
    let removal = commit(&owner_id, old, 1, Generation(1), &[], &[leaver_id.device]);
    let removed: rtk_proto::SendAccepted = open_or_refusal(&owner.call(&removal).await).unwrap();
    let late = |body| message(&leaver_id, old, 1, &Spec::text(), body);
    let refusal = refused(&leaver.call(&late(b"after the removal")).await);
    let (new, added) = space_with(&mut owner, &mut [&mut member]).await;
    for client in [owner, member, leaver] {
        client.close().await;
    }
    broker.stop().await;

    // The second start finds what the first one stored.
    let mut expected = removed.annotation.statement.seq.0;
    assert_eq!(expected, kept.annotation.statement.seq.0 + 1);
    for start in 0..2_u64 {
        let broker = env
            .start_with(&older, env.seed, Start::default(), None)
            .await;
        assert_eq!(broker.mode, ServingMode::Serving);
        assert_eq!(broker.report.failures, []);
        assert_eq!(broker.report.closed_spaces, []);
        let mut owner = Client::connect(broker.addr, &env.ca, &owner_id).await;
        let mut member = Client::connect(broker.addr, &env.ca, &member_id).await;
        let mut leaver = Client::connect(broker.addr, &env.ca, &leaver_id).await;
        assert_eq!(
            refused(&leaver.call(&late(b"after the restore")).await),
            refusal
        );
        let reply = owner.call(&removal).await;
        let again: rtk_proto::SendAccepted = open_or_refusal(&reply).unwrap();
        assert!(again.deduplicated, "the commit is in the log");
        assert_eq!(again.annotation.statement, removed.annotation.statement);

        resume(&mut member, new, 0).await;
        let welcome = items_through(&mut member, added, WAIT).await;
        assert!(
            matches!(welcome.first(), Some(Item::Welcome(_))),
            "{welcome:?}"
        );
        for from in [&mut owner, &mut member] {
            let sent = send_text(from, new, 1, b"goes on").await;
            assert!(sent.annotation.statement.seq.0 > added + 2 * start);
        }
        expected += 1;
        let sent = send_text(&mut member, old, 2, b"goes on").await;
        assert_eq!(sent.annotation.statement.seq.0, expected);
        for client in [owner, member, leaver] {
            client.close().await;
        }
        broker.stop().await;
    }
}

/// The KT log is no more than a projection of its journaled publications (§19): an older copy of
/// it, or none at all, becomes the log that was served before, and the next entry extends it.
async fn kt_log_lost(env: Env) {
    let alice = env.org.identity();
    let phone = env.org.device_of(alice.principal);
    let log = env.path(&Stores::main(&env).state).join("kt.db");
    let lose = || {
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{suffix}", log.display()));
        }
    };
    let broker = env.start(Start::default()).await;
    publish(&broker, &alice, &[&alice.certificate]).await;
    broker.stop().await;
    let backup = env.path("kt-backup.db");
    rusqlite::Connection::open(&log)
        .unwrap()
        .execute("VACUUM INTO ?1", [backup.to_str().unwrap()])
        .unwrap();
    let broker = env.start(Start::default()).await;
    publish(&broker, &alice, &[&alice.certificate, &phone.certificate]).await;
    let seen = kt_head(&env, &broker).await;
    assert_eq!(seen.size, 2);
    broker.stop().await;

    lose();
    std::fs::copy(&backup, &log).unwrap();
    let broker = env.start(Start::default()).await;
    assert_eq!(
        kt_head(&env, &broker).await,
        seen,
        "completed from an older copy"
    );
    broker.stop().await;

    lose();
    let broker = env.start(Start::default()).await;
    assert_eq!(kt_head(&env, &broker).await, seen, "rebuilt from nothing");
    let client = Client::connect(broker.addr, &env.ca, &phone).await;
    client.close().await;
    publish(&broker, &alice, &[&alice.certificate]).await;
    assert_eq!(kt_head(&env, &broker).await.size, 3);
    broker.stop().await;
}

/// Publish `devices` as those of `owner`, through `broker`.
async fn publish(
    broker: &TestBroker,
    owner: &Identity,
    devices: &[&rtk_proto::Signed<rtk_proto::DeviceCertificate>],
) {
    broker
        .running
        .kt_append(
            rtk_kt::LookupIdentifier::Principal(owner.principal),
            kt_entry_of(owner.principal, &owner.credential, devices),
        )
        .await;
}

/// The KT head `broker` serves.
async fn kt_head(env: &Env, broker: &TestBroker) -> rtk_kt::LogHead {
    let reply = Https::new(broker.addr, &env.ca)
        .request("GET", "/v1/kt/checkpoint", Vec::new(), &[])
        .await;
    assert_eq!(reply.status, 200);
    rtk_kt::CheckpointNote::from_note(reply.body)
        .unwrap()
        .head()
        .clone()
}

/// The journal scope of the KT log the world's broker hosts, named by the log's key.
fn kt_scope(broker: &TestBroker) -> Scope {
    let digest = rtk_proto::tagged_digest("ratatoskr.broker.kt-log", &broker.kt_log).unwrap();
    let id: [u8; 16] = digest[..16].try_into().unwrap();
    Scope::Org(rtk_types::OrgId::from_bytes(id))
}

/// A journal on the broker's own disk comes back from the same backup as the log, so the two agree
/// and still say nothing of what was published since (§7.6, §19). Who is listed gets in, but no
/// older head is served as the current one.
async fn kt_restored_locally(env: Env) {
    let alice = env.org.identity();
    let broker = env.start(Start::default()).await;
    publish(&broker, &alice, &[&alice.certificate]).await;
    assert_eq!(kt_head(&env, &broker).await.size, 1);
    broker.stop().await;
    let broker = env
        .start(Start {
            restored: true,
            ..Start::default()
        })
        .await;
    assert!(!broker.report.kt_complete);
    let https = Https::new(broker.addr, &env.ca);
    let lookup = rtk_codec::to_vec(&rtk_kt::LookupIdentifier::Principal(alice.principal)).unwrap();
    for (method, path, body) in [
        ("GET", "/v1/kt/checkpoint", Vec::new()),
        ("POST", "/v1/kt/lookup", lookup),
    ] {
        assert_eq!(https.request(method, path, body, &[]).await.status, 503);
    }
    let client = Client::connect(broker.addr, &env.ca, &alice).await;
    client.close().await;
    broker.stop().await;
}

/// Whoever can write to the journal's store can continue its hash chain, which takes no secret,
/// but cannot put a key into the log (§4.1, §7.6): the record is refused, and because the log then
/// lacks what its journal holds, it is not served and admits nobody (§19).
async fn kt_record_forged(env: Env) {
    /// The journaled record, spelled out independently of the broker's own type.
    #[derive(serde::Serialize, serde::Deserialize)]
    struct Record {
        kt_position: u64,
        before: [u8; 32],
        update: rtk_kt::LogUpdate,
        mac: [u8; 32],
    }
    let alice = env.org.identity();
    let stranger = env.org.device_of(alice.principal);
    let broker = env.start(Start::default()).await;
    publish(&broker, &alice, &[&alice.certificate]).await;
    let head = kt_head(&env, &broker).await;
    let (scope, broker_id) = (kt_scope(&broker), broker.id);
    assert_eq!(
        Client::establish(broker.addr, &env.ca, &stranger, Binding::Exporter)
            .await
            .err(),
        Some(Outcome::NotAdmitted)
    );
    broker.stop().await;

    // Everything but the MAC is right: the place, the root it continues and the hash chain.
    env.append_after_last(scope, broker_id, |last| {
        let mut record: Record = rtk_codec::from_slice(last).unwrap();
        record.kt_position += 1;
        record.before = head.root;
        let rtk_kt::LogUpdate::Listing { entry, .. } = &mut record.update else {
            panic!("a listing");
        };
        **entry = kt_entry_of(
            alice.principal,
            &alice.credential,
            &[&alice.certificate, &stranger.certificate],
        );
        rtk_codec::to_vec(&record).unwrap()
    })
    .await;

    let broker = env.start(Start::default()).await;
    assert!(!broker.report.kt_complete);
    assert_eq!(
        Https::new(broker.addr, &env.ca)
            .request("GET", "/v1/kt/checkpoint", Vec::new(), &[])
            .await
            .status,
        503
    );
    for device in [&stranger, &alice] {
        assert_eq!(
            Client::establish(broker.addr, &env.ca, device, Binding::Exporter)
                .await
                .err(),
            Some(Outcome::JournalUnavailable)
        );
    }
    broker.stop().await;
}

/// A publication is committed once it is journaled: a broker that dies before its log holds it
/// serves it at the next start.
async fn kt_crash(env: Env) {
    let state = env.path("broker");
    let config = write_config(&env, &state, "");
    let alice = env.org.identity();
    let entry = kt_entry_of(alice.principal, &alice.credential, &[&alice.certificate]);
    let process = Process::spawn(&config, Some("broker.kt_after_journal=crash"), false).await;
    let mut client = Client::connect(process.addr, &env.ca, &alice).await;
    let publish = KtPublish {
        publication: env.org.sign_kt(KtPublication {
            org: env.org.id,
            entry: entry.clone(),
            previous: None,
            journal: 0,
            issued_at: now(),
        }),
    };
    assert!(client.try_call(&publish).await.is_none());
    let mut process = process;
    assert!(!process.exit().await.success(), "aborted at the failpoint");

    let process = Process::spawn(&config, None, false).await;
    let mut client = Client::connect(process.addr, &env.ca, &alice).await;
    let current: KtCurrent = open_or_refusal(
        &client
            .call(&KtRead {
                principal: alice.principal,
            })
            .await,
    )
    .unwrap();
    assert_eq!((current.entry, current.size), (Some(entry), 1));
    client.close().await;
    process.stop().await;
}

/// A scope's first event takes a lease and tells the journal of it. When the journal cannot be
/// told, the event is refused, and the next try is not fenced by a lease nobody else knows.
async fn first_lease_failed(env: Env) {
    let broker = env.start(Start::default()).await;
    let laptop_id = env.org.identity();
    let phone_id = env.org.device_of(laptop_id.principal);
    let mut laptop = Client::connect(broker.addr, &env.ca, &laptop_id).await;
    let revoke = RevokeSubmit {
        id: RevocationId::from_bytes(random16()),
        target: RevocationTarget::Device {
            principal: laptop_id.principal,
            device: phone_id.device,
        },
        compromised_since: None,
        requested_at: now(),
    };
    let (block, unblock) = match env.backend {
        Backend::Sqlite => (
            "CREATE TRIGGER refuse_heads BEFORE INSERT ON journal_heads \
             BEGIN SELECT RAISE(ABORT, 'refused'); END",
            "DROP TRIGGER refuse_heads",
        ),
        Backend::Postgres => (
            "ALTER TABLE journal_heads ADD CONSTRAINT refuse_heads CHECK (false) NOT VALID",
            "ALTER TABLE journal_heads DROP CONSTRAINT refuse_heads",
        ),
    };
    env.execute(Db::Authority, block, &[]).await;
    assert!(
        open_or_refusal::<AuthorityAck>(&laptop.call(&revoke).await).is_err(),
        "nothing is acknowledged that the journal does not hold"
    );
    env.execute(Db::Authority, unblock, &[]).await;
    let ack: AuthorityAck = open_or_refusal(&laptop.call(&revoke).await).unwrap();
    assert_eq!(ack.position, 1);
    laptop.close().await;
    broker.stop().await;
}

/// Two servers with one seed and one journal overlap when one replaces the other. The journal takes
/// nothing more from the old one, so it leaves no record behind that no log can follow, because
/// nobody can remove it (§19 steps 1 and 2), and it does not start again.
async fn kt_two_servers(env: Env) {
    let alice = env.org.identity();
    let phone = env.org.device_of(alice.principal);
    let old_stores = Stores::main(&env);
    let new_stores = Stores {
        state: "replacement".into(),
        ..Stores::main(&env)
    };
    let old = env
        .start_with(&old_stores, env.seed, Start::default(), None)
        .await;
    publish(&old, &alice, &[&alice.certificate]).await;
    common::carry_tenure(&env.path(&old_stores.state), &env.path(&new_stores.state));
    let new = env
        .start_with(&new_stores, env.seed, Start::default(), None)
        .await;
    assert_eq!(kt_head(&env, &new).await, kt_head(&env, &old).await);
    let both = [&alice.certificate, &phone.certificate];
    let late = old.running.try_kt_append(
        rtk_kt::LookupIdentifier::Principal(alice.principal),
        kt_entry_of(alice.principal, &alice.credential, &both),
    );
    let late = late.await;
    assert!(matches!(
        late,
        Err(rtk_broker::BrokerError::Refused(Outcome::Fenced))
    ));
    publish(&new, &alice, &both).await;
    let head = kt_head(&env, &new).await;
    assert_eq!(head.size, 2, "it continues what the old server published");
    old.stop().await;
    new.stop().await;
    let refused = env
        .try_start_with(&old_stores, env.seed, Start::default(), None)
        .await;
    assert!(matches!(refused, Err(rtk_broker::BrokerError::Config(_))));
    let new = env
        .start_with(&new_stores, env.seed, Start::default(), None)
        .await;
    assert!(new.report.kt_complete);
    assert_eq!(kt_head(&env, &new).await, head);
    new.stop().await;
}

/// A journal is complete only if its chain is unbroken and its head is at or beyond the last
/// witnessed head (§19, AT-RST-5). A journal rolled back consistently with the primary (as a
/// restore from an older backup can leave them) looks complete on its own: started without
/// its witnessed head, the broker serves and the lost revocation is simply gone. Checked
/// against the head the witnesses co-signed, the broker starts fail-closed, naming the scope; a
/// journal at its witnessed head serves; witness evidence that does not verify (another log's
/// key) cannot show completeness either.
async fn behind_witness(env: Env) {
    let broker = env.start(Start::default()).await;
    let laptop_id = env.org.identity();
    let phone_id = env.org.device_of(laptop_id.principal);
    let mut laptop = Client::connect(broker.addr, &env.ca, &laptop_id).await;
    let revoke = RevokeSubmit {
        id: RevocationId::from_bytes(random16()),
        target: RevocationTarget::Device {
            principal: laptop_id.principal,
            device: phone_id.device,
        },
        compromised_since: None,
        requested_at: now(),
    };
    open_or_refusal::<AuthorityAck>(&laptop.call(&revoke).await).unwrap();
    laptop.close().await;
    broker.stop().await;

    let scope = Scope::Principal(laptop_id.principal);
    let head = env.journal_head(Db::Authority, scope).await;
    assert_eq!(head.position, 1);
    let log = log_key(7);
    let heads = witnessed(&[head], &log);
    let with = |witnessed: &rtk_broker::WitnessedHeads| Start {
        witnessed: Some(witnessed.clone()),
        ..Start::default()
    };
    let behind = |report: &rtk_broker::RestoreReport| {
        report.failures.iter().any(|(kind, failed, failure)| {
            *kind == rtk_store::JournalKind::Authority
                && *failed == scope
                && *failure == rtk_store::RestoreFailure::BehindWitness
        })
    };

    let broker = env.start(with(&heads)).await;
    assert_eq!(broker.mode, ServingMode::Serving, "at its witnessed head");
    assert_eq!(
        Client::establish(broker.addr, &env.ca, &phone_id, Binding::Exporter)
            .await
            .err(),
        Some(Outcome::PolicyDenied)
    );
    broker.stop().await;
    let mut forged = witnessed(&[head], &log_key(8));
    forged.log_key = log.public_key();
    let broker = env.start(with(&forged)).await;
    assert_eq!(
        broker.mode,
        ServingMode::FailClosed,
        "evidence that does not verify"
    );
    assert!(behind(&broker.report), "{:?}", broker.report.failures);
    broker.stop().await;

    // The journal and the primary roll back together: the revocation never happened, as far
    // as either can tell.
    let scope_param = scope_bytes(scope);
    for (db, sql) in [
        (
            Db::Authority,
            "DELETE FROM journal_entries WHERE scope = $1",
        ),
        (Db::Authority, "DELETE FROM journal_heads WHERE scope = $1"),
        (
            Db::Primary,
            "DELETE FROM journal_progress WHERE kind = 'authority' AND scope = $1",
        ),
        (
            Db::Primary,
            "DELETE FROM journal_state WHERE kind = 'authority' AND scope = $1",
        ),
    ] {
        env.execute(db, sql, std::slice::from_ref(&scope_param))
            .await;
    }
    let broker = env.start(Start::default()).await;
    assert_eq!(broker.mode, ServingMode::Serving, "the loss is invisible");
    let phone = Client::connect(broker.addr, &env.ca, &phone_id).await;
    phone.close().await;
    broker.stop().await;

    // Ordering duplicate anchors must not replace a stronger, independently witnessed head
    // by genesis and make this consistently rolled-back journal look complete.
    let duplicates = witnessed(&[head, rtk_proto::JournalHead::genesis(scope)], &log);
    let broker = env.start(with(&duplicates)).await;
    assert_eq!(
        broker.mode,
        ServingMode::FailClosed,
        "the strongest verified anchor wins"
    );
    assert!(behind(&broker.report));
    broker.stop().await;
    let mut missing = heads.clone();
    missing.authority.clear();
    let broker = env
        .start(Start {
            restored: true,
            ..with(&missing)
        })
        .await;
    assert_eq!(
        broker.mode,
        ServingMode::FailClosed,
        "an incomplete supplied restore anchor bundle is not local-only recovery"
    );
    broker.stop().await;

    let broker = env.start(with(&heads)).await;
    assert_eq!(
        broker.mode,
        ServingMode::FailClosed,
        "behind its witnessed head"
    );
    assert!(behind(&broker.report), "{:?}", broker.report.failures);
    assert_eq!(
        refused(
            &Client::connect(broker.addr, &env.ca, &laptop_id)
                .await
                .call(&revoke)
                .await
        ),
        Outcome::OutcomeUnknown {
            reason: Some(UnknownReason::EvidenceGap)
        }
    );
    broker.stop().await;

    // The broker process takes the witnessed heads from its configuration.
    let state = env.path("broker");
    broker_directory(&state);
    std::fs::write(state.join("heads.rce"), rtk_codec::to_vec(&heads).unwrap()).unwrap();
    let config = write_config(&env, &state, "[journal]\nwitnessed_heads = \"heads.rce\"\n");
    let process = Process::spawn(&config, None, false).await;
    assert_eq!(process.mode, "FailClosed");
    process.stop().await;
}

/// A broker whose journal store cannot be reached starts fail-closed; a running broker whose
/// journal append fails refuses the E2/E3 attempt with `journal-unavailable` while ordinary
/// messages continue (GATE-EVIDENCE-FAILCLOSED, AT-JNL-7).
async fn journal_unavailable(env: Env) {
    let state = env.path("broker");
    let config = write_config(&env, &state, "");
    let text = std::fs::read_to_string(&config).unwrap();
    let process = Process::spawn(&config, Some("journal.before_append=error"), false).await;
    assert_eq!(process.mode, "Serving");
    let alice_id = env.org.identity();
    let mut alice = Client::connect(process.addr, &env.ca, &alice_id).await;
    let space = rtk_types::SpaceId::from_bytes(random16());
    let reply = alice
        .call(&SpaceCreate {
            space,
            epoch: 0,
            policy: rtk_broker::SpacePolicy::new_private(alice_id.principal),
            retention: None,
        })
        .await;
    assert_eq!(
        refused(&reply),
        Outcome::JournalUnavailable,
        "a policy generation is an authority event"
    );
    alice.close().await;
    process.stop().await;

    // With the journal back, a space exists; then the journal fails again.
    let process = Process::spawn(&config, None, false).await;
    let mut alice = Client::connect(process.addr, &env.ca, &alice_id).await;
    let bob_id = env.org.identity();
    let mut bob = Client::connect(process.addr, &env.ca, &bob_id).await;
    let (space, added) = space_with(&mut alice, &mut [&mut bob]).await;
    let request = request_and_claim(&mut bob, space, EffectClass::E2).await;
    alice.close().await;
    bob.close().await;
    process.stop().await;

    let process = Process::spawn(&config, Some("journal.before_append=error"), false).await;
    let mut alice = Client::connect(process.addr, &env.ca, &alice_id).await;
    let mut bob = Client::connect(process.addr, &env.ca, &bob_id).await;
    let reply = bob
        .call(&attempt(
            &bob_id,
            space,
            request,
            Generation(1),
            EffectClass::E2,
        ))
        .await;
    assert_eq!(refused(&reply), Outcome::JournalUnavailable);
    resume(&mut bob, space, 0).await;
    let sent = send_text(&mut alice, space, 1, b"E1 work continues").await;
    let got = items_through(&mut bob, sent.annotation.statement.seq.0, WAIT).await;
    assert_eq!(
        got.last().and_then(Item::body),
        Some(b"E1 work continues".to_vec())
    );
    alice.close().await;
    bob.close().await;
    process.stop().await;

    // Keep the other journal available. Loss of evidence marks uncertain
    // requests durably, so exercise that case last.
    for journal in ["authority", "evidence"] {
        let unreachable = match env.backend {
            Backend::Sqlite => {
                let missing = env.path("no-such-directory").join(format!("{journal}.db"));
                let original = format!(
                    "path = \"{}\"",
                    env.path(&format!("{journal}.db"))
                        .to_string_lossy()
                        .replace('\\', "/")
                );
                text.replace(
                    &original,
                    &format!(
                        "path = \"{}\"",
                        missing.to_string_lossy().replace('\\', "/")
                    ),
                )
            }
            Backend::Postgres => {
                let pg = env.pg.as_ref().unwrap();
                let original = pg.conninfo(if journal == "authority" {
                    &pg.authority
                } else {
                    &pg.evidence
                });
                let closed = std::net::TcpListener::bind("127.0.0.1:0")
                    .unwrap()
                    .local_addr()
                    .unwrap()
                    .port();
                let dead = original.replace(
                    &format!("port={}", pg.cluster.primary().port()),
                    &format!("port={closed}"),
                );
                text.replace(&original, &dead)
            }
        };
        assert_ne!(unreachable, text);
        let broken = state.join("unreachable.toml");
        std::fs::write(&broken, unreachable).unwrap();

        let process = Process::spawn(&broken, None, false).await;
        assert_eq!(process.mode, "FailClosed");
        let mut bob = Client::connect(process.addr, &env.ca, &bob_id).await;
        let read = bob
            .call(&CursorRead {
                space,
                after: Seq(added),
                max: 1,
            })
            .await;
        assert_eq!(
            Item::from_frame(&read).and_then(|item| item.body()),
            Some(b"request".to_vec())
        );
        let reply = bob
            .call(&attempt(
                &bob_id,
                space,
                request,
                Generation(1),
                EffectClass::E2,
            ))
            .await;
        assert_eq!(refused(&reply), Outcome::JournalUnavailable);
        bob.close().await;
        let marked =
            process.lines.lock().unwrap().iter().any(|line| {
                line.starts_with("evidence-gap") && line.contains(&request.to_string())
            });
        assert_eq!(
            marked,
            journal == "evidence",
            "only missing evidence makes this request uncertain"
        );
        process.stop().await;
    }
}

/// A server restored from a backup of its own disk knows nothing of a device removed since (§19).
/// Whoever holds that device gets in on the old roster and reads the messages that were stored for
/// it, but no attachment it had not fetched before.
#[tokio::test]
async fn a_device_removed_after_the_backup_fetches_no_attachment_after_the_restore() {
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let owner_id = env.org.identity();
    let laptop_id = env.org.identity();
    let phone_id = env.org.device_of(laptop_id.principal);
    let broker = env.start(Start::default()).await;
    let mut owner = Client::connect(broker.addr, &env.ca, &owner_id).await;
    let mut phone = Client::connect(broker.addr, &env.ca, &phone_id).await;
    let (space, added) = space_with(&mut owner, &mut [&mut phone]).await;
    let chunk = b"sealed attachment".to_vec();
    let blob = rtk_crypto::sha256(&chunk);
    let put = rtk_broker::blob::BlobPut {
        cards: None,
        space,
        blob,
        index: 0,
        chunk: chunk.clone(),
    };
    open_or_refusal::<rtk_broker::wire::Accepted>(&owner.call(&put).await).unwrap();
    let seal = rtk_broker::blob::BlobSeal {
        space,
        blob,
        chunks: 1,
    };
    open_or_refusal::<rtk_broker::wire::Accepted>(&owner.call(&seal).await).unwrap();
    let fetch = rtk_broker::blob::BlobGet {
        space,
        blob,
        index: 0,
    };
    assert_eq!(refused(&phone.call(&fetch).await), Outcome::NotFound);
    let mut send = message(&owner_id, space, 1, &Spec::text(), b"stored for the phone");
    attach(&mut owner, &mut send, &[(blob, None)], now()).await;
    let accepted = open_or_refusal::<rtk_proto::SendAccepted>(&owner.call(&send).await).unwrap();
    let fetch = read_for(
        &mut phone,
        accepted.annotation.statement.message_ref(),
        blob,
    )
    .await;
    let fetched: rtk_broker::blob::BlobChunk = open_or_refusal(&phone.call(&fetch).await).unwrap();
    assert_eq!(fetched.chunk, chunk);
    owner.close().await;
    phone.close().await;
    broker.stop().await;

    let databases = ["primary.db", "authority.db", "evidence.db", "state/kt.db"];
    let saved = |index: usize| env.path(&format!("backup-{index}.db"));
    for (index, name) in databases.iter().enumerate() {
        rusqlite::Connection::open(env.path(name))
            .unwrap()
            .execute("VACUUM INTO ?1", [saved(index).to_str().unwrap()])
            .unwrap();
    }
    let broker = env.start(Start::default()).await;
    let mut laptop = Client::connect(broker.addr, &env.ca, &laptop_id).await;
    let removal = RevokeSubmit {
        id: RevocationId::from_bytes(random16()),
        target: RevocationTarget::Device {
            principal: laptop_id.principal,
            device: phone_id.device,
        },
        compromised_since: None,
        requested_at: now(),
    };
    open_or_refusal::<AuthorityAck>(&laptop.call(&removal).await).unwrap();
    laptop.close().await;
    broker.stop().await;
    for (index, name) in databases.iter().enumerate() {
        for suffix in ["-wal", "-shm"] {
            let _ = std::fs::remove_file(env.path(&format!("{name}{suffix}")));
        }
        std::fs::copy(saved(index), env.path(name)).unwrap();
    }

    let broker = env
        .start(Start {
            restored: true,
            ..Start::default()
        })
        .await;
    assert_eq!(broker.mode, ServingMode::FailClosed);
    let mut phone = Client::connect(broker.addr, &env.ca, &phone_id).await;
    let read = phone
        .call(&CursorRead {
            space,
            after: Seq(added),
            max: 1,
        })
        .await;
    assert!(Item::from_frame(&read).is_some(), "cursor reads are served");
    assert_eq!(
        refused(&phone.call(&fetch).await),
        Outcome::OutcomeUnknown {
            reason: Some(UnknownReason::EvidenceGap)
        }
    );
    phone.close().await;
    broker.stop().await;
}

async fn declassified(env: Env) {
    use rtk_retention::audit::{AuditKind, AuditSubject};
    let broker = env.start(Start::default()).await;
    let sender = env.org.identity();
    let mut alice = Client::connect(broker.addr, &env.ca, &sender).await;
    let recipient = env.org.identity();
    let mut bob = Client::connect(broker.addr, &env.ca, &recipient).await;
    let (space, _) = space_with(&mut alice, &mut [&mut bob]).await;
    bob.close().await;
    let mut spec = Spec::text();
    spec.kind = rtk_types::Kind::External;
    let mut copy = message(&sender, space, 1, &spec, b"sealed projection");
    copy.audit = Some(rtk_proto::SendAudit::Declassified);
    let accepted: rtk_proto::SendAccepted = open_or_refusal(&alice.call(&copy).await).unwrap();
    let again: rtk_proto::SendAccepted = open_or_refusal(&alice.call(&copy).await).unwrap();
    assert!(again.deduplicated);
    let exported: Vec<_> = broker
        .audited(space)
        .await
        .into_iter()
        .filter(|event| event.kind == AuditKind::Declassified)
        .map(|event| (event.actor, event.subject))
        .collect();
    assert_eq!(
        exported,
        [(
            Some(sender.device),
            AuditSubject::Message(accepted.annotation.statement.message_ref())
        )]
    );
    alice.close().await;
    broker.stop().await;
}

/// §4.6. Two changes reached the journal in reverse order. After both arrived
/// the next recovery uses the same code as a member reading that journal.
async fn reversed_changes(env: Env) {
    use rtk_identity::{DEVICE_SET_RECOVERY_KEY_ROTATION, DeviceSetChange, IdentityRecord};
    let broker = env.start(Start::default()).await;
    let founder = env.org.identity();
    let mut session = Client::connect(broker.addr, &env.ca, &founder).await;
    listed(&env, &mut session, &[&founder], None, 0)
        .await
        .unwrap();
    let fresh = || env.org.device_of(founder.principal);
    let (record, first) = recovery(&mut fresh(), &founder, &recovery_code());
    journaled(&env, &mut session, record).await;
    let change = |from: &rtk_crypto::SigningKey, to: &rtk_crypto::SigningKey| {
        let rotation = rtk_identity::RecoveryKeyRotation {
            role: None,
            controllers: None,
            backup_key: None,
            principal: founder.principal,
            old_key: Some(from.verifying_key()),
            new_key: to.verifying_key(),
            rotated_at: now(),
        };
        IdentityRecord::DeviceSet(DeviceSetChange::RecoveryRotated {
            device_signature: founder
                .key
                .sign(DEVICE_SET_RECOVERY_KEY_ROTATION, &rotation)
                .unwrap(),
            rotation: rtk_proto::Signed::sign(rotation, from).unwrap(),
            signer: founder.key.verifying_key(),
        })
    };
    let (second, third) = (recovery_code(), recovery_code());
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    let earlier = change(&first, &second);
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    let later = change(&second, &third);
    for record in [later, earlier] {
        offered(&env, &mut session, record, false).await.unwrap();
    }
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    let (record, _) = recovery(&mut fresh(), &founder, &third);
    offered(&env, &mut session, record, true).await.unwrap();
}

async fn linked_before_listing(env: Env) {
    use rtk_identity::{DeviceKeyRotation, DeviceProof, DeviceSetChange, IdentityRecord};
    use rtk_proto::Admitter;
    let broker = env.start(Start::default()).await;
    let founder = env.org.identity();
    let principal = founder.principal;
    let mut session = Client::connect(broker.addr, &env.ca, &founder).await;
    let digest = listed(&env, &mut session, &[&founder], None, 0)
        .await
        .unwrap();
    let mut linked = env.org.device_of(principal);
    let original = certificate(
        principal,
        linked.device,
        &linked.key,
        Admitter::Device(founder.device),
        &founder.key,
    );
    let admission = DeviceSetChange::Admitted {
        proof: DeviceProof::direct(&original, &linked.key).unwrap(),
        certificate: original,
        signer: founder.key.verifying_key(),
    };
    offered(
        &env,
        &mut session,
        IdentityRecord::DeviceSet(admission),
        false,
    )
    .await
    .unwrap();
    let mut other = env.org.device_of(principal);
    let rotation =
        DeviceKeyRotation::sign(principal, linked.device, &linked.key, &other.key, now()).unwrap();
    let record = IdentityRecord::DeviceSet(DeviceSetChange::KeyRotated {
        principal,
        rotation,
    });
    let receipt = offered(&env, &mut session, record, false).await.unwrap();
    std::mem::swap(&mut linked.key, &mut other.key);
    linked.certificate = certificate(
        principal,
        linked.device,
        &linked.key,
        Admitter::Device(linked.device),
        &linked.key,
    );
    listed(
        &env,
        &mut session,
        &[&founder, &linked],
        Some(digest),
        receipt.statement.position,
    )
    .await
    .unwrap();

    // Only the journal has ever carried the original key.
    let (record, _) = recovery(&mut other, &founder, &recovery_code());
    assert_eq!(
        offered(&env, &mut session, record, true).await.err(),
        Some(Outcome::DeviceDuplicate)
    );
    assert_eq!(journal_end(&mut session).await, receipt.statement.position);
}

async fn rotated_key_owner(env: Env) {
    use rtk_identity::{DeviceKeyRotation, DeviceSetChange, IdentityRecord};
    let broker = env.start(Start::default()).await;
    let founder = env.org.identity();
    let mut session = Client::connect(broker.addr, &env.ca, &founder).await;
    listed(&env, &mut session, &[&founder], None, 0)
        .await
        .unwrap();
    let mut other = env.org.device_of(founder.principal);
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    let rotation = DeviceKeyRotation::sign(
        founder.principal,
        founder.device,
        &founder.key,
        &other.key,
        now(),
    )
    .unwrap();
    let record = IdentityRecord::DeviceSet(DeviceSetChange::KeyRotated {
        principal: founder.principal,
        rotation,
    });
    offered(&env, &mut session, record, false).await.unwrap();
    let end = journal_end(&mut session).await;
    let code = recovery_code();
    let (record, _) = recovery(&mut other, &founder, &code);
    assert_eq!(
        offered(&env, &mut session, record, true).await.err(),
        Some(Outcome::DeviceDuplicate)
    );
    assert_eq!(journal_end(&mut session).await, end);
    let mut fresh = env.org.device_of(founder.principal);
    let (record, _) = recovery(&mut fresh, &founder, &code);
    offered(&env, &mut session, record, true).await.unwrap();
}

/// §4.6. The server starts at the same certificate as the devices.
async fn recorded_codes(env: Env) {
    use rtk_identity::{DeviceSetChange, IdentityRecord, RecoveryBinding};
    use rtk_proto::Signed;
    let broker = env.start(Start::default()).await;
    let trace = std::sync::Arc::new(rtk_env::MemorySink::new());
    assert!(broker.running.trace_decisions(trace.clone()));
    let founder = env.org.identity();
    let principal = founder.principal;
    let mut session = Client::connect(broker.addr, &env.ca, &founder).await;
    let mut entry = kt_entry_of(principal, &founder.credential, &[&founder.certificate]);
    entry
        .attributes
        .push(rtk_kt::KtAttribute::EnrollmentCertificate(Box::new(
            founder.certificate.clone(),
        )));
    let publication = env.org.sign_as_authority(KtPublication {
        org: env.org.id,
        entry,
        previous: None,
        journal: 0,
        issued_at: now(),
    });
    let reply = session.call(&KtPublish { publication }).await;
    open_or_refusal::<KtPublished>(&reply).unwrap();
    let code = recovery_code();
    let binding = Signed::sign(
        RecoveryBinding {
            principal,
            key: code.verifying_key(),
            bound_at: now(),
        },
        &founder.key,
    )
    .unwrap();
    offered(
        &env,
        &mut session,
        IdentityRecord::DeviceSet(DeviceSetChange::RecoveryBound { binding }),
        false,
    )
    .await
    .unwrap();
    // This key is known only through the recorded enrollment and the
    // journal. No later directory entry lists the rotation.
    let linked = env.org.device_of(principal);
    let cert = certificate(
        principal,
        linked.device,
        &linked.key,
        rtk_proto::Admitter::Device(founder.device),
        &founder.key,
    );
    let addition = DeviceSetChange::Admitted {
        proof: rtk_identity::DeviceProof::direct(&cert, &linked.key).unwrap(),
        certificate: cert,
        signer: founder.key.verifying_key(),
    };
    offered(
        &env,
        &mut session,
        IdentityRecord::DeviceSet(addition),
        false,
    )
    .await
    .unwrap();
    let mut other = env.org.device_of(principal);
    let rotation = rtk_identity::DeviceKeyRotation::sign(
        principal,
        linked.device,
        &linked.key,
        &other.key,
        now(),
    )
    .unwrap();
    let changed = DeviceSetChange::KeyRotated {
        principal,
        rotation,
    };
    let receipt = offered(
        &env,
        &mut session,
        IdentityRecord::DeviceSet(changed),
        false,
    )
    .await
    .unwrap();
    let (duplicate, _) = recovery(&mut other, &founder, &code);
    assert_eq!(
        offered(&env, &mut session, duplicate, true).await.err(),
        Some(Outcome::DeviceDuplicate)
    );
    assert_eq!(journal_end(&mut session).await, receipt.statement.position);
    let mut first = env.org.device_of(principal);
    let (record, next) = recovery(&mut first, &founder, &code);
    let (_, at) = journaled(&env, &mut session, record).await;
    assert_eq!(objects(&env, broker.addr, &founder, &first, at).await, 200);
    let mut child = env.org.device_of(principal);
    child.certificate = certificate(
        principal,
        child.device,
        &child.key,
        rtk_proto::Admitter::Device(first.device),
        &first.key,
    );
    let linked = DeviceSetChange::Admitted {
        certificate: child.certificate.clone(),
        proof: rtk_identity::DeviceProof::direct(&child.certificate, &child.key).unwrap(),
        signer: first.key.verifying_key(),
    };
    offered(&env, &mut session, IdentityRecord::DeviceSet(linked), false)
        .await
        .unwrap();
    // This correctly signed rotation predates the change that brought its signer.
    let rotation = rtk_identity::RecoveryKeyRotation {
        role: None,
        controllers: None,
        backup_key: None,
        principal,
        old_key: Some(next.verifying_key()),
        new_key: recovery_code().verifying_key(),
        rotated_at: founder.certificate.statement.issued_at,
    };
    let changed = DeviceSetChange::RecoveryRotated {
        device_signature: founder
            .key
            .sign(rtk_identity::DEVICE_SET_RECOVERY_KEY_ROTATION, &rotation)
            .unwrap(),
        rotation: Signed::sign(rotation, &next).unwrap(),
        signer: founder.key.verifying_key(),
    };
    offered(
        &env,
        &mut session,
        IdentityRecord::DeviceSet(changed),
        false,
    )
    .await
    .unwrap();
    let mut last = env.org.device_of(principal);
    let (record, _) = recovery(&mut last, &founder, &next);
    let (_, at) = journaled(&env, &mut session, record).await;
    assert_ne!(objects(&env, broker.addr, &child, &last, at).await, 200);
    assert_eq!(objects(&env, broker.addr, &founder, &last, at).await, 200);
    // §15.4. Either store gave the server the same journal that decides it again.
    let limits = rtk_codec::Limits {
        max_size: rtk_proto::MAX_FRAME_LEN,
        max_depth: 48,
        max_seq_len: 65_536,
    };
    let mut decided = std::collections::BTreeSet::new();
    for record in trace.take() {
        if record.machine == rtk_broker::identity_trace::MACHINE {
            let again = rtk_broker::identity_trace::replay(&record.input, limits, record.at);
            assert_eq!(again.unwrap(), record.decision);
            decided.insert(record.decision);
        }
    }
    // Before the first recovery, after it and after the second.
    assert!(decided.len() >= 3, "{}", decided.len());
}

/// §4.6. A device listed by the authority before this journal has a key
/// even when the journal has no usable proof for its admission.
async fn listed_without_admission(env: Env) {
    use rtk_identity::{DeviceProof, DeviceSetChange, IdentityRecord};
    let broker = env.start(Start::default()).await;
    let first = env.org.identity();
    let principal = first.principal;
    let mut session = Client::connect(broker.addr, &env.ca, &first).await;
    let mut linked = env.org.device_of(principal);
    linked.certificate = certificate(
        principal,
        linked.device,
        &linked.key,
        rtk_proto::Admitter::Device(first.device),
        &first.key,
    );
    let previous = listed(&env, &mut session, &[&first, &linked], None, 0)
        .await
        .unwrap();
    // Same device and issue time as the listing, but no proof from
    // the linked device. It cannot be replayed as an admission.
    let change = DeviceSetChange::Admitted {
        certificate: linked.certificate.clone(),
        signer: first.key.verifying_key(),
        proof: DeviceProof::Enrollment,
    };
    let receipt = offered(&env, &mut session, IdentityRecord::DeviceSet(change), false)
        .await
        .unwrap();
    let end = receipt.statement.position;
    let code = recovery_code();
    let mut candidate = env.org.device_of(principal);
    std::mem::swap(&mut candidate.key, &mut linked.key);
    let (record, _) = recovery(&mut candidate, &first, &code);
    assert_eq!(
        offered(&env, &mut session, record.clone(), true)
            .await
            .err(),
        Some(Outcome::DeviceDuplicate)
    );
    listed(&env, &mut session, &[&first], Some(previous), end)
        .await
        .unwrap();
    assert_eq!(
        offered(&env, &mut session, record, true).await.err(),
        Some(Outcome::DeviceDuplicate)
    );
    assert_eq!(journal_end(&mut session).await, end);
    let (fresh, _) = recovery(&mut env.org.device_of(principal), &first, &code);
    offered(&env, &mut session, fresh, true).await.unwrap();
}

/// §19. Recover on an empty primary, including the last removal in a long
/// independently witnessed suffix. One cold walk takes over ten seconds.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restored_broker_serves_after_a_slow_object_journal_catch_up() {
    use rtk_proto::{AuthorityEvent, BrokerId, EntryHash};
    use rtk_store::{AppendOutcome, JournalStore, ObjectJournalStore, ObjectKey, SequencerLease};
    use std::sync::Arc;

    let Some(env) = Env::new(Backend::Postgres).await else {
        return;
    };
    let pg = env.pg.as_ref().unwrap();
    let stores = Stores::main(&env);
    let primary = rtk_store_pg::PostgresPrimaryStore::from_pool(pg.pool(&stores.primary, 16))
        .await
        .unwrap();
    let (endpoint, _, server, client) = rtk_testkit::s3::fake_s3().await;
    let open = async |name: &str, slow: bool| {
        let client = client.clone();
        let transport = move |request: http::Request<Vec<u8>>| {
            let client = client.clone();
            async move {
                if slow && request.method() == http::Method::GET {
                    tokio::time::sleep(std::time::Duration::from_millis(30)).await;
                }
                let signed = rtk_testkit::s3::sign_request(request.try_into().unwrap());
                let received = client.execute(signed).await.unwrap();
                let mut response = http::Response::builder().status(received.status());
                *response.headers_mut().unwrap() = received.headers().clone();
                Ok(response
                    .body(received.bytes().await.unwrap().to_vec())
                    .unwrap())
            }
        };
        let resources = |name: &str| rtk_store::StoreResources {
            storage: [format!("{name}-storage")].into(),
            credentials: [format!("{name}-role")].into(),
            backup_repositories: [format!("{name}-backup")].into(),
        };
        ObjectJournalStore::new_independent(
            &format!("{endpoint}/{name}"),
            transport,
            ObjectKey::new(zeroize::Zeroizing::new([7; 32])),
            rtk_store::ObjectJournalDeployment {
                primary: resources("primary"),
                journal: resources(name),
                synchronous_ack_domains: ["region-a".into(), "region-b".into()].into(),
                backup_retention_days: 30,
                compliance_retention_days: 37,
            },
            Arc::new(rtk_env::SystemClock),
        )
        .await
        .unwrap()
    };
    let journal = open("authority", false).await;
    let owner = env.org.identity();
    let removed = env.org.device_of(owner.principal);
    let scope = Scope::Principal(owner.principal);
    let lease = SequencerLease::new(Generation(1), BrokerId::from_bytes([1; 32]));
    journal
        .advance_generation(scope, lease.generation, lease.holder)
        .await
        .unwrap();
    // The original journal format for a revocation without supplementary records.
    #[derive(serde::Serialize)]
    struct Record {
        event: AuthorityEvent,
        data: Supplement,
    }
    #[derive(Default, serde::Serialize)]
    struct Supplement {
        card: Option<u8>,
        credential: Option<u8>,
        delivery: Option<u8>,
    }
    let mut previous = EntryHash::GENESIS;
    for position in 1..=384 {
        let device = if position == 384 {
            removed.device
        } else {
            rtk_types::DeviceId::from_bytes(random16())
        };
        let event = AuthorityEvent::Revocation {
            id: RevocationId::from_bytes(random16()),
            target: RevocationTarget::Device {
                principal: owner.principal,
                device,
            },
            compromised_since: None,
            at: now(),
        };
        let key = event.dedup_key().unwrap();
        let body = rtk_codec::to_vec(&Record {
            event,
            data: Supplement::default(),
        })
        .unwrap();
        let AppendOutcome::Committed(head) = journal
            .append_cas(scope, position, lease, previous, key, body)
            .await
            .unwrap()
        else {
            panic!("new entry")
        };
        previous = head.hash;
    }
    let head = journal.head(scope).await.unwrap();
    drop(journal);
    // The restored primary has no live recovery hints. Startup must discover
    // this entire scope from the journal and its witness.
    let index = Arc::new(rtk_store_pg::PostgresObjectIndex(
        pg.pool(&stores.primary, 4),
    ));
    let broker = env
        .run(
            primary,
            open("authority", true)
                .await
                .with_index(rtk_store::JournalKind::Authority, index.clone()),
            open("evidence", false)
                .await
                .with_index(rtk_store::JournalKind::Evidence, index),
            Start {
                restored: true,
                witnessed: Some(witnessed(&[head], &log_key(7))),
                ..Start::default()
            },
            true,
            env.seed,
            &stores.state,
            None,
        )
        .await
        .unwrap();
    assert_eq!(
        broker.mode,
        ServingMode::Serving,
        "{:?}",
        broker.report.failures
    );
    assert_eq!(
        Client::establish(broker.addr, &env.ca, &removed, Binding::Exporter)
            .await
            .err(),
        Some(Outcome::PolicyDenied)
    );
    let live = Client::connect(broker.addr, &env.ca, &owner).await;
    live.close().await;
    broker.stop().await;
    server.abort();
    let _ = server.await;
}

/// §5.1. Replace the files in place without using the broker's restore command.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn succession_checks_personal_progress_even_under_a_standalone_config() {
    use rtk_broker::place::{self, Copied, Standing};
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let dir = env.path("personal/broker");
    let path = write_config(&env, &dir, "");
    let mut config = rtk_broker::BrokerConfig::load(&path).unwrap();
    config.state.embedded = true;
    config.state.progress_dir = Some(env.dir.path().to_owned());
    let first = rtk_broker::launch(&config, false).await.unwrap();
    first.shutdown().await;
    let primary = env.path(&Stores::main(&env).primary);
    let backup = std::fs::read(&primary).unwrap();
    let second = rtk_broker::launch(&config, false).await.unwrap();
    let mut alice = Client::connect(second.local_addr, &env.ca, &env.org.identity()).await;
    let mut bob = Client::connect(second.local_addr, &env.ca, &env.org.identity()).await;
    let (space, _) = space_with(&mut alice, &mut [&mut bob]).await;
    bob.close().await;
    alice.close().await;
    second.shutdown().await;
    std::fs::write(primary, backup).unwrap();
    // The location alone says that these files belong here.
    place::claim(&dir, &dir.canonicalize().unwrap()).unwrap();
    assert_eq!(place::standing(&dir).unwrap(), Standing::Here);
    config.state.embedded = false;
    config.state.successor = std::num::NonZeroU32::new(2);
    assert!(matches!(
        rtk_broker::succession_offer(&config, space).await,
        Err(rtk_broker::BrokerError::Refused(Outcome::Fenced))
    ));
    assert_eq!(
        place::standing(&dir).unwrap(),
        Standing::Copy(Copied::Declared)
    );
}

/// §5.1. Replace the files in place without using the broker's restore command.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_personal_installation_notices_older_files_but_can_move() {
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let old = env.path("personal");
    let new = env.path("moved");
    let config = write_config(&env, &old.join("broker"), "");
    let text = std::fs::read_to_string(&config)
        .unwrap()
        .replace("[state]", "[state]\nembedded = true")
        .replace(
            &format!("{}/", env.dir.path().to_string_lossy().replace('\\', "/")),
            "",
        );
    // Use the ordinary relative database names and update the directory as the SDK does.
    let prepare = |root: &std::path::Path| {
        let dir = root.join("broker");
        let config = dir.join("broker.toml");
        let text = text.replace("personal/broker", &dir.to_string_lossy().replace('\\', "/"));
        std::fs::write(&config, text).unwrap();
        config
    };
    let config = prepare(&old);
    let id = env.org.identity();
    let process = Process::spawn(&config, None, false).await;
    assert_eq!(process.mode, "Serving");
    let mut alice = Client::connect(process.addr, &env.ca, &id).await;
    let bob_id = env.org.identity();
    let mut bob = Client::connect(process.addr, &env.ca, &bob_id).await;
    let (space, _) = space_with(&mut alice, &mut [&mut bob]).await;
    bob.close().await;
    alice.close().await;
    process.stop().await;
    std::fs::rename(&old, &new).unwrap();
    let config = prepare(&new);
    // The broker shut down and closed its WALs. Keep the three databases and its
    // generation from that same instant. Leave its identity and other files in place.
    let yesterday = ["primary.db", "authority.db", "evidence.db", "generation"].map(|name| {
        let path = new.join("broker").join(name);
        let contents = std::fs::read(&path).unwrap();
        (path, contents)
    });
    let process = Process::spawn(&config, None, false).await;
    assert_eq!(process.mode, "Serving");
    let mut alice = Client::connect(process.addr, &env.ca, &id).await;
    send_text(&mut alice, space, 1, b"after the backup").await;
    alice.close().await;
    process.stop().await;
    let process = Process::spawn(&config, None, false).await;
    assert_eq!(process.mode, "Serving");
    process.stop().await;
    // Prevent new writes beside the installation on the first restart.
    // Its readable observations must still expose the missing commit.
    #[cfg(unix)]
    let sibling = {
        use std::os::unix::fs::PermissionsExt;
        let path = std::fs::read_dir(env.dir.path())
            .unwrap()
            .flatten()
            .find(|entry| {
                entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with(".ratatoskr-progress-")
            })
            .unwrap()
            .path();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o500)).unwrap();
        path
    };
    for (path, contents) in yesterday {
        std::fs::write(path, contents).unwrap();
    }
    for _ in 0..2 {
        let process = Process::spawn(&config, None, false).await;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&sibling, std::fs::Permissions::from_mode(0o700)).unwrap();
            assert!(
                new.join(sibling.file_name().unwrap())
                    .join("primary")
                    .is_file()
            );
        }
        assert_eq!(process.mode, "EvidenceGap");
        let mut alice = Client::connect(process.addr, &env.ca, &id).await;
        let revoke = RevokeSubmit {
            id: RevocationId::from_bytes(random16()),
            target: RevocationTarget::Principal(id.principal),
            compromised_since: None,
            requested_at: now(),
        };
        assert_eq!(
            refused(&alice.call(&revoke).await),
            Outcome::OutcomeUnknown {
                reason: Some(UnknownReason::EvidenceGap)
            }
        );
        alice.close().await;
        process.stop().await;
    }
}

/// §5.1, §19. Measure the incremental cost on an ordinary send. Both brokers run in
/// embedded mode, with the same clients and workload. Only observation differs.
/// Report timings, never gate correctness on the speed of the test machine.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "manual latency measurement"]
async fn measure_personal_broker_delivery_latency() {
    use rtk_store::{SqliteJournalStore, SqlitePrimaryStore};
    use std::time::Instant;

    let env = Env::new(Backend::Sqlite).await.unwrap();
    let sender = env.org.identity();
    let receiver = env.org.identity();
    let mut samples = [Vec::<u128>::new(), Vec::new()];
    for round in 0_usize..6 {
        for index in [round % 2, 1 - round % 2] {
            let label = format!("round-{round}-{index}");
            let dir = env.path(&label);
            broker_directory(&dir);
            let primary = dir.join("primary.db");
            let journal = |name: &str| {
                let path = dir.join(name);
                if index == 0 {
                    SqliteJournalStore::open(path).unwrap()
                } else {
                    SqliteJournalStore::open_observed(&path, &path.with_extension("record"))
                        .unwrap()
                        .0
                }
            };
            let primary = if index == 0 {
                SqlitePrimaryStore::open(primary).unwrap()
            } else {
                SqlitePrimaryStore::open_observed(&primary, &dir.join("primary.record"))
                    .unwrap()
                    .0
            };
            let broker = env
                .run(
                    primary,
                    journal("authority.db"),
                    journal("evidence.db"),
                    Start {
                        embedded: true,
                        ..Start::default()
                    },
                    false,
                    env.seed,
                    &label,
                    None,
                )
                .await
                .unwrap();
            let mut alice = Client::connect(broker.addr, &env.ca, &sender).await;
            let mut bob = Client::connect(broker.addr, &env.ca, &receiver).await;
            let (space, joined) = space_with(&mut alice, &mut [&mut bob]).await;
            let mut batch = Vec::new();
            for n in 1..=20 {
                let body = format!("ordinary message {n}");
                let start = Instant::now();
                let accepted = send_text(&mut alice, space, 1, body.as_bytes()).await;
                let elapsed = start.elapsed().as_micros();
                assert_eq!(accepted.annotation.statement.seq, Seq(joined + n));
                let got = items(&mut bob, 1, WAIT).await;
                assert_seqs(&got, &broker.key, &[joined + n]);
                assert_eq!(got[0].body(), Some(body.into_bytes()));
                if n > 4 {
                    batch.push(elapsed);
                }
            }
            batch.sort_unstable();
            eprintln!(
                "ordinary send round={round} observed={} microseconds={batch:?}",
                index == 1
            );
            samples[index].extend(batch);
            alice.close().await;
            bob.close().await;
            broker.stop().await;
        }
    }
    for (index, mut times) in samples.into_iter().enumerate() {
        times.sort_unstable();
        assert_eq!(times.len(), 96);
        eprintln!(
            "ordinary send observed={} n=96 median_us={} p95_us={}",
            index == 1,
            times[47].midpoint(times[48]),
            times[91]
        );
    }
}

/// A personal installation as the daemon lays it out, with its databases inside `root`/broker.
#[cfg(target_os = "linux")]
fn personal(env: &Env, root: &std::path::Path) -> std::path::PathBuf {
    let config = write_config(env, &root.join("broker"), "");
    let text = std::fs::read_to_string(&config)
        .unwrap()
        .replace("[state]", "[state]\nembedded = true")
        .replace(
            &format!("path = \"{}/", env.dir.path().to_string_lossy()),
            "path = \"",
        );
    std::fs::write(&config, text).unwrap();
    config
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_personal_backup_cannot_displace_or_race_its_original() {
    use rtk_broker::{BrokerConfig, launch};
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let original = env.path("personal");
    let copy = env.path("copy");
    let config = personal(&env, &original);
    Process::spawn(&config, None, false).await.stop().await;
    assert!(
        std::process::Command::new("cp")
            .arg("-a")
            .args([&original, &copy])
            .status()
            .unwrap()
            .success()
    );
    let other = copy.join("broker/broker.toml");
    let text = std::fs::read_to_string(&other)
        .unwrap()
        .replace(&*original.to_string_lossy(), &copy.to_string_lossy());
    std::fs::write(&other, text).unwrap();
    let a = BrokerConfig::load(&config).unwrap();
    let b = BrokerConfig::load(&other).unwrap();
    let refusal = launch(&b, false).await.err().unwrap().to_string();
    assert!(
        refusal.contains("original still present") && refusal.contains("--restored"),
        "{refusal}"
    );
    for _ in 0..2 {
        let first = Process::spawn(&config, None, false).await;
        assert_eq!(first.mode, "Serving");
        let refusal = launch(&b, true).await.err().unwrap().to_string();
        assert!(
            refusal.contains("already runs") && refusal.contains("--restored"),
            "{refusal}"
        );
        first.stop().await;
    }
    // Both launches request a replacement, so only the identity lock can exclude one.
    let (one, two) = tokio::join!(launch(&a, true), launch(&b, true));
    assert_ne!(one.is_ok(), two.is_ok());
    one.or(two).unwrap().shutdown().await;
    let replacement = Process::spawn(&other, None, true).await;
    replacement.stop().await;
    Process::spawn(&other, None, false).await.stop().await;
    assert!(launch(&a, false).await.is_err());
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_personal_counter_can_survive_a_home_restore_and_warns_if_missing() {
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let home = env.path("home");
    let config = personal(&env, &home.join("server"));
    let counters = env.path("separate");
    let text = std::fs::read_to_string(&config).unwrap().replace(
        "[state]",
        &format!("[state]\nprogress_dir = {:?}", counters),
    );
    std::fs::write(&config, text).unwrap();
    let logs = env.path("broker-logs");
    let run = || {
        std::process::Command::new(env!("CARGO_BIN_EXE_rtk-broker"))
            .env("RTK_LOG_DIRECTORY", &logs)
            .arg("--parent-stdin")
            .arg(&config)
            .output()
            .unwrap()
    };
    std::fs::write(&counters, b"not a directory").unwrap();
    let blocked = run();
    let why = String::from_utf8_lossy(&blocked.stderr);
    assert!(
        !blocked.status.success()
            && why.contains(&*counters.to_string_lossy())
            && why.contains("progress"),
        "{why}"
    );
    std::fs::remove_file(&counters).unwrap();
    std::fs::create_dir(&counters).unwrap();
    let first = run();
    assert!(first.status.success(), "{first:?}");
    let record = std::fs::read_dir(&counters)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    assert!(record.join("primary").exists());
    let backup = env.path("home-backup");
    assert!(
        std::process::Command::new("cp")
            .arg("-a")
            .args([&home, &backup])
            .status()
            .unwrap()
            .success()
    );
    let broker = Process::spawn(&config, None, false).await;
    let mut alice = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let mut bob = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    space_with(&mut alice, &mut [&mut bob]).await;
    alice.close().await;
    bob.close().await;
    broker.stop().await;
    std::fs::remove_dir_all(&home).unwrap();
    std::fs::rename(backup, &home).unwrap();
    let broker = Process::spawn(&config, None, false).await;
    assert_eq!(broker.mode, "EvidenceGap");
    broker.stop().await;
    std::fs::remove_dir_all(record).unwrap();
    let again = run();
    assert!(
        again.status.success()
            && rtk_crypto::log::read(rtk_crypto::log::PRIVATE, &logs, Default::default())
                .unwrap()
                .iter()
                .any(
                    |row| row["file"] == "crates/rtk-broker/src/place.rs" && row["level"] == "warn"
                ),
        "{again:?}"
    );
}

#[cfg(target_os = "linux")]
#[path = "support/personal.rs"]
mod personal_starts;

/// PRD §22.2: the record of a deployment describes the server it runs on as it runs now, and holds
/// no credential.
#[tokio::test]
async fn a_deployment_describes_the_postgresql_server_it_runs_on() {
    let Some(env) = Env::new(Backend::Postgres).await else {
        return;
    };
    let config = write_config(&env, &env.path("broker"), "");
    let config = rtk_broker::BrokerConfig::load(&config).unwrap();
    let admin = env.pg.as_ref().unwrap().cluster.connect("postgres").await;
    admin
        .batch_execute("ALTER SYSTEM SET archive_command = 'copy --password=marker'")
        .await
        .unwrap();
    for limit in ["7MB", "9MB"] {
        admin
            .batch_execute(&format!("ALTER SYSTEM SET work_mem = '{limit}'"))
            .await
            .unwrap();
        admin
            .batch_execute("SELECT pg_reload_conf()")
            .await
            .unwrap();
        let kib = limit.trim_end_matches("MB").parse::<u32>().unwrap() * 1024;
        // The server takes a new configuration when it gets to it.
        let servers = tokio::time::timeout(WAIT, async {
            loop {
                let servers = config.describe_postgres().await.unwrap();
                if servers
                    .iter()
                    .all(|found| found.server.settings["work_mem"] == kib.to_string())
                {
                    break servers;
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("the record follows the server's settings");
        let uses = servers
            .iter()
            .flat_map(|found| found.used_for.clone())
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(
            uses,
            ["journal.authority", "journal.evidence", "store"].into()
        );
        let said: String = admin
            .query_one("SELECT current_setting('server_version')", &[])
            .await
            .unwrap()
            .get(0);
        assert!(servers.iter().all(|found| found.server.version == said));
        assert!(!format!("{servers:?}").contains("marker"));
    }
}

#[test]
fn one_request_can_prove_its_attempts_across_signed_work_pages() {
    use rtk_broker::succession::fresh::{OriginalAttempt, Work, WorkProgress};
    use rtk_types::{AttemptId, DeviceId, EffectId, RequestId, SpaceId};
    let request = RequestId::from_bytes(random16());
    let effect = EffectId::from_bytes([4; 32]);
    let attempts: Vec<_> = (0..257_u128)
        .map(|id| OriginalAttempt {
            request,
            effect,
            attempt: AttemptId::from_bytes(id.to_be_bytes()),
            class: EffectClass::E2,
            executor: DeviceId::from_bytes([3; 16]),
            claim_generation: Generation(2),
            digest: [9; 32],
            epoch: 0,
            recorded: None,
            resolution: None,
        })
        .collect();
    let required: Vec<_> = attempts.iter().map(|a| a.attempt).collect();
    let work = Work {
        unrecorded: false,
        home: None,
        page: None,
        part: None,
        appointment: [1; 32],
        head: rtk_proto::JournalHead::genesis(Scope::Space(SpaceId::from_bytes(random16()))),
        attempts,
        changes: Default::default(),
    };
    let pages = work.pages();
    assert_eq!(pages.len(), 3);
    let mut progress = WorkProgress::default();
    assert!(
        !progress
            .include(&pages[0], request, effect, &required)
            .unwrap()
    );
    assert!(
        progress
            .include(&pages[2], request, effect, &required)
            .is_err()
    );
    assert!(
        !progress
            .include(&pages[1], request, effect, &required)
            .unwrap()
    );
    let mut resumed: WorkProgress =
        rtk_codec::from_slice(&rtk_codec::to_vec(&progress).unwrap()).unwrap();
    assert!(
        resumed
            .include(&pages[2], request, effect, &required)
            .unwrap()
    );
    assert!(
        resumed
            .include(&pages[2], request, effect, &required)
            .unwrap()
    );
    assert!(
        resumed
            .include(
                &pages[2],
                request,
                effect,
                &[AttemptId::from_bytes([9; 16])]
            )
            .is_err()
    );
}

#[test]
fn an_overfull_recovery_index_reports_the_limit_and_keeps_the_journals() {
    use rtk_broker::succession::check_capacity;
    use rtk_types::HasOutcome;
    check_capacity("execution attempts", 65_536, 65_536).unwrap();
    let error = check_capacity("execution attempts", 65_537, 65_536).unwrap_err();
    assert_eq!(error.outcome(), Outcome::Overloaded);
    assert!(error.to_string().contains("65536 execution attempts"));
    assert!(error.to_string().contains("Do not trim"));
}
