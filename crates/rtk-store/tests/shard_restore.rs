#[path = "../../rtk-proto/tests/common/mod.rs"]
mod fixtures;
use rtk_store::*;
use rtk_types::{Generation, HasOutcome, Outcome, SpaceId, Timestamp};

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[tokio::test]
async fn a_later_move_copies_the_source_gate_without_router_traversal() {
    let _serial = SERIAL.lock().await;
    let full = RestoreDecision::FailClosed {
        failures: vec![(JournalKind::Authority, RestoreFailure::HashChainGap)],
        evidence_gaps: vec![],
    };
    // Only the execution evidence is in doubt, so messages flow (§19 step 4).
    let local = RestoreDecision::FailClosed {
        failures: vec![(JournalKind::Evidence, RestoreFailure::LocalOnly)],
        evidence_gaps: vec![],
    };
    for (source_gate, destination_gate, ordinary_allowed) in [
        (&full, &RestoreDecision::Serve, false),
        (&full, &local, false),
        (&local, &full, false),
        (&local, &RestoreDecision::Serve, true),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let source = SqlitePrimaryStore::open(dir.path().join("source.db")).unwrap();
        let destination_path = dir.path().join("destination.db");
        let destination = SqlitePrimaryStore::open(&destination_path).unwrap();
        let space = SpaceId::from_bytes([55; 16]);
        let lease = SequencerLease::new(Generation(1), rtk_proto::BrokerId::from_bytes([55; 32]));
        source
            .advance_generation(space, lease.generation, lease.holder)
            .await
            .unwrap();
        let mut tx = source.sequenced(space, lease).await.unwrap();
        tx.append_ciphertext(DedupKey([55; 32]), b"before restore".to_vec())
            .await
            .unwrap();
        tx.commit().await.unwrap();
        source.set_restore_decision(source_gate).await.unwrap();
        destination
            .set_restore_decision(destination_gate)
            .await
            .unwrap();

        source
            .move_space_to(&destination, space, lease)
            .await
            .unwrap();
        drop(destination);
        let destination = SqlitePrimaryStore::open(&destination_path).unwrap();
        assert_eq!(destination.restore_refusal().await.unwrap(), full.refusal());
        assert_eq!(
            destination
                .read_space_from(space, rtk_types::Seq(0), 10)
                .await
                .unwrap()[0]
                .ciphertext,
            b"before restore"
        );
        let admission = destination.sequenced(space, lease).await;
        if ordinary_allowed {
            admission.unwrap().commit().await.unwrap();
        } else {
            assert_eq!(
                admission.err().unwrap().outcome(),
                Outcome::JournalUnavailable,
                "a full source gate must upgrade a LocalOnly destination; a local source must not weaken a full destination"
            );
        }
        assert_eq!(
            destination
                .begin_apply(JournalKind::Authority, Scope::Space(space), Some(lease))
                .await
                .err()
                .unwrap()
                .outcome()
                .to_string(),
            "outcome-unknown: evidence-gap"
        );
    }
}

#[tokio::test]
async fn restore_covers_completed_and_interrupted_relocation_targets() {
    let _serial = SERIAL.lock().await;
    for interruption in [
        Some("sqlite.move_after_copy"),
        Some("sqlite.move_after_retire"),
        None,
    ] {
        let dir = tempfile::tempdir().unwrap();
        let source_path = dir.path().join("source.db");
        let target_path = dir.path().join("target.db");
        let source = SqlitePrimaryStore::open(&source_path).unwrap();
        let target = SqlitePrimaryStore::open(&target_path).unwrap();
        let space = SpaceId::from_bytes([1; 16]);
        let lease = SequencerLease::new(Generation(1), rtk_proto::BrokerId::from_bytes([1; 32]));
        source
            .advance_generation(space, lease.generation, lease.holder)
            .await
            .unwrap();
        let record = fixtures::attempt_record();
        let mut tx = source.sequenced(space, lease).await.unwrap();
        tx.put_claim(SeqClaim {
            request: record.request_id,
            generation: record.claim_generation,
            executor: record.executor,
            executor_key: fixtures::keys().device.verifying_key(),
            effect_class: rtk_types::EffectClass::E3,
            claimable_at: record.time,
            closed_at: None,
        })
        .await
        .unwrap();
        tx.commit().await.unwrap();
        if let Some(point) = interruption {
            rtk_env::failpoints::set(point, rtk_env::failpoints::Action::Error);
        }
        let result = source.move_space_to(&target, space, lease).await;
        if let Some(point) = interruption {
            rtk_env::failpoints::remove(point);
            assert!(result.is_err());
        } else {
            result.unwrap();
        }
        // Reopen with only the configured source; no cached route to the destination.
        drop(source);
        drop(target);
        let source = SqlitePrimaryStore::open(&source_path).unwrap();
        let router = SqliteShardRouter::new(vec![source.clone()]).unwrap();
        let since = Timestamp::from_millis(0);
        let claims = router.claims_since(since).await.unwrap();
        assert_eq!(claims.len(), 1, "{interruption:?}");
        assert_eq!(claims[0].1.request, record.request_id);
        let decision = RestoreDecision::FailClosed {
            failures: vec![(JournalKind::Evidence, RestoreFailure::HashChainGap)],
            evidence_gaps: vec![],
        };
        router.set_restore_decision(&decision).await.unwrap();
        let target = SqlitePrimaryStore::open(&target_path).unwrap();
        assert_eq!(target.restore_refusal().await.unwrap(), decision.refusal());
        let gaps = router.mark_evidence_gaps(space, since).await.unwrap();
        assert_eq!(gaps.len(), 1);
        assert_eq!(gaps[0].request_id, record.request_id);
        source.move_space_to(&target, space, lease).await.unwrap();
        // A second start must observe completion on the first shard even after
        // the claim moved outside the initial layout.
        let key = DedupKey([42; 32]);
        let mut root = router
            .begin_apply(JournalKind::Evidence, Scope::Deployment, None)
            .await
            .unwrap();
        root.put(key, vec![9]).await.unwrap();
        root.commit().await.unwrap();
        let (mut marking, finished) = router.begin_gap_mark(space, key).await.unwrap();
        assert_eq!(finished, Some(vec![9]));
        assert_eq!(
            marking.claims().await.unwrap()[0].request,
            record.request_id
        );
        marking.commit().await.unwrap();
        let routed = router.route(space).await.unwrap();
        assert_eq!(
            routed
                .sequenced(space, lease)
                .await
                .err()
                .unwrap()
                .outcome(),
            Outcome::JournalUnavailable
        );
        assert!(
            routed
                .state(
                    JournalKind::Evidence,
                    Scope::Space(space),
                    evidence_gap_id(record.request_id)
                )
                .await
                .unwrap()
                .is_some()
        );
        router
            .set_restore_decision(&RestoreDecision::Serve)
            .await
            .unwrap();
        routed
            .sequenced(space, lease)
            .await
            .unwrap()
            .commit()
            .await
            .unwrap();
        // Follow a second relocation too, including a restore written before route().
        let last = SqlitePrimaryStore::open(dir.path().join("last.db")).unwrap();
        target.move_space_to(&last, space, lease).await.unwrap();
        router.set_restore_decision(&decision).await.unwrap();
        assert_eq!(last.restore_refusal().await.unwrap(), decision.refusal());
        assert_eq!(router.claims_since(since).await.unwrap().len(), 1);
    }
}
