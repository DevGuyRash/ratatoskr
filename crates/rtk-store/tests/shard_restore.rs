#[path = "../../rtk-proto/tests/common/mod.rs"]
mod fixtures;
use rtk_store::*;
use rtk_types::{Generation, HasOutcome, Outcome, SpaceId, Timestamp};

#[tokio::test]
async fn restore_covers_completed_and_interrupted_relocation_targets() {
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
        let journal = SqliteJournalStore::in_memory().unwrap();
        let gaps = router
            .mark_evidence_gaps(&journal, space, since, None)
            .await
            .unwrap();
        assert_eq!(gaps.len(), 1);
        assert_eq!(gaps[0].request_id, record.request_id);
        source.move_space_to(&target, space, lease).await.unwrap();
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
