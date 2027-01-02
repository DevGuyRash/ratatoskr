use rtk_authority::{OpaquePurpose, require_opaque};
use rtk_types::{HasOutcome, Outcome};

#[test]
fn opaque_never_authorizes_broker_or_link_access() {
    for purpose in [OpaquePurpose::BrokerAuthentication, OpaquePurpose::LinkRead] {
        assert_eq!(
            require_opaque(purpose).unwrap_err().outcome(),
            Outcome::PolicyDenied
        );
    }
    if cfg!(feature = "opaque") {
        require_opaque(OpaquePurpose::BackupRetrieval).unwrap();
    } else {
        assert_eq!(
            require_opaque(OpaquePurpose::BackupRetrieval)
                .unwrap_err()
                .outcome(),
            Outcome::CapabilityAbsent
        );
    }
}

#[cfg(feature = "opaque")]
mod support;
#[cfg(feature = "opaque")]
mod enabled {
    use super::support::Fixture;
    use super::*;
    use rtk_authority::*;
    use rtk_crypto::*;
    use rtk_env::Clock;
    use rtk_proto::*;
    use rtk_store::{JournalApplier, JournalStore, SqliteJournalStore, SqlitePrimaryStore};
    use rtk_types::*;
    use std::sync::Arc;
    use zeroize::Zeroizing;

    async fn round_trip<P: JournalApplier, J: JournalStore>(p: Arc<P>, j: Arc<J>) {
        let mut f = Fixture::new();
        let authority = f.open(p.clone(), j.clone()).await;
        let (human, device_key) = f.enroll(&authority, 2, PrincipalKind::Human).await;
        let principal = human.credential.statement.principal_id;
        let device = human.certificate.statement.device;
        let mut records = Vec::new();
        // Web authentication succeeds before this principal has any backup at all.
        for (index, purpose) in [
            OpaquePurpose::GatewaySession,
            OpaquePurpose::BridgeSession,
            OpaquePurpose::BackupRetrieval,
        ]
        .into_iter()
        .enumerate()
        {
            let passphrase = Passphrase::generate(&mut f.rng, 96).unwrap();
            let (registration, request) =
                OpaqueClientRegistration::start(&mut f.rng, &passphrase).unwrap();
            let response = authority
                .opaque_registration(
                    Signed::sign(
                        OpaqueRegistration {
                            principal,
                            device,
                            purpose,
                            request,
                            expiry: f
                                .clock
                                .now()
                                .saturating_add(DurationMs::from_millis(60_000)),
                        },
                        &device_key,
                    )
                    .unwrap(),
                    &mut f.rng,
                )
                .await
                .unwrap();
            let (upload, export) = registration
                .finish(&mut f.rng, &passphrase, &response)
                .unwrap();
            let backup = (purpose == OpaquePurpose::BackupRetrieval).then(|| vec![77; 1024]);
            let authorization = Signed::sign(
                OpaqueRegistrationUpload {
                    previous: 0,
                    principal,
                    device,
                    purpose,
                    record_digest: sha256(&upload),
                    backup_digest: backup.as_ref().map(|bytes| sha256(bytes)),
                    nonce: [index as u8; 16],
                    expiry: f
                        .clock
                        .now()
                        .saturating_add(DurationMs::from_millis(60_000)),
                },
                &device_key,
            )
            .unwrap();
            authority
                .store_opaque_record(
                    authorization.clone(),
                    Zeroizing::new(upload.clone()),
                    backup.clone(),
                )
                .await
                .unwrap();
            assert!(
                authority
                    .store_opaque_record(authorization, Zeroizing::new(upload), backup.clone())
                    .await
                    .is_err()
            );
            let (client, request) = OpaqueClientLogin::start(&mut f.rng, &passphrase).unwrap();
            let (server, response) = authority
                .opaque_login(
                    crate::support::requester(principal),
                    principal,
                    purpose,
                    request,
                    &mut f.rng,
                )
                .await
                .unwrap();
            let (finalization, session, _) = client.finish(&passphrase, &response).unwrap();
            let access = authority
                .finish_opaque_login(server, Zeroizing::new(finalization))
                .await
                .unwrap();
            assert_eq!(access.encrypted_backup, backup);
            assert_eq!(access.session_key, session);
            assert_eq!(access.purpose, purpose);
            records.push((purpose, passphrase, export, backup));
        }
        drop(authority);
        // Keep a separate pre-deletion journal, but no separate copy of the keys.
        let snapshot = Arc::new(SqliteJournalStore::in_memory().unwrap());
        let scope = Scope::Org(f.config.statement.org);
        let lease = rtk_store::SequencerLease::new(Generation(1), BrokerId::from_bytes([4; 32]));
        snapshot
            .advance_generation(scope, lease.generation, lease.holder)
            .await
            .unwrap();
        for entry in j.read_from(scope, 1, 128).await.unwrap() {
            snapshot
                .append_cas(
                    scope,
                    entry.position(),
                    lease,
                    entry.prev_hash(),
                    entry.dedup_key(),
                    entry.body().to_vec(),
                )
                .await
                .unwrap();
        }
        let authority = f.open(p, j).await;
        let before_guesses = authority.journal_head().await.unwrap();
        for n in 80..90 {
            assert!(
                authority
                    .opaque_login(
                        crate::support::requester(PrincipalId::from_bytes([n; 16])),
                        PrincipalId::from_bytes([n; 16]),
                        OpaquePurpose::BackupRetrieval,
                        vec![],
                        &mut f.rng
                    )
                    .await
                    .is_err()
            );
        }
        assert_eq!(authority.journal_head().await.unwrap(), before_guesses);
        // Account existence and purpose must not change the rate-limit bucket shape.
        // Exhaust one unknown principal, then compare a fresh unknown and a registered ID.
        let passphrase = &records[0].1;
        for n in 0..6 {
            let (_, request) = OpaqueClientLogin::start(&mut f.rng, passphrase).unwrap();
            let result = authority
                .opaque_login(
                    crate::support::requester(PrincipalId::from_bytes([150; 16])),
                    PrincipalId::from_bytes([150; 16]),
                    OpaquePurpose::GatewaySession,
                    request,
                    &mut f.rng,
                )
                .await;
            if n < 5 {
                assert!(result.is_ok());
            } else {
                assert_eq!(result.err().unwrap().outcome(), Outcome::Overloaded);
            }
        }
        for candidate in [PrincipalId::from_bytes([151; 16]), principal] {
            for n in 0..6 {
                let (_, request) = OpaqueClientLogin::start(&mut f.rng, passphrase).unwrap();
                let result = authority
                    .opaque_login(
                        crate::support::requester(candidate),
                        candidate,
                        OpaquePurpose::GatewaySession,
                        request,
                        &mut f.rng,
                    )
                    .await;
                if n < 5 {
                    assert!(result.is_ok());
                } else {
                    assert_eq!(result.err().unwrap().outcome(), Outcome::Overloaded);
                }
            }
            let (_, request) = OpaqueClientLogin::start(&mut f.rng, passphrase).unwrap();
            assert!(
                authority
                    .opaque_login(
                        crate::support::requester(candidate),
                        candidate,
                        OpaquePurpose::BridgeSession,
                        request,
                        &mut f.rng
                    )
                    .await
                    .is_ok()
            );
        }
        assert_eq!(authority.journal_head().await.unwrap(), before_guesses);
        f.clock.advance(DurationMs::from_millis(60_000));
        for (purpose, passphrase, export, backup) in &records {
            let (client, request) = OpaqueClientLogin::start(&mut f.rng, passphrase).unwrap();
            let (server, response) = authority
                .opaque_login(
                    crate::support::requester(principal),
                    principal,
                    *purpose,
                    request,
                    &mut f.rng,
                )
                .await
                .unwrap();
            let (finalization, session, recovered_export) =
                client.finish(passphrase, &response).unwrap();
            let access = authority
                .finish_opaque_login(server, Zeroizing::new(finalization))
                .await
                .unwrap();
            assert_eq!(access.encrypted_backup, *backup);
            assert_eq!(access.session_key, session);
            assert_eq!(access.label, OPAQUE_HOST_PATH);
            assert_eq!(&recovered_export, export);
        }
        // A gateway passphrase cannot retrieve a backup registered with another passphrase.
        let (client, request) = OpaqueClientLogin::start(&mut f.rng, &records[0].1).unwrap();
        let (_, response) = authority
            .opaque_login(
                crate::support::requester(principal),
                principal,
                OpaquePurpose::BackupRetrieval,
                request,
                &mut f.rng,
            )
            .await
            .unwrap();
        assert!(client.finish(&records[0].1, &response).is_err());
        let (client, request) = OpaqueClientLogin::start(&mut f.rng, &records[0].1).unwrap();
        let (server, response) = authority
            .opaque_login(
                crate::support::requester(principal),
                principal,
                records[0].0,
                request,
                &mut f.rng,
            )
            .await
            .unwrap();
        let (finalization, _, _) = client.finish(&records[0].1, &response).unwrap();
        f.clock.advance(DurationMs::from_millis(300_000));
        assert!(
            authority
                .finish_opaque_login(server, Zeroizing::new(finalization))
                .await
                .is_err()
        );
        let (client, request) = OpaqueClientLogin::start(&mut f.rng, &records[2].1).unwrap();
        let (server, response) = authority
            .opaque_login(
                crate::support::requester(principal),
                principal,
                OpaquePurpose::BackupRetrieval,
                request,
                &mut f.rng,
            )
            .await
            .unwrap();
        let (finalization, _, _) = client.finish(&records[2].1, &response).unwrap();
        authority
            .revoke(f.command(Revoke {
                id: RevocationId::from_bytes([4; 16]),
                target: RevocationTarget::Principal(principal),
                compromised_since: None,
            }))
            .await
            .unwrap();
        assert!(
            authority
                .finish_opaque_login(server, Zeroizing::new(finalization))
                .await
                .is_err()
        );
        drop(authority);

        // On this independent timeline the device is still admitted. Prove
        // the copy works before removal and cannot authenticate afterwards.
        let old_primary = Arc::new(SqlitePrimaryStore::in_memory().unwrap());
        let old = f.open(old_primary.clone(), snapshot.clone()).await;
        let purpose = OpaquePurpose::BackupRetrieval;
        let (client, request) = OpaqueClientLogin::start(&mut f.rng, &records[2].1).unwrap();
        let (pending, response) = old
            .opaque_login(
                crate::support::requester(principal),
                principal,
                purpose,
                request,
                &mut f.rng,
            )
            .await
            .unwrap();
        let (proof, _, _) = client.finish(&records[2].1, &response).unwrap();
        let expiry = f.clock.now().saturating_add(DurationMs::from_mins(1));
        let control = |remove| {
            Signed::sign(
                BackupControl {
                    principal,
                    device,
                    expiry,
                    remove,
                    read: false,
                },
                &device_key,
            )
            .unwrap()
        };
        let status = old.control_backup(control(None)).await.unwrap();
        assert!(status.present);
        assert_eq!(
            old.control_backup(control(Some(0)))
                .await
                .unwrap_err()
                .outcome(),
            Outcome::CasConflict
        );
        let before = old.journal_head().await.unwrap();
        let removed = old
            .control_backup(control(Some(status.generation)))
            .await
            .unwrap();
        assert!(!removed.present);
        assert!(
            old.finish_opaque_login(pending, Zeroizing::new(proof))
                .await
                .is_err()
        );
        drop(old);
        let reopened = f.open(old_primary, snapshot.clone()).await;
        assert_eq!(
            reopened.control_backup(control(None)).await.unwrap(),
            removed
        );
        drop(reopened);
        let prior = Arc::new(SqliteJournalStore::in_memory().unwrap());
        prior
            .advance_generation(scope, lease.generation, lease.holder)
            .await
            .unwrap();
        for entry in snapshot
            .read_from(scope, 1, before.position as usize)
            .await
            .unwrap()
        {
            prior
                .append_cas(
                    scope,
                    entry.position(),
                    lease,
                    entry.prev_hash(),
                    entry.dedup_key(),
                    entry.body().to_vec(),
                )
                .await
                .unwrap();
        }
        let replayed = f
            .open(Arc::new(SqlitePrimaryStore::in_memory().unwrap()), prior)
            .await;
        assert_eq!(replayed.journal_head().await.unwrap(), before);
        let (_, request) = OpaqueClientLogin::start(&mut f.rng, &records[2].1).unwrap();
        assert!(
            replayed
                .opaque_login(
                    crate::support::requester(principal),
                    principal,
                    purpose,
                    request,
                    &mut f.rng
                )
                .await
                .is_err()
        );
    }
    #[tokio::test]
    async fn sqlite_encrypted_backup_retrieval_and_denials() {
        round_trip(
            Arc::new(SqlitePrimaryStore::in_memory().unwrap()),
            Arc::new(SqliteJournalStore::in_memory().unwrap()),
        )
        .await;
    }
    #[tokio::test]
    async fn postgres_encrypted_backup_retrieval_and_denials() {
        let mut pg = rtk_testkit::PgCluster::start().await.unwrap();
        let db = pg.create_database().await;
        let tls = support::pg_tls::TlsPools::configure(&mut pg).await;
        let p = Arc::new(
            rtk_store_pg::PostgresPrimaryStore::from_pool(tls.pool(pg.config(&db), 4))
                .await
                .unwrap(),
        );
        let j = Arc::new(
            rtk_store_pg::PostgresJournalStore::from_pool(tls.pool(pg.config(&db), 4), p.as_ref())
                .await
                .unwrap(),
        );
        round_trip(p, j).await;
    }
}
