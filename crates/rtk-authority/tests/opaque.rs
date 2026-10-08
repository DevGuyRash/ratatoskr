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
        let passphrase = Passphrase::generate(&mut f.rng, 96).unwrap();
        let (registration, request) =
            OpaqueClientRegistration::start(&mut f.rng, &passphrase).unwrap();
        let response = authority
            .backup_registration(
                Signed::sign(
                    BackupRegistration {
                        principal,
                        device,
                        request,
                        expiry: f
                            .clock
                            .now()
                            .saturating_add(DurationMs::from_millis(60_000)),
                    },
                    &device_key,
                )
                .unwrap(),
            )
            .await
            .unwrap();
        let (upload, export_key) = registration
            .finish(&mut f.rng, &passphrase, &response)
            .unwrap();
        let encrypted_backup = vec![77; 1024];
        let authorization = Signed::sign(
            BackupUpload {
                principal,
                device,
                record_digest: sha256(&upload),
                backup_digest: sha256(&encrypted_backup),
                nonce: [1; 16],
                expiry: f
                    .clock
                    .now()
                    .saturating_add(DurationMs::from_millis(60_000)),
            },
            &device_key,
        )
        .unwrap();
        authority
            .store_backup(
                authorization.clone(),
                Zeroizing::new(upload.clone()),
                encrypted_backup.clone(),
            )
            .await
            .unwrap();
        assert!(
            authority
                .store_backup(
                    authorization,
                    Zeroizing::new(upload),
                    encrypted_backup.clone()
                )
                .await
                .is_err()
        );
        drop(authority);
        let authority = f.open(p, j).await;
        let before_guesses = authority.journal_head().await.unwrap();
        for n in 80..90 {
            assert!(
                authority
                    .backup_login(
                        PrincipalId::from_bytes([n; 16]),
                        OpaquePurpose::BackupRetrieval,
                        vec![]
                    )
                    .await
                    .is_err()
            );
        }
        assert_eq!(authority.journal_head().await.unwrap(), before_guesses);
        let (client, request) = OpaqueClientLogin::start(&mut f.rng, &passphrase).unwrap();
        let (server, response) = authority
            .backup_login(principal, OpaquePurpose::BackupRetrieval, request)
            .await
            .unwrap();
        let (finalization, client_session, recovered_export) =
            client.finish(&passphrase, &response).unwrap();
        let result = authority
            .finish_backup_login(server, Zeroizing::new(finalization))
            .await
            .unwrap();
        assert_eq!(result.encrypted_backup, Some(encrypted_backup));
        assert_eq!(result.label, OPAQUE_HOST_PATH);
        assert_eq!(result.session_key, client_session);
        assert_eq!(export_key, recovered_export);
        let wrong = Passphrase::generate(&mut f.rng, 96).unwrap();
        let (client, request) = OpaqueClientLogin::start(&mut f.rng, &wrong).unwrap();
        let (_, response) = authority
            .backup_login(principal, OpaquePurpose::BackupRetrieval, request)
            .await
            .unwrap();
        assert!(client.finish(&wrong, &response).is_err());
        let (client, request) = OpaqueClientLogin::start(&mut f.rng, &passphrase).unwrap();
        let (server, response) = authority
            .backup_login(principal, OpaquePurpose::GatewaySession, request)
            .await
            .unwrap();
        let (finalization, _, _) = client.finish(&passphrase, &response).unwrap();
        f.clock.advance(DurationMs::from_millis(300_000));
        assert!(
            authority
                .finish_backup_login(server, Zeroizing::new(finalization))
                .await
                .is_err()
        );
        let (client, request) = OpaqueClientLogin::start(&mut f.rng, &passphrase).unwrap();
        let (server, response) = authority
            .backup_login(principal, OpaquePurpose::BackupRetrieval, request)
            .await
            .unwrap();
        let (finalization, _, _) = client.finish(&passphrase, &response).unwrap();
        let revoke = f.command(Revoke {
            id: RevocationId::from_bytes([4; 16]),
            target: RevocationTarget::Principal(principal),
            compromised_since: None,
        });
        authority.revoke(revoke).await.unwrap();
        assert!(
            authority
                .finish_backup_login(server, Zeroizing::new(finalization))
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
