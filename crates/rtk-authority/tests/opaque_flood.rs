#![cfg(feature = "opaque")]
mod support;
use rtk_authority::*;
use rtk_crypto::*;
use rtk_env::Clock;
use rtk_proto::*;
use rtk_store::{SqliteJournalStore, SqlitePrimaryStore};
use rtk_types::*;
use std::sync::Arc;
use support::Fixture;

#[tokio::test]
async fn requester_rotation_cannot_bypass_account_limits_or_starve_other_logins() {
    use zeroize::Zeroizing;
    let mut f = Fixture::new();
    let a = f
        .open(
            Arc::new(SqlitePrimaryStore::in_memory().unwrap()),
            Arc::new(SqliteJournalStore::in_memory().unwrap()),
        )
        .await;
    let (human, device_key) = f.enroll(&a, 2, PrincipalKind::Human).await;
    let principal = human.credential.statement.principal_id;
    let device = human.certificate.statement.device;
    let purpose = OpaquePurpose::GatewaySession;
    let passphrase = Passphrase::generate(&mut f.rng, 96).unwrap();
    let (registration, request) = OpaqueClientRegistration::start(&mut f.rng, &passphrase).unwrap();
    let expiry = f
        .clock
        .now()
        .saturating_add(DurationMs::from_millis(60_000));
    let response = a
        .opaque_registration(
            Signed::sign(
                OpaqueRegistration {
                    principal,
                    device,
                    purpose,
                    request,
                    expiry,
                },
                &device_key,
            )
            .unwrap(),
            &mut f.rng,
        )
        .await
        .unwrap();
    let (upload, _) = registration
        .finish(&mut f.rng, &passphrase, &response)
        .unwrap();
    a.store_opaque_record(
        Signed::sign(
            OpaqueRegistrationUpload {
                previous: 0,
                principal,
                device,
                purpose,
                record_digest: sha256(&upload),
                backup_digest: None,
                nonce: [1; 16],
                expiry,
            },
            &device_key,
        )
        .unwrap(),
        Zeroizing::new(upload),
        None,
    )
    .await
    .unwrap();
    // The target account has exactly five guesses even after the requester table evicts
    // entries. None of the account counters can be evicted by rotating requester keys.
    let (_, request) = OpaqueClientLogin::start(&mut f.rng, &passphrase).unwrap();
    for n in 0..4200u32 {
        let mut requester = [0; 32];
        requester[..4].copy_from_slice(&n.to_be_bytes());
        let result = a
            .opaque_login(
                RequesterKey::from_bytes(requester),
                principal,
                purpose,
                request.clone(),
                &mut f.rng,
            )
            .await;
        if n < 5 {
            assert!(result.is_ok());
        } else {
            let error = result.err().unwrap();
            assert_eq!(error.outcome(), Outcome::Overloaded);
            assert_eq!(error.retry_after(), Some(DurationMs::from_millis(60_000)));
        }
    }
    // Purposes have independent requester and account capacity, with identical unknown and
    // registered account behavior. A gateway guess cannot spend a backup/bridge allowance.
    for purpose in [OpaquePurpose::BackupRetrieval, OpaquePurpose::BridgeSession] {
        for n in 0..6 {
            let result = a
                .opaque_login(
                    RequesterKey::from_bytes([88; 32]),
                    principal,
                    purpose,
                    request.clone(),
                    &mut f.rng,
                )
                .await;
            if n < 5 {
                assert!(result.is_ok());
            } else {
                assert_eq!(result.err().unwrap().outcome(), Outcome::Overloaded);
            }
        }
    }
    // Use a fresh window: the honest account's own exhausted budget must not be mistaken
    // for starvation by the flooder, as in the original review probe.
    f.clock.advance(DurationMs::from_millis(60_000));
    let flooder = RequesterKey::from_bytes([0xAA; 32]);
    let before = a.journal_head().await.unwrap();
    for n in 0..4200u16 {
        let mut id = [0xEE; 16];
        id[..2].copy_from_slice(&n.to_be_bytes());
        let result = a
            .opaque_login(
                flooder,
                PrincipalId::from_bytes(id),
                purpose,
                request.clone(),
                &mut f.rng,
            )
            .await;
        if n < 5 {
            assert!(result.is_ok());
        } else {
            assert_eq!(result.err().unwrap().outcome(), Outcome::Overloaded);
        }
    }
    let (client, request) = OpaqueClientLogin::start(&mut f.rng, &passphrase).unwrap();
    let (login, response) = a
        .opaque_login(
            RequesterKey::from_bytes([0xBB; 32]),
            principal,
            purpose,
            request,
            &mut f.rng,
        )
        .await
        .unwrap();
    let (finish, session_key, _) = client.finish(&passphrase, &response).unwrap();
    let access = a
        .finish_opaque_login(login, Zeroizing::new(finish))
        .await
        .unwrap();
    assert_eq!(access.principal, principal);
    assert_eq!(access.session_key, session_key);
    assert_eq!(a.journal_head().await.unwrap(), before);
    a.resolve_handle(principal, "someone@example.org")
        .await
        .unwrap();
}
