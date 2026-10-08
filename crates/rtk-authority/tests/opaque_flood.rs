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
async fn unknown_login_flood_cannot_block_a_registered_login() {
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
    for n in 0..4096u16 {
        let mut id = [0xEE; 16];
        id[..2].copy_from_slice(&n.to_be_bytes());
        let (_, request) = OpaqueClientLogin::start(&mut f.rng, &passphrase).unwrap();
        a.opaque_login(PrincipalId::from_bytes(id), purpose, request, &mut f.rng)
            .await
            .unwrap();
    }
    let (_, extra) = OpaqueClientLogin::start(&mut f.rng, &passphrase).unwrap();
    assert_eq!(
        a.opaque_login(
            PrincipalId::from_bytes([0xDD; 16]),
            purpose,
            extra,
            &mut f.rng
        )
        .await
        .err()
        .unwrap()
        .outcome(),
        Outcome::Overloaded
    );
    // Complete a real login, not just the server's first response.
    let (client, request) = OpaqueClientLogin::start(&mut f.rng, &passphrase).unwrap();
    let (server, response) = a
        .opaque_login(principal, purpose, request, &mut f.rng)
        .await
        .unwrap();
    let (finalization, session, _) = client.finish(&passphrase, &response).unwrap();
    let access = a
        .finish_opaque_login(server, Zeroizing::new(finalization))
        .await
        .unwrap();
    assert_eq!(access.session_key, session);
    a.resolve_handle(principal, "someone@example.org")
        .await
        .unwrap();
}
