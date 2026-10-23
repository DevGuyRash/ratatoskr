//! A bearer opens exactly the ticket issued from it, across a process boundary (PRD §4.2).
mod support;
use rtk_authority::*;
use rtk_crypto::{KeyClass, SigningKey};
use rtk_identity::{EnrollmentMode, EnrollmentProof};
use rtk_store::{SqliteJournalStore, SqlitePrimaryStore};
use rtk_types::*;
use std::sync::Arc;
use support::Fixture;

async fn open(
    f: &Fixture,
) -> Authority<SqlitePrimaryStore, SqliteJournalStore, rtk_crypto::MemoryKeyStore> {
    f.open(
        Arc::new(SqlitePrimaryStore::in_memory().unwrap()),
        Arc::new(SqliteJournalStore::in_memory().unwrap()),
    )
    .await
}

#[tokio::test]
async fn a_received_bearer_redeems_the_ticket_it_was_issued_with() {
    let mut f = Fixture::new();
    let a = open(&f).await;
    let plan = f.org_plan(&a, 7).await;
    let bearer = EnrollmentBearer::generate(&mut f.rng);
    let issued = a
        .issue_ticket(
            f.command(IssueTicket {
                admitting_device: None,
                plan,
                mode: EnrollmentMode::OrgManaged,
                lifetime: DurationMs::from_hours(1),
            }),
            &mut bearer.rng(),
        )
        .await
        .unwrap();
    drop(issued.token);
    // Only the 32 bytes cross the boundary; the holder rebuilds the token from them.
    let received = EnrollmentBearer::from_bytes(bearer.as_bytes()).unwrap();
    let key = SigningKey::generate(&mut f.rng, KeyClass::Device);
    let device = DeviceId::from_bytes([7; 16]);
    // A different bearer cannot even form a proof of possession for this ticket.
    let other = EnrollmentBearer::generate(&mut f.rng);
    assert_eq!(
        EnrollmentProof::sign(&issued.ticket, &other.token().unwrap(), device, &key)
            .unwrap_err()
            .outcome(),
        Outcome::NotAdmitted
    );
    let proof =
        EnrollmentProof::sign(&issued.ticket, &received.token().unwrap(), device, &key).unwrap();
    let result = a
        .enroll(
            issued.ticket.id,
            received.token().unwrap(),
            proof.clone(),
            None,
        )
        .await
        .unwrap();
    assert!(result.admitted_by_label.is_some());
    // Single use: the same bearer opens nothing a second time.
    assert!(
        a.enroll(issued.ticket.id, received.token().unwrap(), proof, None)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn a_device_code_bearer_proves_the_headless_requester() {
    let mut f = Fixture::new();
    let a = open(&f).await;
    let bearer = EnrollmentBearer::generate(&mut f.rng);
    let principal = PrincipalId::from_bytes([9; 16]);
    let code = a
        .begin_device_code(support::requester(principal), principal, &mut bearer.rng())
        .await
        .unwrap();
    let key = SigningKey::generate(&mut f.rng, KeyClass::Device);
    let proof = EnrollmentProof::sign(
        &code.ticket,
        &bearer.token().unwrap(),
        DeviceId::from_bytes([9; 16]),
        &key,
    )
    .unwrap();
    a.prove_device_code(code.ticket.id, bearer.token().unwrap(), proof)
        .await
        .unwrap();
}

#[test]
fn the_bearer_and_the_stream_it_replays_from_wipe_themselves_when_dropped() {
    // Compile-time: a generator that kept the secret in memory that outlives it would not satisfy
    // the bound, so substituting an ordinary seeded generator in `rng()` breaks this test.
    fn wipes_on_drop<T: zeroize::ZeroizeOnDrop>(_: &T) {}
    let bearer = EnrollmentBearer::generate(&mut rtk_crypto::SeededRng::from_u64(3));
    wipes_on_drop(&bearer);
    wipes_on_drop(&bearer.rng());
}

#[test]
fn the_replay_stream_is_the_same_however_it_is_drawn_and_differs_per_bearer() {
    use rtk_crypto::rand_core::RngCore;
    let mut seeds = rtk_crypto::SeededRng::from_u64(4);
    let bearer = EnrollmentBearer::generate(&mut seeds);
    let (mut whole, mut parts) = (bearer.rng(), bearer.rng());
    let mut one = [0; 100];
    whole.fill_bytes(&mut one);
    // A ticket draws 16 bytes and then 32: chunking must not change what is drawn.
    let mut chunked = [0; 100];
    for chunk in chunked.chunks_mut(7) {
        parts.fill_bytes(chunk);
    }
    assert_eq!(one, chunked);
    let mut other = [0; 100];
    EnrollmentBearer::generate(&mut seeds)
        .rng()
        .fill_bytes(&mut other);
    assert_ne!(one, other);
    // The first block is not the key itself.
    assert_ne!(one[..32], bearer.as_bytes()[..]);
}
