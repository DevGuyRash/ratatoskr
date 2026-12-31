//! What a clock that ran ahead, or runs behind, leaves in a principal's device set (PRD §4.1, §4.3,
//! §4.6): the position orders it, and a date in the future holds back nothing that is known here.

mod common;

use std::sync::Arc;
use std::sync::atomic::Ordering;

use common::{Member, Pki};
use rtk_env::{Clock, ManualClock, SystemClock};
use rtk_identity::{DeviceSetChange, IdentityEvent, IdentityRecord};
use rtk_proto::{PrincipalKind, Signed};
use rtk_sdk::IdentityNotice;
use rtk_types::{DeviceId, DurationMs, PrincipalId, Timestamp};

fn pki() -> (Pki, Arc<ManualClock>) {
    let clock = Arc::new(ManualClock::new(SystemClock.now()));
    (Pki::new(clock.clone()), clock)
}

/// A human whose first device was certified by a clock 40 days ahead.
async fn certified_ahead(pki: &Pki, seed: u64) -> Member {
    pki.certified_ahead.store(40, Ordering::Relaxed);
    let member = Member::enroll(pki, seed, PrincipalKind::Human).await;
    pki.certified_ahead.store(0, Ordering::Relaxed);
    assert!(member.facts.chain[0].certificate.statement.issued_at > pki.now());
    member
}

async fn active(at: &Member, principal: PrincipalId) -> Vec<DeviceId> {
    at.endpoint
        .identity_devices(principal)
        .await
        .unwrap()
        .into_iter()
        .map(|certificate| certificate.statement.device)
        .collect()
}

fn journaled(
    pki: &Pki,
    principal: PrincipalId,
    position: u64,
    at: Timestamp,
    change: DeviceSetChange,
) -> IdentityNotice {
    let event = IdentityEvent::Record(IdentityRecord::DeviceSet(change))
        .to_authority()
        .unwrap();
    IdentityNotice {
        receipt: Signed::sign(
            rtk_broker::wire::IdentitySequenced {
                principal,
                position,
                event: event.dedup_key().unwrap().0,
                sequenced_at: at,
            },
            &pki.broker,
        )
        .unwrap(),
        event,
    }
}

/// A device dates a removal after everything in its history. It counts at once, for the device that
/// signed it and for whoever learns of it.
#[tokio::test]
async fn a_device_certified_ahead_removes_another_at_once() {
    let (pki, clock) = pki();
    let mut alice = certified_ahead(&pki, 9_401).await;
    let bob = Member::enroll(&pki, 9_402, PrincipalKind::Human).await;
    let lost = alice.link_device(&pki, 9_403).await;
    bob.endpoint
        .record_principal(alice.facts.clone())
        .await
        .unwrap();
    assert_eq!(
        active(&bob, alice.principal).await,
        [alice.device, lost.device]
    );
    clock.advance(DurationMs::from_mins(1));
    let removal = alice
        .endpoint
        .sign_device_removal(lost.device)
        .await
        .unwrap();
    for member in [&alice, &bob] {
        member
            .endpoint
            .record_device_removal(removal.clone(), alice.endpoint.device_key())
            .await
            .unwrap();
        assert_eq!(active(member, alice.principal).await, [alice.device]);
    }
}

/// The first recovery signer is bound after everything in the history, and its successor follows it
/// whatever its date: whoever lost every device types the code on a machine that knows no history.
#[tokio::test]
async fn a_recovery_signer_bound_ahead_is_replaced_by_a_rightly_dated_one() {
    let (pki, clock) = pki();
    let alice = certified_ahead(&pki, 9_411).await;
    alice.endpoint.prepare_recovery_handoff().await.unwrap();
    assert_eq!(active(&alice, alice.principal).await, [alice.device]);

    let bob = Member::enroll(&pki, 9_412, PrincipalKind::Human).await;
    let signer = rtk_crypto::KeyStore::signing_key(&*alice.keystore, rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap();
    let recovery = |seed| {
        rtk_crypto::SigningKey::generate(
            &mut rtk_crypto::SeededRng::from_u64(seed),
            rtk_crypto::KeyClass::RecoverySigner,
        )
    };
    let (first, second) = (recovery(9_413), recovery(9_414));
    let mut facts = alice.facts.clone();
    facts.recovery_key = Some(first.verifying_key());
    facts.recovery_binding = Some(
        Signed::sign(
            rtk_sdk::RecoveryBinding {
                principal: alice.principal,
                key: first.verifying_key(),
                bound_at: facts.chain[0].certificate.statement.issued_at,
            },
            &signer,
        )
        .unwrap(),
    );
    bob.endpoint.record_principal(facts).await.unwrap();
    clock.advance(DurationMs::from_mins(1));
    let rotation = rtk_identity::RecoveryKeyRotation {
        role: None,
        controllers: None,
        backup_key: None,
        principal: alice.principal,
        new_key: second.verifying_key(),
        rotated_at: pki.now(),
        old_key: None,
    };
    let device_signature = signer
        .sign(rtk_identity::DEVICE_SET_RECOVERY_KEY_ROTATION, &rotation)
        .unwrap();
    bob.endpoint
        .record_recovery_change(
            Signed::sign(rotation, &first).unwrap(),
            device_signature,
            signer.verifying_key(),
        )
        .await
        .unwrap();
}

/// A reader whose clock is behind knows of a removal before its date. The device is out at once.
#[tokio::test]
async fn a_reader_that_is_behind_takes_a_removal_at_once() {
    let (pki, clock) = pki();
    let mut alice = Member::enroll(&pki, 9_421, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 9_422, PrincipalKind::Human).await;
    let lost = alice.link_device(&pki, 9_423).await;
    bob.endpoint
        .record_principal(alice.facts.clone())
        .await
        .unwrap();
    clock.advance(DurationMs::from_mins(5));
    let removal = alice
        .endpoint
        .sign_device_removal(lost.device)
        .await
        .unwrap();
    clock.set(Timestamp::from_millis(
        pki.now().as_millis() - DurationMs::from_mins(5).as_millis(),
    ));
    bob.endpoint
        .record_device_removal(removal, alice.endpoint.device_key())
        .await
        .unwrap();
    assert_eq!(active(&bob, alice.principal).await, [alice.device]);
}

/// The removal of a device arrives before its admission. It cannot be checked then, and counts once
/// the admission is known.
#[tokio::test]
async fn journal_entries_that_arrive_out_of_order_all_count() {
    let (pki, clock) = pki();
    let mut alice = Member::enroll(&pki, 9_431, PrincipalKind::Human).await;
    let phone = alice.link_device(&pki, 9_432).await;
    let lost = alice.link_device(&pki, 9_433).await;
    clock.advance(DurationMs::from_mins(1));
    let removal = alice
        .endpoint
        .sign_device_removal(lost.device)
        .await
        .unwrap();
    let signer = alice.endpoint.device_key();
    let admitted = DeviceSetChange::Admitted {
        proof: alice.facts.chain[2].proof.clone(),
        certificate: alice.facts.chain[2].certificate.clone(),
        signer,
    };
    let removed = DeviceSetChange::Removed { removal, signer };
    let at = pki.now();
    for (position, change) in [(5, removed), (4, admitted)] {
        phone
            .endpoint
            .take_identity_notices(vec![journaled(&pki, alice.principal, position, at, change)])
            .await
            .unwrap();
        assert_eq!(
            active(&phone, alice.principal).await,
            [alice.device, phone.device]
        );
    }
    let facts = phone
        .endpoint
        .identity_facts(alice.principal)
        .await
        .unwrap();
    assert_eq!((facts.chain.len(), facts.removals.len()), (3, 1));
}

/// Two devices of a person remove one each and know nothing of each other's, and the clock of the
/// second is behind. Both removals count, in the order of the journal. A device that was removed
/// before removes nobody, whatever date it puts on it.
#[tokio::test]
async fn a_removal_dated_before_the_last_one_counts_after_it() {
    let (pki, clock) = pki();
    let mut alice = Member::enroll(&pki, 9_441, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 9_442, PrincipalKind::Human).await;
    let phone = alice.link_device(&pki, 9_443).await;
    let stolen = alice.link_device(&pki, 9_444).await;
    let old = alice.link_device(&pki, 9_445).await;
    for device in [&phone, &stolen, &bob] {
        device
            .endpoint
            .record_principal(alice.facts.clone())
            .await
            .unwrap();
    }
    let start = pki.now();
    clock.advance(DurationMs::from_mins(2));
    let later = phone
        .endpoint
        .sign_device_removal(old.device)
        .await
        .unwrap();
    let thiefs = stolen
        .endpoint
        .sign_device_removal(alice.device)
        .await
        .unwrap();
    clock.advance(DurationMs::from_mins(3));
    let first = alice
        .endpoint
        .sign_device_removal(stolen.device)
        .await
        .unwrap();
    assert!(later.statement.removed_at < first.statement.removed_at);
    assert!(start < later.statement.removed_at);
    let learn = async |removal: &Signed<rtk_identity::DeviceSetRemoval>, signer: &Member| {
        bob.endpoint
            .record_device_removal(removal.clone(), signer.endpoint.device_key())
            .await
    };
    learn(&first, &alice).await.unwrap();
    learn(&thiefs, &stolen).await.unwrap_err();
    learn(&later, &phone).await.unwrap();
    assert_eq!(
        active(&bob, alice.principal).await,
        [alice.device, phone.device]
    );

    // A removal that waited while the other one reached the phone is signed anew, after it.
    phone
        .endpoint
        .record_device_removal(first.clone(), alice.endpoint.device_key())
        .await
        .unwrap();
    let anew = phone
        .endpoint
        .sign_device_removal(old.device)
        .await
        .unwrap();
    assert!(anew.statement.removed_at > first.statement.removed_at);
    assert_eq!(
        phone
            .endpoint
            .sign_device_removal(old.device)
            .await
            .unwrap(),
        anew
    );
}
