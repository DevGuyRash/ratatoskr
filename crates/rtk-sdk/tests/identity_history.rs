//! What one device of a person announces out of turn leaves the history of that person's devices
//! readable for everybody else (PRD §4.3, §4.6).

mod common;

use std::sync::Arc;

use common::broker::JournalPage;
use common::{Member, Pki, WAIT, eventually, introduce, join};
use rtk_crypto::{KeyClass, SeededRng, SigningKey};
use rtk_env::{Clock, ManualClock, SystemClock};
use rtk_identity::{
    DEVICE_SET_RECOVERY_KEY_ROTATION, DeviceControllerVeto, DeviceKeyRotation, DeviceSetChange,
    IdentityEvent, IdentityRecord, RecoveryAnnouncement, RecoveryCode, RecoveryEventKind,
    RecoveryKeyRotation, SpentCode, recovery_event,
};
use rtk_policy::SpaceTemplate;
use rtk_proto::{
    Admitter, ControlPayload, DeviceCertificate, Payload, PrincipalKind, Signed, Statement,
};
use rtk_sdk::{
    BackupRecipient, BrokerClient, ChainEntry, Compose, DeviceSetNotice, IdentityNotice,
    PrincipalFacts, SpaceKind,
};
use rtk_types::{
    ClientClass, DeviceId, DurationMs, HasOutcome, KeyCustody, Outcome, PrincipalId, Timestamp,
};

/// The recovery code of `member`, which its facts name from now on.
async fn with_code(member: &mut Member) -> RecoveryCode {
    member.endpoint.prepare_recovery_handoff().await.unwrap();
    member.facts = member
        .endpoint
        .identity_facts(member.principal)
        .await
        .unwrap();
    let code = member.endpoint.unsaved_recovery_code().await.unwrap();
    RecoveryCode::from_bytes(&code.unwrap()).unwrap()
}

fn signed<T: Statement>(statement: T, code: &RecoveryCode) -> Signed<T> {
    Signed {
        signature: code.sign(&statement).unwrap(),
        statement,
    }
}

/// A device that runs no program of ours: its ID and its key.
struct Device {
    id: DeviceId,
    key: SigningKey,
}

impl Device {
    fn new(seed: u8) -> Self {
        Self {
            id: DeviceId::from_bytes([seed; 16]),
            key: device_key(seed),
        }
    }

    fn certificate(
        &self,
        principal: PrincipalId,
        admitted_by: Admitter,
        issued_at: Timestamp,
    ) -> DeviceCertificate {
        DeviceCertificate {
            device: self.id,
            principal,
            device_key: self.key.verifying_key(),
            client_class: ClientClass::Native,
            key_custody: KeyCustody::PrincipalHeld,
            admitted_by,
            issued_at,
        }
    }

    /// The certificate `code` signs for this device.
    fn recovered(
        &self,
        principal: PrincipalId,
        code: &RecoveryCode,
        at: Timestamp,
    ) -> Signed<DeviceCertificate> {
        let admitted_by = Admitter::RecoverySigner(principal);
        signed(self.certificate(principal, admitted_by, at), code)
    }

    /// What announces that recovery: the certificate and the change to the next code.
    fn announcement(
        &self,
        certificate: &Signed<DeviceCertificate>,
        code: &RecoveryCode,
    ) -> IdentityRecord {
        let recovered = &certificate.statement;
        let next = RecoveryCode::generate(&mut SeededRng::from_u64(7));
        let rotation = RecoveryKeyRotation {
            principal: recovered.principal,
            new_key: next.verifying_key(),
            rotated_at: recovered.issued_at,
        };
        let device_signature = self
            .key
            .sign(DEVICE_SET_RECOVERY_KEY_ROTATION, &rotation)
            .unwrap();
        let announcement = RecoveryAnnouncement::recovered(recovered);
        IdentityRecord::Recovery {
            announcement: Signed::sign(announcement, &self.key).unwrap(),
            authority: None,
            certificate: Some(certificate.clone()),
            controllers: None,
            code: Some(SpentCode {
                signer: code.verifying_key(),
                rotation: signed(rotation, code),
                device_signature,
            }),
        }
    }
}

fn device_key(seed: u8) -> SigningKey {
    SigningKey::generate(&mut SeededRng::from_u64(seed.into()), KeyClass::Device)
}

/// `record` as the broker journaled it at `position`.
fn journaled(pki: &Pki, position: u64, at: Timestamp, record: IdentityRecord) -> IdentityNotice {
    let principal = record.principal();
    let event = IdentityEvent::Record(record).to_authority().unwrap();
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

fn devices(facts: &PrincipalFacts) -> Vec<DeviceId> {
    facts
        .chain
        .iter()
        .map(|entry| entry.certificate.statement.device)
        .collect()
}

/// §4.6: somebody recovers with a stolen code, and links a device, which changes its key and links
/// another one. The objection stands before all that in the journal and is heard of last. It takes
/// both devices out, and whoever reads the journal can go on.
#[tokio::test]
async fn an_objection_heard_of_after_a_change_of_key_still_counts() {
    let clock = Arc::new(ManualClock::new(SystemClock.now()));
    let pki = Pki::new(clock.clone());
    let mut alice = Member::enroll(&pki, 9_501, PrincipalKind::Human).await;
    let principal = alice.principal;
    let code = with_code(&mut alice).await;
    let phone = alice.link_device(&pki, 9_502).await;
    let facts = async || phone.endpoint.identity_facts(principal).await.unwrap();
    let take = async |notices| phone.endpoint.take_identity_notices(notices).await;

    clock.advance(DurationMs::from_mins(1));
    let (thief, linked, further) = (Device::new(11), Device::new(12), Device::new(13));
    let certificate = thief.recovered(principal, &code, pki.now());
    let recovered_at = pki.now();
    let recovery = thief.announcement(&certificate, &code);
    take(vec![journaled(&pki, 1, recovered_at, recovery)])
        .await
        .unwrap();
    assert_eq!(
        devices(&facts().await),
        [alice.device, phone.device, thief.id]
    );

    clock.advance(DurationMs::from_mins(1));
    let event = recovery_event(
        principal,
        RecoveryEventKind::RecoveredWithRecoveryKey,
        Some(thief.id),
        None,
        certificate.statement.issued_at,
        recovered_at,
        rtk_types::defaults::CONTROLLER_OBJECTION_WINDOW,
    )
    .unwrap();
    let signer = rtk_crypto::KeyStore::signing_key(&*alice.keystore, rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap();
    let veto = DeviceControllerVeto {
        principal,
        change: event.digest().unwrap(),
    };
    let veto = IdentityRecord::DeviceVeto(Signed::sign(veto, &signer).unwrap());
    let objection = journaled(&pki, 2, pki.now(), veto);

    clock.advance(DurationMs::from_mins(1));
    let admitted = DeviceSetChange::Admitted {
        certificate: Signed::sign(
            linked.certificate(principal, Admitter::Device(thief.id), pki.now()),
            &thief.key,
        )
        .unwrap(),
        signer: thief.key.verifying_key(),
    };
    let admitted = journaled(&pki, 3, pki.now(), IdentityRecord::DeviceSet(admitted));
    clock.advance(DurationMs::from_mins(1));
    let next = device_key(14);
    let rotation =
        DeviceKeyRotation::sign(linked.id, &linked.key, next.verifying_key(), pki.now()).unwrap();
    let rotated = DeviceSetChange::KeyRotated {
        principal,
        rotation,
    };
    let rotated = journaled(&pki, 4, pki.now(), IdentityRecord::DeviceSet(rotated));
    take(vec![admitted, rotated]).await.unwrap();
    // The journal holds the last device too, but this reader heard of it from elsewhere.
    clock.advance(DurationMs::from_mins(1));
    let mut held = facts().await;
    held.chain.push(ChainEntry {
        certificate: Signed::sign(
            further.certificate(principal, Admitter::Device(linked.id), pki.now()),
            &next,
        )
        .unwrap(),
        signer: next.verifying_key(),
    });
    phone.endpoint.record_principal(held).await.unwrap();
    let held = facts().await;
    assert_eq!((held.chain.len(), held.rotations.len()), (5, 1));

    take(vec![objection]).await.unwrap();
    let held = facts().await;
    assert_eq!(devices(&held), [alice.device, phone.device, thief.id]);
    assert!(held.rotations.is_empty());
}

/// §7.9, §4.6: a backup is sealed to the recovery code in force. A thief's recovery brings a code of
/// the thief's. From the objection on it seals nothing, also after the person removed the thief's
/// device and it is still the last code in the chain.
#[tokio::test]
async fn a_code_that_was_objected_to_gets_no_backup() {
    let clock = Arc::new(ManualClock::new(SystemClock.now()));
    let pki = Pki::new(clock.clone());
    let mut alice = Member::enroll(&pki, 9_521, PrincipalKind::Agent).await;
    let principal = alice.principal;
    let code = with_code(&mut alice).await;
    let recipient = async || alice.endpoint.backup_recipient().await.unwrap();
    let take = async |notice| {
        alice
            .endpoint
            .take_identity_notices(vec![notice])
            .await
            .unwrap();
        clock.advance(DurationMs::from_mins(1));
    };
    assert_eq!(recipient().await, BackupRecipient::Unwritten);
    alice.endpoint.recovery_code_saved().await.unwrap();
    let own = code.backup_key().public_key();
    assert_eq!(recipient().await, BackupRecipient::Code(own));

    // This device holds the controllers, so it decides whose recovery counts.
    let standing = alice
        .endpoint
        .standing_for(
            principal,
            rtk_identity::HostMark::default(),
            common::controller_keys(principal).into(),
        )
        .await
        .unwrap();
    let standing = IdentityRecord::DeviceStanding(standing);
    take(journaled(&pki, 1, pki.now(), standing)).await;

    let thief = Device::new(31);
    let certificate = thief.recovered(principal, &code, pki.now());
    let recovered_at = pki.now();
    let recovery = thief.announcement(&certificate, &code);
    take(journaled(&pki, 2, recovered_at, recovery)).await;
    let stolen = RecoveryCode::generate(&mut SeededRng::from_u64(7));
    let named = stolen.bind_backup_key(principal).unwrap();
    // What the used code said has ended, and nobody has objected to the new one yet.
    assert_eq!(recipient().await, BackupRecipient::Unknown);
    let old = code.bind_backup_key(principal).unwrap();
    assert!(alice.endpoint.bind_backup_key(old).await.is_err());
    alice.endpoint.bind_backup_key(named.clone()).await.unwrap();

    let event = recovery_event(
        principal,
        RecoveryEventKind::RecoveredWithRecoveryKey,
        Some(thief.id),
        None,
        certificate.statement.issued_at,
        recovered_at,
        rtk_types::defaults::CONTROLLER_OBJECTION_WINDOW,
    )
    .unwrap();
    let signer = rtk_crypto::KeyStore::signing_key(&*alice.keystore, rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap();
    let veto = DeviceControllerVeto {
        principal,
        change: event.digest().unwrap(),
    };
    let veto = IdentityRecord::DeviceVeto(Signed::sign(veto, &signer).unwrap());
    let removal = rtk_identity::DeviceSetRemoval {
        principal,
        device: thief.id,
        removed_at: pki.now().saturating_add(DurationMs::from_mins(1)),
    };
    let removal = IdentityRecord::DeviceSet(DeviceSetChange::Removed {
        removal: Signed::sign(removal, &signer).unwrap(),
        signer: signer.verifying_key(),
    });
    for (position, record, contested) in [(3, veto, true), (4, removal, false)] {
        take(journaled(&pki, position, pki.now(), record)).await;
        let state = alice.endpoint.identity_events(principal).await.unwrap();
        assert_eq!(state.contested_recovery().is_some(), contested);
        assert_eq!(state.void_codes.is_empty(), contested);
        assert_eq!(recipient().await, BackupRecipient::Unknown);
        let refused = alice.endpoint.bind_backup_key(named.clone()).await;
        assert_eq!(refused.unwrap_err().outcome(), Outcome::SignatureInvalid);
    }
}

/// §4.6, §6.11: a device whose recovery met an objection is still a device of the person, and does
/// not get into their note-to-self, although the person invites their own devices there.
#[tokio::test]
async fn a_device_that_was_objected_to_stays_out_of_the_note_to_self() {
    // MLS reads the machine's clock, and what is signed here may not be ahead of it.
    let clock = Arc::new(ManualClock::new(
        SystemClock
            .now()
            .checked_sub(DurationMs::from_mins(10))
            .unwrap(),
    ));
    let pki = Pki::new(clock.clone());
    let mut alice = Member::enroll(&pki, 9_531, PrincipalKind::Human).await;
    let principal = alice.principal;
    let code = with_code(&mut alice).await;
    let phone = alice.link_device(&pki, 9_532).await;
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Solo), SpaceKind::Solo)
        .await
        .unwrap();
    let key_of = |member: &Member| {
        rtk_crypto::KeyStore::signing_key(&*member.keystore, rtk_sdk::DEVICE_KEY)
            .unwrap()
            .unwrap()
    };
    let take = async |notice| {
        for member in [&alice, &phone] {
            let notices = vec![Clone::clone(&notice)];
            member
                .endpoint
                .take_identity_notices(notices)
                .await
                .unwrap();
        }
        clock.advance(DurationMs::from_mins(1));
    };

    // The thief's computer runs our program and has everything a device of Alice's has.
    clock.advance(DurationMs::from_mins(1));
    let keystore = Arc::new(rtk_crypto::MemoryKeyStore::new());
    let dir = tempfile::tempdir().unwrap();
    let store = rtk_store::EndpointStore::open(&dir.path().join("endpoint.db")).unwrap();
    let endpoint = rtk_sdk::Endpoint::create(store, pki.config(keystore.clone(), 9_533))
        .await
        .unwrap();
    let thief = Device {
        id: endpoint.device(),
        key: rtk_crypto::KeyStore::signing_key(&*keystore, rtk_sdk::DEVICE_KEY)
            .unwrap()
            .unwrap(),
    };
    let certificate = thief.recovered(principal, &code, pki.now());
    let recovered_at = pki.now();
    let recovery = thief.announcement(&certificate, &code);
    take(journaled(&pki, 1, recovered_at, recovery)).await;
    let mut facts = alice.endpoint.identity_facts(principal).await.unwrap();
    facts.kt.push(pki.kt(certificate.statement.clone()));
    endpoint.record_principal(facts.clone()).await.unwrap();
    alice
        .endpoint
        .record_principal(facts.clone())
        .await
        .unwrap();
    endpoint
        .install_identity(rtk_sdk::Identity {
            certificate: certificate.clone(),
            certificate_signer: code.verifying_key(),
            credential: facts.credential.clone(),
            authority: pki.authority_cert.clone(),
        })
        .await
        .unwrap();
    endpoint.apply_feeds(pki.feeds(1)).await.unwrap();
    common::configure_default_consent(&pki, &endpoint, principal).await;

    let event = recovery_event(
        principal,
        RecoveryEventKind::RecoveredWithRecoveryKey,
        Some(thief.id),
        None,
        certificate.statement.issued_at,
        recovered_at,
        rtk_types::defaults::CONTROLLER_OBJECTION_WINDOW,
    )
    .unwrap();
    let veto = DeviceControllerVeto {
        principal,
        change: event.digest().unwrap(),
    };
    let veto = IdentityRecord::DeviceVeto(Signed::sign(veto, &key_of(&phone)).unwrap());
    take(journaled(&pki, 2, pki.now(), veto)).await;

    let invitation = alice.endpoint.invite(space, principal).await.unwrap();
    let answers = async |endpoint: &rtk_sdk::Endpoint| {
        let decided = endpoint
            .consider_invitation(invitation.clone())
            .await
            .unwrap();
        let rtk_sdk::JoinDecision::Offer(offer) = decided else {
            panic!("no answer: {decided:?}");
        };
        alice.endpoint.admit(*offer).await
    };
    let refused = answers(&endpoint).await.unwrap_err();
    assert_eq!(refused.outcome(), Outcome::PolicyDenied, "{refused:?}");
    answers(&phone.endpoint).await.unwrap();
}

/// §4.6: a device that the recovery code admitted is announced in a space like a linked one, before
/// its recovery is announced. It comes in with the recovery alone, and the next code with it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_recovered_device_comes_in_with_its_announcement_alone() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let mut alice = Member::enroll(&pki, 9_511, PrincipalKind::Agent).await;
    let bob = Member::enroll(&pki, 9_512, PrincipalKind::Agent).await;
    let code = with_code(&mut alice).await;
    introduce(&alice, &bob).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Swarm), SpaceKind::Group)
        .await
        .unwrap();
    join(&pki, &alice, &a, &bob, space).await;
    for member in [&alice, &bob] {
        member
            .endpoint
            .acknowledge_membership(space, None)
            .await
            .unwrap();
    }
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let tell = async |name: &str, body: Vec<u8>| {
        let control = ControlPayload::Domain {
            name: name.into(),
            body,
        };
        let notice = Compose::new(space, thread, Payload::Control(control));
        let id = alice.endpoint.send(notice).await.unwrap();
        let seq = a.wait_accepted(id, WAIT).await.unwrap();
        eventually(&bob.endpoint, || async {
            bob.endpoint.space_info(space).await.unwrap().cursor >= seq
        })
        .await;
        bob.endpoint.identity_facts(alice.principal).await.unwrap()
    };

    let new = Device::new(21);
    let certificate = new.recovered(alice.principal, &code, pki.now());
    let entry = ChainEntry {
        certificate: certificate.clone(),
        signer: code.verifying_key(),
    };
    let notice = rtk_codec::to_vec(&DeviceSetNotice { entry }).unwrap();
    let held = tell("rtk-sdk.device-set", notice).await;
    assert_eq!(devices(&held), [alice.device]);

    let recovery = new.announcement(&certificate, &code);
    let notice = rtk_codec::to_vec(&journaled(&pki, 1, pki.now(), recovery)).unwrap();
    let held = tell("rtk-sdk.identity", notice).await;
    assert_eq!(devices(&held), [alice.device, new.id]);
    assert_eq!(held.recovery_changes.len(), 1);
    a.close().await;
    b.close().await;
}

/// §4.6, §4.11: somebody who still has their device and their code replaces the code. The one they have
/// has to agree, and it hands over once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_code_hands_over_to_the_next_one() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    broker.serve_journal_pages(JournalPage::Kept);
    let mut alice = Member::enroll(&pki, 9_521, PrincipalKind::Agent).await;
    let principal = alice.principal;
    let code = with_code(&mut alice).await;
    let client = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    let in_force = async || alice.endpoint.code_change_request().await.unwrap();
    let fresh = |seed| RecoveryCode::generate(&mut SeededRng::from_u64(seed));
    let (next, last) = (fresh(8), fresh(9));
    let rotation = |to: &RecoveryCode, by: &RecoveryCode, rotated_at| {
        let rotation = RecoveryKeyRotation {
            principal,
            new_key: to.verifying_key(),
            rotated_at,
        };
        signed(rotation, by)
    };

    let asked = in_force().await;
    assert_eq!(asked.signer, code.verifying_key());
    let by_nobody = rotation(&next, &fresh(10), asked.not_before);
    let refused = alice
        .endpoint
        .change_recovery_code(&client, by_nobody)
        .await;
    assert_eq!(refused.unwrap_err().outcome(), Outcome::NotAdmitted);
    assert_eq!(in_force().await.signer, code.verifying_key());

    let change = rotation(&next, &code, asked.not_before);
    // An answer that was lost is asked for again.
    for _ in 0..2 {
        let changed = alice.endpoint.change_recovery_code(&client, change.clone());
        changed.await.unwrap();
        assert_eq!(in_force().await.signer, next.verifying_key());
    }
    let facts = alice.endpoint.identity_facts(principal).await.unwrap();
    assert_eq!(facts.recovery_changes.len(), 1);

    // The code that was used up hands over to none.
    let asked = in_force().await;
    let again = rotation(&last, &code, asked.not_before);
    let refused = alice.endpoint.change_recovery_code(&client, again).await;
    assert_eq!(refused.unwrap_err().outcome(), Outcome::NotAdmitted);

    assert_eq!(in_force().await.signer, next.verifying_key());
    client.close().await;
}

/// §4.6: two devices of a person change the code at once. The journal decides which change counts, and
/// the device whose own came second says so: whoever was told to destroy the old code would otherwise
/// keep one that brings nobody back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_first_of_two_changes_of_a_code_counts_on_every_device() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    broker.serve_journal_pages(JournalPage::Kept);
    let mut alice = Member::enroll(&pki, 9_531, PrincipalKind::Agent).await;
    let principal = alice.principal;
    let code = with_code(&mut alice).await;
    let phone = alice.link_device(&pki, 9_532).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(phone.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let devices = [(&alice, &a), (&phone, &b)];
    let mut changes = Vec::new();
    for (index, (device, client)) in devices.into_iter().enumerate() {
        device.endpoint.sync_identity(client).await.unwrap();
        let asked = device.endpoint.code_change_request().await.unwrap();
        assert_eq!(asked.signer, code.verifying_key());
        let next = RecoveryCode::generate(&mut SeededRng::from_u64(20 + index as u64));
        let rotation = RecoveryKeyRotation {
            principal,
            new_key: next.verifying_key(),
            rotated_at: asked.not_before,
        };
        changes.push(signed(rotation, &code));
    }
    let first = changes[0].statement.new_key;
    let changed = alice.endpoint.change_recovery_code(&a, changes[0].clone());
    changed.await.unwrap();
    let late = phone.endpoint.change_recovery_code(&b, changes[1].clone());
    assert_eq!(late.await.unwrap_err().outcome(), Outcome::PolicyInputStale);
    for (device, client) in devices {
        device.endpoint.sync_identity(client).await.unwrap();
        let asked = device.endpoint.code_change_request().await.unwrap();
        assert_eq!(asked.signer, first);
    }
    a.close().await;
    b.close().await;
}
