//! What one device of a person announces out of turn leaves the history of that person's devices
//! readable for everybody else (PRD §4.3, §4.6).

mod common;

use std::collections::BTreeSet;
use std::sync::Arc;

use common::broker::JournalPage;
use common::recovery::{Device, device_key, journaled, objection, signed, with_code};
use common::{Member, Pki, WAIT, eventually, introduce, join};
use rtk_crypto::{SeededRng, SigningKey, VerifyingKey};
use rtk_env::{Clock, ManualClock, SystemClock};
use rtk_identity::{
    DEVICE_SET_RECOVERY_KEY_ROTATION, DeviceKeyRotation, DeviceSetChange, IdentityEvent,
    IdentityRecord, RecoveryCode, RecoveryKeyRotation,
};
use rtk_policy::SpaceTemplate;
use rtk_proto::{Admitter, ControlPayload, Payload, PrincipalKind, Signed};
use rtk_sdk::{
    BackupRecipient, BrokerClient, ChainEntry, Compose, DeviceSetNotice, Endpoint, IdentityNotice,
    PrincipalFacts, SpaceKind,
};
use rtk_testkit::logged;
use rtk_types::{
    ControllerSeparation, DeviceId, DurationMs, HasOutcome, Outcome, PrincipalId, SpaceId,
    Timestamp,
};

/// The sentences that say that a recovery of `principal` on `device` is ignored, and why.
fn ignored(principal: PrincipalId, device: DeviceId) -> Vec<String> {
    logged()
        .iter()
        .filter(|row| {
            row["fields"]["principal"] == principal.to_string()
                && row["fields"]["device"] == device.to_string()
        })
        .filter_map(|row| row["sentence"].as_str())
        .filter(|sentence| sentence.starts_with("a recovery of an identity is ignored"))
        .map(str::to_owned)
        .collect()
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
    let linking = IdentityRecord::DeviceSet(admitted(phone.facts.chain[1].clone()));
    let linking = journaled(&pki, 1, pki.now(), linking);
    let certificate = thief.recovered(principal, &code, pki.now());
    let recovered_at = pki.now();
    let recovery = thief.announcement(&certificate, &code);
    take(vec![linking, journaled(&pki, 2, recovered_at, recovery)])
        .await
        .unwrap();
    assert_eq!(
        devices(&facts().await),
        [alice.device, phone.device, thief.id]
    );

    clock.advance(DurationMs::from_mins(1));
    let signer = rtk_crypto::KeyStore::signing_key(&*alice.keystore, rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap();
    let veto = objection(&certificate, recovered_at, &signer);
    let objected = journaled(&pki, 3, pki.now(), veto);

    clock.advance(DurationMs::from_mins(1));
    let admitted = {
        let certificate = Signed::sign(
            linked.certificate(principal, Admitter::Device(thief.id), pki.now()),
            &thief.key,
        )
        .unwrap();
        DeviceSetChange::Admitted {
            proof: rtk_identity::DeviceProof::direct(&certificate, &linked.key).unwrap(),
            certificate,
            signer: thief.key.verifying_key(),
        }
    };
    let admitted = journaled(&pki, 4, pki.now(), IdentityRecord::DeviceSet(admitted));
    clock.advance(DurationMs::from_mins(1));
    let next = device_key(14);
    let rotation =
        DeviceKeyRotation::sign(principal, linked.id, &linked.key, &next, pki.now()).unwrap();
    let rotated = DeviceSetChange::KeyRotated {
        principal,
        rotation,
    };
    let rotated = journaled(&pki, 5, pki.now(), IdentityRecord::DeviceSet(rotated));
    take(vec![admitted, rotated]).await.unwrap();
    // The journal holds the last device too, but this reader heard of it from elsewhere.
    clock.advance(DurationMs::from_mins(1));
    let mut held = facts().await;
    held.chain.push({
        let certificate = Signed::sign(
            further.certificate(principal, Admitter::Device(linked.id), pki.now()),
            &next,
        )
        .unwrap();
        ChainEntry {
            proof: rtk_identity::DeviceProof::direct(&certificate, &further.key).unwrap(),
            certificate,
            signer: next.verifying_key(),
        }
    });
    phone.endpoint.record_principal(held).await.unwrap();
    let held = facts().await;
    assert_eq!((held.chain.len(), held.rotations.len()), (5, 1));

    take(vec![objected]).await.unwrap();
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
    assert!(alice.endpoint.bind_backup_key(old, false).await.is_err());
    alice
        .endpoint
        .bind_backup_key(named.clone(), false)
        .await
        .unwrap();

    let signer = rtk_crypto::KeyStore::signing_key(&*alice.keystore, rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap();
    let veto = objection(&certificate, recovered_at, &signer);
    let removal = rtk_identity::DeviceSetRemoval {
        ground: None,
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
        let refused = alice.endpoint.bind_backup_key(named.clone(), false).await;
        assert_eq!(refused.unwrap_err().outcome(), Outcome::SignatureInvalid);
    }
}

/// §7.9, §4.11: a backup code of its own takes the place of a recovery code that nobody has on paper
/// or that cannot exist. What nobody but this computer vouches for never takes the place of what the
/// recovery signer said, and the code named last counts.
#[tokio::test]
async fn a_backup_code_counts_on_the_word_of_the_recovery_signer_or_of_this_computer_alone() {
    let clock = Arc::new(ManualClock::new(SystemClock.now()));
    let pki = Pki::new(clock.clone());
    let mut alice = Member::enroll(&pki, 9_522, PrincipalKind::Human).await;
    let principal = alice.principal;
    let code = with_code(&mut alice).await;
    let sdk = &alice.endpoint;
    let backup = |seed| RecoveryCode::generate(&mut SeededRng::from_u64(seed));
    let key = |seed| backup(seed).backup_key().public_key();
    let later = |minutes| pki.now().saturating_add(DurationMs::from_mins(minutes));
    let here = |seed, at| backup(seed).bind_backup_code(principal, at, None).unwrap();
    let recipient = async || sdk.backup_recipient().await.unwrap();
    let refused = async |binding, here| {
        let refused = sdk.bind_backup_key(binding, here).await;
        refused.unwrap_err().outcome()
    };

    // An installed service takes no such word. A user installation does while nobody has the
    // recovery code.
    assert_eq!(recipient().await, BackupRecipient::Unwritten);
    let first = here(51, pki.now());
    assert_eq!(
        refused(first.clone(), false).await,
        Outcome::SignatureInvalid
    );
    sdk.bind_backup_key(first.clone(), true).await.unwrap();
    assert_eq!(recipient().await, BackupRecipient::Own(key(51)));
    sdk.bind_backup_key(here(52, later(1)), true).await.unwrap();
    assert_eq!(recipient().await, BackupRecipient::Own(key(52)));
    assert_eq!(refused(first, true).await, Outcome::PolicyDenied);
    let dated = here(53, later(60 * 24 * 365));
    assert_eq!(refused(dated, true).await, Outcome::PolicyDenied);

    // The recovery code on paper is better than that, and nothing here overrules it.
    sdk.recovery_code_saved().await.unwrap();
    let own = code.backup_key().public_key();
    assert_eq!(recipient().await, BackupRecipient::Code(own));
    assert_eq!(
        refused(here(54, later(2)), true).await,
        Outcome::PolicyDenied
    );

    // A signer that only signs names a backup code, also on an installed service.
    let signed = |by: &RecoveryCode, seed, at| {
        let statement = rtk_identity::BackupKeyBinding {
            principal,
            key: key(seed),
            made_at: Some(at),
            code: None,
        };
        Signed {
            signature: by.sign(&statement).unwrap(),
            statement,
        }
    };
    let first = signed(&code, 55, pki.now());
    assert_eq!(
        refused(signed(&backup(55), 55, pki.now()), true).await,
        Outcome::SignatureInvalid
    );
    sdk.bind_backup_key(first.clone(), false).await.unwrap();
    assert_eq!(recipient().await, BackupRecipient::Own(key(55)));
    let second = signed(&code, 56, later(1));
    sdk.bind_backup_key(second.clone(), false).await.unwrap();
    assert_eq!(refused(first, false).await, Outcome::PolicyDenied);
    assert_eq!(recipient().await, BackupRecipient::Own(key(56)));
    assert_eq!(sdk.backup_key_binding().await.unwrap(), Some(second));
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
    let store = rtk_store::EndpointStore::open(dir.path().join("endpoint.db")).unwrap();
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

    let veto = objection(&certificate, recovered_at, &key_of(&phone));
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
        proof: rtk_identity::DeviceProof::direct(&certificate, &new.key).unwrap(),
        certificate: certificate.clone(),
        signer: code.verifying_key(),
    };
    let notice = rtk_codec::to_vec(&DeviceSetNotice { entry }).unwrap();
    let held = tell("rtk-sdk.device-set", notice).await;
    assert_eq!(devices(&held), [alice.device]);

    let recovery = new.announcement(&certificate, &code);
    let notice = journaled(&pki, 1, pki.now(), recovery);
    let held = tell("rtk-sdk.identity", rtk_codec::to_vec(&notice).unwrap()).await;
    assert_eq!(devices(&held), [alice.device], "before he read her journal");
    broker.keep_journal(vec![notice]);
    bob.endpoint.sync_member_identities(&b).await.unwrap();
    let held = bob.endpoint.identity_facts(alice.principal).await.unwrap();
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
            role: None,
            controllers: None,
            backup_key: None,
            principal,
            new_key: to.verifying_key(),
            rotated_at,
            old_key: Some(by.verifying_key()),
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
    let current = async |rotation| {
        alice
            .endpoint
            .recovery_rotation_current(principal, rotation)
            .await
            .unwrap()
    };
    assert!(current(change.clone()).await);
    let second = rotation(&last, &next, asked.not_before);
    alice
        .endpoint
        .change_recovery_code(&client, second.clone())
        .await
        .unwrap();
    alice.endpoint.sync_identity(&client).await.unwrap();
    alice
        .endpoint
        .change_recovery_code(&client, change.clone())
        .await
        .unwrap();
    assert!(!current(change).await);
    assert!(current(second).await);
    assert_eq!(in_force().await.signer, last.verifying_key());
    assert_eq!(
        alice
            .endpoint
            .identity_facts(principal)
            .await
            .unwrap()
            .recovery_changes
            .len(),
        2
    );
    // A device and the current code can also rotate to a non-exportable signer.
    let token = rtk_crypto::SigningKey::generate(
        &mut SeededRng::from_u64(879),
        rtk_crypto::KeyClass::RecoverySigner,
    );
    let token_key = token.verifying_key();
    let change = signed(
        RecoveryKeyRotation {
            role: None,
            controllers: None,
            backup_key: None,
            principal,
            new_key: token_key,
            old_key: Some(last.verifying_key()),
            rotated_at: in_force().await.not_before,
        },
        &last,
    );
    alice
        .endpoint
        .change_recovery_code(&client, change)
        .await
        .unwrap();
    let asked = in_force().await;
    assert_eq!(asked.signer, token_key);
    let replacement = fresh(33);
    let request = RecoveryKeyRotation {
        role: None,
        controllers: None,
        backup_key: None,
        principal,
        new_key: replacement.verifying_key(),
        old_key: Some(token_key),
        rotated_at: asked.not_before,
    };
    let authorized = rtk_proto::Signed::sign(request, &token).unwrap();
    alice
        .endpoint
        .change_recovery_code(&client, authorized)
        .await
        .unwrap();
    assert_eq!(in_force().await.signer, replacement.verifying_key());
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
            role: None,
            controllers: None,
            backup_key: None,
            principal,
            new_key: next.verifying_key(),
            rotated_at: asked.not_before,
            old_key: Some(code.verifying_key()),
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

/// Alice and people who met her before she had a recovery code, each in a direct space with her, on a
/// broker that keeps what her devices submit. What Alice submits by hand is what whoever has her
/// device could submit.
struct Met {
    pki: Pki,
    broker: common::SqliteBroker,
    alice: Member,
    a: BrokerClient,
    others: Vec<(Member, BrokerClient)>,
}

impl Met {
    async fn new<const N: usize>(seeds: [u64; N]) -> Self {
        let pki = common::system_pki();
        let broker = pki.sqlite_broker();
        broker.serve_journal_pages(JournalPage::Kept);
        let alice = Member::enroll(&pki, seeds[0], PrincipalKind::Human).await;
        let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
        a.connected(WAIT).await.unwrap();
        let mut others = Vec::new();
        for seed in &seeds[1..] {
            let other = Member::enroll(&pki, *seed, PrincipalKind::Human).await;
            introduce(&alice, &other).await;
            let client = BrokerClient::start(other.endpoint.clone(), broker.connector());
            client.connected(WAIT).await.unwrap();
            common::direct_space(&pki, &alice, &a, &other).await;
            others.push((other, client));
        }
        Self {
            pki,
            broker,
            alice,
            a,
            others,
        }
    }

    /// Somebody new, in a direct space with Alice. Whoever has the key of her first device told them
    /// that `code` is hers. Returns that space.
    async fn told(&mut self, seed: u64, code: &RecoveryCode) -> SpaceId {
        let (key, since) = self.first_device();
        let other = Member::enroll(&self.pki, seed, PrincipalKind::Human).await;
        let genuine = self.alice.facts.clone();
        self.alice.facts.recovery_key = Some(code.verifying_key());
        self.alice.facts.recovery_binding = Some(binding(self.alice.principal, code, &key, since));
        introduce(&self.alice, &other).await;
        self.alice.facts = genuine;
        let client = BrokerClient::start(other.endpoint.clone(), self.broker.connector());
        client.connected(WAIT).await.unwrap();
        let space = common::direct_space(&self.pki, &self.alice, &self.a, &other).await;
        self.others.push((other, client));
        space
    }

    /// A device of Alice's says in `space` that her journal has `notice`, and `hears` has read that.
    async fn say(&self, space: SpaceId, notice: &IdentityNotice, hears: &Endpoint) {
        let alice = &self.alice.endpoint;
        let thread = alice.space_info(space).await.unwrap().main_thread;
        let control = ControlPayload::Domain {
            name: "rtk-sdk.identity".into(),
            body: rtk_codec::to_vec(notice).unwrap(),
        };
        let said = alice.send(Compose::new(space, thread, Payload::Control(control)));
        let seq = self.a.wait_accepted(said.await.unwrap(), WAIT).await;
        let seq = seq.unwrap();
        eventually(hears, || async {
            hears.space_info(space).await.unwrap().cursor >= seq
        })
        .await;
    }

    /// The same to the other of that number. Returns the devices they know of Alice then.
    async fn say_to(&self, other: usize, space: SpaceId, notice: &IdentityNotice) -> Vec<DeviceId> {
        let hears = &self.others[other].0.endpoint;
        self.say(space, notice, hears).await;
        devices(&hears.identity_facts(self.alice.principal).await.unwrap())
    }

    async fn submit(&self, record: IdentityRecord) {
        let journaled = self.alice.endpoint.submit_identity_record(&self.a, record);
        journaled.await.unwrap();
    }

    /// A first code for Alice that `signer` signs and dates at `at`.
    async fn bind(&self, code: &RecoveryCode, signer: &SigningKey, at: Timestamp) {
        let binding = binding(self.alice.principal, code, signer, at);
        let change = DeviceSetChange::RecoveryBound { binding };
        self.submit(IdentityRecord::DeviceSet(change)).await;
    }

    /// Alice links another device, and the journal says so.
    async fn link(&mut self, seed: u64) -> Member {
        let facts = self.alice.endpoint.identity_facts(self.alice.principal);
        self.alice.facts = facts.await.unwrap();
        let linked = self.alice.link_device(&self.pki, seed).await;
        let admitted = self.alice.facts.chain.last().unwrap().clone();
        self.submit(IdentityRecord::DeviceSet(DeviceSetChange::Admitted {
            proof: admitted.proof,
            certificate: admitted.certificate,
            signer: admitted.signer,
        }))
        .await;
        linked
    }

    /// `code` recovers Alice to `device`, and the journal says so.
    async fn recover(&self, code: &RecoveryCode, device: &Device) {
        let at = self.pki.now();
        let certificate = device.recovered(self.alice.principal, code, at);
        self.submit(device.announcement(&certificate, code)).await;
    }

    async fn reopen_reader(&mut self, index: usize) {
        let (mut member, client) = self.others.remove(index);
        client.close().await;
        member.reopen(&self.pki).await;
        let client = BrokerClient::start(member.endpoint.clone(), self.broker.connector());
        client.connected(WAIT).await.unwrap();
        self.others.insert(index, (member, client));
    }

    /// What the other of that number knows of Alice after reading her journal.
    async fn read_by(&self, other: usize) -> PrincipalFacts {
        let (member, client) = &self.others[other];
        let read = member.endpoint.sync_member_identities(client);
        read.await.unwrap();
        let facts = member.endpoint.identity_facts(self.alice.principal);
        facts.await.unwrap()
    }

    /// The alerts about recovery codes that Alice's device shows her: each key, and whether it counts.
    async fn alerts(&self) -> Vec<(rtk_crypto::VerifyingKey, bool)> {
        let status = self.alice.endpoint.transparency_status().await.unwrap();
        let codes = status.alerts.into_iter().map(|alert| match alert {
            rtk_kt::MonitorAlert::UnexpectedRecoveryKey { key, counts, .. } => (key, counts),
            other => panic!("{other:?}"),
        });
        codes.collect()
    }

    /// The org declares, in the declaration of that number, how far Alice's controllers are from her
    /// agents.
    async fn declare(&self, generation: u64, separation: ControllerSeparation) {
        let enforcement = rtk_types::EnforcementClass::X0;
        let posture = self
            .pki
            .posture(&self.alice.endpoint, generation, enforcement);
        let mut posture = posture.await.statement;
        posture.declaration.controller_separation = separation;
        for controller in &mut posture.controllers {
            controller.separation = separation;
            controller.on_agent_host = separation == ControllerSeparation::Cc3;
        }
        let declared = Signed::sign(posture, &self.pki.root).unwrap();
        self.alice.endpoint.record_posture(declared).await.unwrap();
    }

    /// Alice accepts `alerts` in a shell of her computer.
    async fn accept_in_shell(
        &self,
        alerts: &[rtk_kt::MonitorAlert],
    ) -> rtk_sdk::Result<rtk_sdk::IdentityOutcome> {
        let endpoint = &self.alice.endpoint;
        let accept = rtk_sdk::identity_ops::IdentityDecision::AcceptAlerts {
            alerts: alerts.to_vec(),
        };
        let proposal = endpoint.prepare_identity_decision(accept).await?;
        self.confirm_in_shell(proposal).await
    }

    /// Alice confirms `proposal` in a shell of her computer.
    async fn confirm_in_shell(
        &self,
        proposal: rtk_types::ProposalId,
    ) -> rtk_sdk::Result<rtk_sdk::IdentityOutcome> {
        let mut shell = common::confirmed(&self.alice, proposal).await.statement;
        shell.channel = rtk_proto::CeremonyChannel::SharedShell;
        let shell = Signed::sign(shell, &self.first_device().0).unwrap();
        let endpoint = &self.alice.endpoint;
        endpoint.confirm_identity(&self.a, proposal, shell).await
    }

    /// When the server recorded `code` in Alice's journal.
    async fn recorded_at(&self, code: &RecoveryCode) -> Timestamp {
        let journal = self.alice.endpoint.identity_notices().await.unwrap();
        let named = journal.iter().find(|entry| {
            matches!(
                rtk_identity::IdentityEvent::from_authority(&entry.event),
                Ok(Some(rtk_identity::IdentityEvent::Record(IdentityRecord::DeviceSet(
                    DeviceSetChange::RecoveryBound { binding },
                )))) if binding.statement.key == code.verifying_key()
            )
        });
        named.unwrap().receipt.statement.sequenced_at
    }

    /// The key of Alice's first device, and when that became one.
    fn first_device(&self) -> (SigningKey, Timestamp) {
        let key = rtk_crypto::KeyStore::signing_key(&*self.alice.keystore, rtk_sdk::DEVICE_KEY);
        let since = self.alice.facts.chain[0].certificate.statement.issued_at;
        (key.unwrap().unwrap(), since)
    }
}

fn binding(
    principal: PrincipalId,
    code: &RecoveryCode,
    signer: &SigningKey,
    at: Timestamp,
) -> Signed<rtk_sdk::RecoveryBinding> {
    let binding = rtk_sdk::RecoveryBinding {
        principal,
        key: code.verifying_key(),
        bound_at: at,
    };
    Signed::sign(binding, signer).unwrap()
}

fn other_code(seed: u64) -> RecoveryCode {
    RecoveryCode::generate(&mut SeededRng::from_u64(seed))
}

/// §4.6: whoever met a person before their first recovery code learns it from their journal, and
/// accepts the device they recover with it. So does somebody who was away for all of that, and reads
/// the code and the recovery together.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn whoever_met_a_person_before_their_first_code_accepts_their_recovery() {
    logged();
    let mut met = Met::new([9_531, 9_532, 9_533]).await;
    let (away, client) = met.others.pop().unwrap();
    client.close().await;
    let code = with_code(&mut met.alice).await;
    assert_eq!(met.read_by(0).await.recovery_key, None);
    let journaled = met.alice.endpoint.journal_first_code(&met.a).await;
    assert!(journaled.unwrap());
    assert_eq!(
        met.read_by(0).await.recovery_key,
        Some(code.verifying_key())
    );

    let new = Device::new(41);
    met.recover(&code, &new).await;
    let recovered = [met.alice.device, new.id];
    assert_eq!(devices(&met.read_by(0).await), recovered);
    let back = BrokerClient::start(away.endpoint.clone(), met.broker.connector());
    back.connected(WAIT).await.unwrap();
    let before = away.endpoint.identity_facts(met.alice.principal).await;
    assert_eq!(before.unwrap().recovery_key, None);
    met.others.push((away, back));
    assert_eq!(devices(&met.read_by(1).await), recovered);
    assert!(met.alerts().await.is_empty(), "she made the code herself");
    // Nobody who accepted it says for good that it does not count.
    let lines = ignored(met.alice.principal, new.id);
    let wrong = |line: &String| !line.contains("not read as far");
    assert!(!lines.iter().any(wrong), "{lines:?}");
}

/// §4.6: Bob knows of Alice's phone before her journal says so, and that says so only after her
/// recovery. When he has read all of it he accepts the recovery, and he never said that it does not
/// count.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_recovery_is_judged_when_the_journal_is_read() {
    logged();
    let mut met = Met::new([9_535, 9_536]).await;
    let code = with_code(&mut met.alice).await;
    let journaled = met.alice.endpoint.journal_first_code(&met.a).await;
    assert!(journaled.unwrap());
    let phone = met.alice.link_device(&met.pki, 9_537).await;
    let shown = met.others[0]
        .0
        .endpoint
        .record_principal(met.alice.facts.clone());
    shown.await.unwrap();

    // The phone is in no space yet, so Bob hears of what it journals from the journal alone.
    let p = BrokerClient::start(phone.endpoint.clone(), met.broker.connector());
    p.connected(WAIT).await.unwrap();
    let new = Device::new(50);
    let certificate = new.recovered(met.alice.principal, &code, met.pki.now());
    let admitted = met.alice.facts.chain[1].clone();
    let admitted = IdentityRecord::DeviceSet(DeviceSetChange::Admitted {
        proof: admitted.proof,
        certificate: admitted.certificate,
        signer: admitted.signer,
    });
    for record in [new.announcement(&certificate, &code), admitted] {
        let journaled = phone.endpoint.submit_identity_record(&p, record).await;
        journaled.unwrap();
    }
    assert!(devices(&met.read_by(0).await).contains(&new.id));
    let lines = ignored(met.alice.principal, new.id);
    assert!(lines.is_empty(), "{lines:?}");
}

/// §4.6: the first code in the journal is the one. Another that calls itself the first and is dated
/// before it changes nothing, and Alice is shown it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_second_first_code_is_never_accepted() {
    let mut met = Met::new([9_541, 9_542]).await;
    let code = with_code(&mut met.alice).await;
    let journaled = met.alice.endpoint.journal_first_code(&met.a).await;
    assert!(journaled.unwrap());
    let (key, since) = met.first_device();
    let second = other_code(9_543);
    met.bind(&second, &key, since).await;
    assert_eq!(met.alerts().await, [(second.verifying_key(), false)]);

    let (thief, new) = (Device::new(42), Device::new(43));
    met.recover(&second, &thief).await;
    let held = met.read_by(0).await;
    assert_eq!(held.recovery_key, Some(code.verifying_key()));
    assert_eq!(devices(&held), [met.alice.device]);
    met.recover(&code, &new).await;
    assert_eq!(devices(&met.read_by(0).await), [met.alice.device, new.id]);
}

/// §4.6: somebody was told another code than Alice's journal names, by whoever has her first device.
/// Only the journaled code recovers Alice, even for someone told a different one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_code_told_in_private_recovers_nobody_when_the_journal_names_another() {
    let mut met = Met::new([9_551]).await;
    let told = other_code(9_552);
    met.told(9_553, &told).await;

    let named = with_code(&mut met.alice).await;
    let journaled = met.alice.endpoint.journal_first_code(&met.a).await;
    assert!(journaled.unwrap());
    met.recover(&told, &Device::new(44)).await;
    let held = met.read_by(0).await;
    assert_eq!(held.recovery_key, Some(named.verifying_key()));
    assert_eq!(devices(&held), [met.alice.device]);
    let new = Device::new(45);
    met.recover(&named, &new).await;
    assert_eq!(devices(&met.read_by(0).await), [met.alice.device, new.id]);
}

/// §4.6: Bob and Carol were told the same code of Alice's. Her journal names another, or that one, or
/// none, and then a recovery with the code. Bob hears of the recovery in their space before he reads
/// the journal, and it counts for him only from then on. Carol reads first. Both know the same devices.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_recovery_counts_alike_whether_the_space_or_the_journal_says_it_first() {
    let told = other_code(9_621);
    let named = [Some(other_code(9_622)), Some(other_code(9_621)), None];
    for (seed, named) in [9_630, 9_640, 9_650].into_iter().zip(named) {
        let mut met = Met::new([seed]).await;
        let principal = met.alice.principal;
        let spaces = [
            met.told(seed + 1, &told).await,
            met.told(seed + 2, &told).await,
        ];
        let (key, since) = met.first_device();
        let mut journal = Vec::new();
        if let Some(code) = &named {
            let binding = binding(principal, code, &key, since);
            let bound = IdentityRecord::DeviceSet(DeviceSetChange::RecoveryBound { binding });
            journal.push(journaled(&met.pki, 2, met.pki.now(), bound));
        }
        let new = Device::new(53);
        let certificate = new.recovered(principal, &told, met.pki.now());
        let recovery = new.announcement(&certificate, &told);
        let recovery = journaled(&met.pki, 4, met.pki.now(), recovery);
        journal.push(recovery.clone());

        let heard = met.say_to(0, spaces[0], &recovery).await;
        met.broker.keep_journal(journal);
        let bob = [heard, devices(&met.read_by(0).await)];
        let read = devices(&met.read_by(1).await);
        let carol = [read, met.say_to(1, spaces[1], &recovery).await];

        let alone = vec![met.alice.device];
        let counts = named.is_none_or(|code| code.verifying_key() == told.verifying_key());
        let after = if counts {
            vec![met.alice.device, new.id]
        } else {
            alone.clone()
        };
        assert_eq!(bob, [alone, after.clone()], "heard first");
        assert_eq!(carol, [after.clone(), after], "read first");
    }
}

/// §4.6: whoever has the key of Alice's first device told Bob another code than her journal names, and
/// of a device that the journal does not name before the recovery. That makes the code no better: for
/// everybody else the one in the journal is the first.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_told_with_a_code_does_not_make_the_code_count() {
    let mut met = Met::new([9_661]).await;
    let (key, since) = met.first_device();
    let phone = met.alice.link_device(&met.pki, 9_662).await;
    let told = other_code(9_663);
    met.told(9_664, &told).await;
    met.bind(&other_code(9_665), &key, since).await;
    met.recover(&told, &Device::new(54)).await;
    let own = [met.alice.device, phone.device];
    assert_eq!(devices(&met.read_by(0).await), own);
    let admitted = met.alice.facts.chain[1].clone();
    met.submit(IdentityRecord::DeviceSet(DeviceSetChange::Admitted {
        proof: admitted.proof,
        certificate: admitted.certificate,
        signer: admitted.signer,
    }))
    .await;
    assert_eq!(devices(&met.read_by(0).await), own);
}

/// §4.6: Alice's journal has a recovery, a change of her code and the removal of her phone. In one, the
/// recovery is made with the code she changed to. In the other the recovery stands before that change
/// and used the code up, so the change counts for nothing. A second recovery at the end is made with the
/// code that does not count, and lets nobody in. Whoever hears of the first three in their space, in
/// whatever order, and then reads the journal knows the same as somebody who only read it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn whoever_reads_the_journal_knows_the_same_whatever_they_heard_before() {
    let orders: [&[usize]; 8] = [
        &[],
        &[2],
        &[0, 1, 2],
        &[0, 2, 1],
        &[1, 0, 2],
        &[1, 2, 0],
        &[2, 0, 1],
        &[2, 1, 0],
    ];
    for (seed, change_first) in [(9_710, true), (9_730, false)] {
        let mut met = Met::new([seed]).await;
        let principal = met.alice.principal;
        let phone = met.alice.link_device(&met.pki, seed + 1).await;
        let (code, next) = (other_code(9_750), other_code(9_751));
        let mut spaces = Vec::new();
        for other in 0..orders.len() as u64 {
            spaces.push(met.told(seed + 2 + other, &code).await);
        }

        // No two changes share a date.
        let now = async || {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            met.pki.now()
        };
        let (key, _) = met.first_device();
        let new = Device::new(55);
        let recovery = async |code: &RecoveryCode| {
            new.announcement(&new.recovered(principal, code, now().await), code)
        };
        let early = if change_first {
            None
        } else {
            Some(recovery(&code).await)
        };
        let rotation = RecoveryKeyRotation {
            role: None,
            controllers: None,
            backup_key: None,
            principal,
            new_key: next.verifying_key(),
            rotated_at: now().await,
            old_key: Some(code.verifying_key()),
        };
        let change = IdentityRecord::DeviceSet(DeviceSetChange::RecoveryRotated {
            device_signature: key
                .sign(DEVICE_SET_RECOVERY_KEY_ROTATION, &rotation)
                .unwrap(),
            rotation: signed(rotation, &code),
            signer: key.verifying_key(),
        });
        let removal = rtk_identity::DeviceSetRemoval {
            ground: None,
            principal,
            device: phone.device,
            removed_at: now().await,
        };
        let removal = IdentityRecord::DeviceSet(DeviceSetChange::Removed {
            removal: Signed::sign(removal, &key).unwrap(),
            signer: key.verifying_key(),
        });
        let (records, spent) = match early {
            Some(recovery) => ([recovery, change, removal], &next),
            None => ([change, removal, recovery(&next).await], &code),
        };
        let second = Device::new(56);
        let second = second.announcement(&second.recovered(principal, spent, now().await), spent);
        let mut journal = Vec::new();
        let linked = IdentityRecord::DeviceSet(admitted(phone.facts.chain[1].clone()));
        let records = std::iter::once(linked).chain(records).chain([second]);
        for (index, record) in records.enumerate() {
            let position = 2 * (index as u64 + 1);
            journal.push(journaled(&met.pki, position, now().await, record));
        }

        for (other, order) in orders.iter().enumerate() {
            for index in *order {
                // The numbers leave out the entry that has the phone.
                let heard = &journal[index + 1];
                let heard = met.say_to(other, spaces[other], heard).await;
                assert_eq!(heard, [met.alice.device, phone.device], "{order:?}");
            }
        }
        met.broker.keep_journal(journal);
        for (other, order) in orders.iter().enumerate() {
            let held = met.read_by(other).await;
            let recovered = [met.alice.device, phone.device, new.id];
            assert_eq!(devices(&held), recovered, "{change_first} {order:?}");
            let changes = held.recovery_changes.len();
            let changed = (held.removals.len(), changes);
            assert_eq!(changed, (1, 1 + usize::from(change_first)), "{order:?}");
        }
    }
}

/// §4.5, §4.6, §12.9: Alice's first device and her code settle that her phone goes. The removal alone
/// follows in her journal, and then a new key of that device. Whoever hears of these first holds the new
/// code all the same, so Alice's next recovery counts for them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_removal_heard_of_before_its_settlement_does_not_keep_the_old_code() {
    let orders: [&[usize]; 7] = [&[], &[0], &[1], &[2], &[0, 1], &[1, 2], &[2, 1, 0]];
    let mut met = Met::new([9_770]).await;
    let principal = met.alice.principal;
    let phone = met.alice.link_device(&met.pki, 9_771).await;
    let (code, next) = (other_code(9_780), other_code(9_781));
    let mut spaces = Vec::new();
    for other in 0..orders.len() as u64 {
        spaces.push(met.told(9_772 + other, &code).await);
    }

    // No two changes share a date.
    let now = async || {
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        met.pki.now()
    };
    let (key, _) = met.first_device();
    let consent = rtk_identity::DeviceSetRecoveryRemoval {
        role: None,
        principal,
        device: phone.device,
        removed_at: now().await,
    };
    let rotation = RecoveryKeyRotation {
        role: None,
        controllers: None,
        backup_key: None,
        principal,
        new_key: next.verifying_key(),
        rotated_at: now().await,
        old_key: Some(code.verifying_key()),
    };
    let removal = rtk_identity::DeviceSetRemoval {
        ground: None,
        principal,
        device: phone.device,
        removed_at: now().await,
    };
    let removal = Signed::sign(removal, &key).unwrap();
    let settlement = rtk_identity::RecoverySettlement {
        removal: removal.clone(),
        signer: key.verifying_key(),
        consent: signed(consent, &code),
        device_signature: key
            .sign(DEVICE_SET_RECOVERY_KEY_ROTATION, &rotation)
            .unwrap(),
        rotation: signed(rotation, &code),
    };
    let (first, own) = (met.alice.device, device_key(67));
    let rotated = DeviceKeyRotation::sign(principal, first, &key, &own, now().await).unwrap();
    let new = Device::new(66);
    let records = [
        IdentityRecord::DeviceSet(admitted(phone.facts.chain[1].clone())),
        IdentityRecord::Settlement(Box::new(settlement)),
        IdentityRecord::DeviceSet(DeviceSetChange::Removed {
            removal,
            signer: key.verifying_key(),
        }),
        IdentityRecord::DeviceSet(DeviceSetChange::KeyRotated {
            principal,
            rotation: rotated,
        }),
        new.announcement(&new.recovered(principal, &next, now().await), &next),
    ];
    let mut journal = Vec::new();
    for (index, record) in records.into_iter().enumerate() {
        let position = 2 * (index as u64 + 1);
        journal.push(journaled(&met.pki, position, now().await, record));
    }
    // The numbers leave out the entry that has the phone.
    for (other, order) in orders.iter().enumerate() {
        for index in *order {
            let heard = &journal[index + 1];
            met.say_to(other, spaces[other], heard).await;
        }
    }
    met.broker.keep_journal(journal);
    for (other, order) in orders.iter().enumerate() {
        let held = met.read_by(other).await;
        let all = [met.alice.device, phone.device, new.id];
        assert_eq!(devices(&held), all, "{order:?}");
        let changed = (held.removals.len(), held.recovery_changes.len());
        assert_eq!(changed, (1, 2), "{order:?}");
        assert_eq!(held.rotations.len(), 1, "{order:?}");
    }
}

/// §4.5, §4.6: the same where Bob hears of much that stands behind the recovery first: a change of the
/// code, a removal, a new key of the device that signed the removal, and one more device. The recovery
/// counts, the change does not, and the removed device stays out.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_recovery_read_late_brings_no_removed_device_back() {
    let mut met = Met::new([9_760]).await;
    let principal = met.alice.principal;
    let (key, _) = met.first_device();
    let [phone, tablet, desk] = [61, 62, 63].map(Device::new);
    let admitted_by = Admitter::Device(met.alice.device);
    let linked = |device: &Device, at| {
        let certificate = device.certificate(principal, admitted_by, at);
        {
            let certificate = Signed::sign(certificate, &key).unwrap();
            ChainEntry {
                proof: rtk_identity::DeviceProof::direct(&certificate, &device.key).unwrap(),
                certificate,
                signer: key.verifying_key(),
            }
        }
    };
    let at = met.pki.now();
    let known = [linked(&phone, at), linked(&tablet, at)];
    met.alice.facts.chain.extend(known.clone());
    let code = other_code(9_761);
    let space = met.told(9_762, &code).await;

    let now = async || {
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        met.pki.now()
    };
    let new = Device::new(64);
    let certificate = new.recovered(principal, &code, now().await);
    let recovery = new.announcement(&certificate, &code);
    let rotation = RecoveryKeyRotation {
        role: None,
        controllers: None,
        backup_key: None,
        principal,
        new_key: other_code(9_763).verifying_key(),
        rotated_at: now().await,
        old_key: Some(code.verifying_key()),
    };
    let change = DeviceSetChange::RecoveryRotated {
        device_signature: key
            .sign(DEVICE_SET_RECOVERY_KEY_ROTATION, &rotation)
            .unwrap(),
        rotation: signed(rotation, &code),
        signer: key.verifying_key(),
    };
    let removal = rtk_identity::DeviceSetRemoval {
        ground: None,
        principal,
        device: phone.id,
        removed_at: now().await,
    };
    let removal = DeviceSetChange::Removed {
        removal: Signed::sign(removal, &tablet.key).unwrap(),
        signer: tablet.key.verifying_key(),
    };
    let next = device_key(65);
    let rotation =
        DeviceKeyRotation::sign(principal, tablet.id, &tablet.key, &next, now().await).unwrap();
    let rotated = DeviceSetChange::KeyRotated {
        principal,
        rotation,
    };
    let ChainEntry {
        proof,
        certificate,
        signer,
    } = linked(&desk, now().await);
    let admitted = DeviceSetChange::Admitted {
        proof,
        certificate,
        signer,
    };
    let behind = [change, removal, rotated, admitted].map(IdentityRecord::DeviceSet);
    let before = known.map(|entry| IdentityRecord::DeviceSet(self::admitted(entry)));
    let mut journal = Vec::new();
    for (index, record) in before
        .into_iter()
        .chain([recovery])
        .chain(behind)
        .enumerate()
    {
        let position = 2 * (index as u64 + 1);
        journal.push(journaled(&met.pki, position, now().await, record));
    }
    for notice in &journal[3..] {
        met.say_to(0, space, notice).await;
    }
    met.broker.keep_journal(journal);
    let held = met.read_by(0).await;
    // In the order of the journal, whatever Bob heard first.
    let all = [met.alice.device, phone.id, tablet.id, new.id, desk.id];
    assert_eq!(devices(&held), all);
    assert_eq!(held.recovery_changes.len(), 1);
    assert_eq!(held.removals.len(), 1);
    assert_eq!(held.removals[0].removal.statement.device, phone.id);
}

/// §4.6: Alice's phone hears of a recovery in a space before it has read their journal as far. It shows
/// the recovery at once, and she can object. The device is one of hers only once the journal is read.
/// Bob withholds her high-risk rights from when he hears of it too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_recovery_heard_of_early_can_be_objected_to_at_once() {
    let mut met = Met::new([9_681]).await;
    let principal = met.alice.principal;
    let code = with_code(&mut met.alice).await;
    let with_bob = met.told(9_682, &code).await;
    let phone = met.alice.link_device(&met.pki, 9_683).await;
    let own = [met.alice.device, phone.device];
    let p = BrokerClient::start(phone.endpoint.clone(), met.broker.connector());
    p.connected(WAIT).await.unwrap();
    let alice = &met.alice.endpoint;
    let kind = SpaceKind::Solo;
    let notes = alice.create_space(met.pki.template(SpaceTemplate::Solo), kind);
    let notes = notes.await.unwrap();
    join(&met.pki, &met.alice, &met.a, &phone, notes).await;

    let new = Device::new(56);
    let certificate = new.recovered(principal, &code, met.pki.now());
    let linked = IdentityRecord::DeviceSet(admitted(phone.facts.chain[1].clone()));
    let linked = journaled(&met.pki, 2, met.pki.now(), linked);
    let recovery = new.announcement(&certificate, &code);
    let recovery = journaled(&met.pki, 4, met.pki.now(), recovery);
    met.say(notes, &recovery, &phone.endpoint).await;
    let facts = async || phone.endpoint.identity_facts(principal).await.unwrap();
    assert_eq!(devices(&facts().await), own);
    let open = phone.endpoint.pending_controller_changes().await.unwrap();
    let [proposal] = open[..] else {
        panic!("{open:?}");
    };
    phone.endpoint.objection(proposal).await.unwrap();

    assert_eq!(met.say_to(0, with_bob, &recovery).await, own[..1]);
    let bob = &met.others[0].0.endpoint;
    let withheld = bob.high_risk_withheld(principal, met.alice.device);
    assert!(withheld.await.unwrap());

    met.broker.keep_journal(vec![linked, recovery]);
    phone.endpoint.sync_identity(&p).await.unwrap();
    assert_eq!(devices(&facts().await), [own[0], own[1], new.id]);
    let open = phone.endpoint.pending_controller_changes().await.unwrap();
    assert_eq!(open, [proposal]);
    p.close().await;
}

/// §4.6: an identity authority was told another code than Alice's journal names, and heard of the one
/// there before it read the journal as far. It admits nobody by the code it was told, before or after.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_authority_admits_nobody_before_it_read_what_the_journal_names() {
    let mut met = Met::new([9_701]).await;
    let told = other_code(9_702);
    let space = met.told(9_703, &told).await;
    let (key, since) = met.first_device();
    let binding = binding(met.alice.principal, &other_code(9_704), &key, since);
    let bound = IdentityRecord::DeviceSet(DeviceSetChange::RecoveryBound { binding });
    let bound = journaled(&met.pki, 2, met.pki.now(), bound);
    let new = Device::new(58);
    let certificate = new.recovered(met.alice.principal, &told, met.pki.now());
    let IdentityRecord::Recovery {
        announcement,
        code: Some(code),
        ..
    } = new.announcement(&certificate, &told)
    else {
        panic!("no recovery");
    };
    let admission = rtk_identity::RecoveryAdmission {
        certificate,
        rotation: code.rotation,
        device_signature: code.device_signature,
        announcement,
        controllers: None,
    };
    let admit = async || {
        let endpoint = &met.others[0].0.endpoint;
        let key = met.pki.authority_cert.key;
        let admitted = endpoint.admit_recovered_device(admission.clone(), key);
        admitted.await.unwrap_err().outcome()
    };
    met.say_to(0, space, &bound).await;
    assert_eq!(admit().await, Outcome::PolicyInputStale);
    met.broker.keep_journal(vec![bound]);
    met.read_by(0).await;
    assert_eq!(admit().await, Outcome::NotAdmitted);
}

/// §4.6: a device of Alice's that has no session with the broker is handed her journal. There is
/// nothing it could read before what it was given, so a recovery there counts at once.
#[tokio::test]
async fn a_device_that_reads_no_journal_takes_a_recovery_as_it_is_handed_over() {
    let pki = Pki::new(Arc::new(ManualClock::new(SystemClock.now())));
    let mut alice = Member::enroll(&pki, 9_691, PrincipalKind::Human).await;
    let code = with_code(&mut alice).await;
    let new = Device::new(57);
    let certificate = new.recovered(alice.principal, &code, pki.now());
    let recovery = journaled(&pki, 4, pki.now(), new.announcement(&certificate, &code));
    let taken = alice.endpoint.take_identity_notices(vec![recovery]).await;
    taken.unwrap();
    let held = alice.endpoint.identity_facts(alice.principal).await;
    assert_eq!(devices(&held.unwrap()), [alice.device, new.id]);
}

/// §4.6: a member who knows of no code of Alice's is shown her second device together with one. The
/// device counts. The code waits for her journal.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_device_is_known_before_the_code_that_was_shown_with_it() {
    let mut met = Met::new([9_555, 9_556]).await;
    with_code(&mut met.alice).await;
    let phone = met.alice.link_device(&met.pki, 9_557).await;
    assert!(met.alice.facts.recovery_key.is_some());
    let bob = &met.others[0].0.endpoint;
    let shown = bob.record_principal(met.alice.facts.clone()).await;
    shown.unwrap();
    let held = bob.identity_facts(met.alice.principal).await.unwrap();
    assert_eq!(devices(&held), [met.alice.device, phone.device]);
    assert_eq!(held.recovery_key, None);
}

/// §4.6: only the first device binds the first code. What another key signed is no first code, and
/// does not take the place of Alice's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_first_code_signed_by_a_key_that_may_not_is_none() {
    let mut met = Met::new([9_561, 9_562]).await;
    let forged = other_code(9_563);
    let since = met.first_device().1;
    met.bind(&forged, &device_key(45), since).await;
    assert_eq!(met.read_by(0).await.recovery_key, None);

    let code = with_code(&mut met.alice).await;
    let journaled = met.alice.endpoint.journal_first_code(&met.a).await;
    assert!(journaled.unwrap());
    met.recover(&forged, &Device::new(46)).await;
    let held = met.read_by(0).await;
    assert_eq!(held.recovery_key, Some(code.verifying_key()));
    assert_eq!(devices(&held), [met.alice.device]);
}

/// §4.7: Bob has no administrative rights. Carol never reads the revocation journal,
/// and must be able to verify Bob's Remove from the sealed sequence alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn revocation_takes_the_only_administrator_and_a_direct_peer_out() {
    let mut met = Met::new([9_781, 9_782, 9_783]).await;
    let (bob, b) = &met.others[0];
    let carol = &met.others[1].0;
    introduce(bob, carol).await;
    let direct = bob.endpoint.spaces().await.unwrap()[0];
    let team = met
        .alice
        .endpoint
        .create_space(met.pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    for member in [bob, carol] {
        join(&met.pki, &met.alice, &met.a, member, team).await;
    }
    b.read_through(team, WAIT).await.unwrap();
    common::confirm_growth(bob, team).await;
    for space in [direct, team] {
        assert_eq!(
            bob.endpoint
                .remove_device(space, met.alice.device)
                .await
                .unwrap_err()
                .outcome(),
            Outcome::PolicyDenied
        );
    }
    let phone = met.link(9_784).await;
    let signer = rtk_crypto::KeyStore::signing_key(&*phone.keystore, rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap();
    let removal = rtk_identity::DeviceSetRemoval {
        ground: None,
        principal: met.alice.principal,
        device: met.alice.device,
        removed_at: met.pki.now(),
    };
    met.submit(IdentityRecord::DeviceSet(DeviceSetChange::Removed {
        removal: Signed::sign(removal, &signer).unwrap(),
        signer: phone.endpoint.device_key(),
    }))
    .await;
    met.read_by(0).await;
    let (bob, b) = &met.others[0];
    bob.endpoint.remove_departed(b).await.unwrap();
    let info = bob.endpoint.space_info(direct).await.unwrap();
    assert!(!info.devices.contains(&met.alice.device));
    // Nobody reads it on her side any more, so Bob does not write to her there (§4.6, §6.11).
    let open = bob.endpoint.direct_space(met.alice.principal).await;
    assert_eq!(open.unwrap(), None);
    // Regardless of turn order, Bob can also act immediately.
    if bob
        .endpoint
        .space_info(team)
        .await
        .unwrap()
        .devices
        .contains(&met.alice.device)
    {
        let id = bob
            .endpoint
            .remove_device(team, met.alice.device)
            .await
            .unwrap();
        b.wait_accepted(id, WAIT).await.unwrap();
    }
    let carol = &met.others[1].0.endpoint;
    eventually(carol, || async {
        let info = carol.space_info(team).await.unwrap();
        info.state == rtk_sdk::SpaceState::Active && !info.devices.contains(&met.alice.device)
    })
    .await;
    for (_, client) in met.others {
        client.close().await;
    }
    met.a.close().await;
}

/// §4.6: Alice's first device is stolen when she has a second one and never made a code. The thief
/// signs a first code with it and dates it before the second device. It counts for nobody, whether it
/// is journaled before the device is removed or after, for whoever was there and for whoever was not.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_thiefs_late_code_is_refused_by_every_member() {
    logged();
    let mut met = Met::new([9_571, 9_572, 9_573]).await;
    let (key, since) = met.first_device();
    let phone = met.link(9_574).await;
    let own = [met.alice.device, phone.device];
    assert_eq!(devices(&met.read_by(0).await), own);

    let (early, late) = (other_code(9_575), other_code(9_576));
    met.bind(&early, &key, since).await;
    assert_eq!(met.read_by(0).await.recovery_key, None);
    let signer = rtk_crypto::KeyStore::signing_key(&*phone.keystore, rtk_sdk::DEVICE_KEY);
    let removal = rtk_identity::DeviceSetRemoval {
        ground: None,
        principal: met.alice.principal,
        device: met.alice.device,
        removed_at: met.pki.now(),
    };
    met.submit(IdentityRecord::DeviceSet(DeviceSetChange::Removed {
        removal: Signed::sign(removal, &signer.unwrap().unwrap()).unwrap(),
        signer: phone.endpoint.device_key(),
    }))
    .await;
    met.bind(&late, &key, since).await;
    met.recover(&early, &Device::new(47)).await;
    met.recover(&late, &Device::new(48)).await;
    for other in 0..2 {
        let held = met.read_by(other).await;
        assert_eq!(held.recovery_key, None);
        assert_eq!(devices(&held), own);
        assert_eq!(held.removals.len(), 1);
    }
    // Everybody who ignored one says so and why, and says it once however often they read on.
    met.read_by(1).await;
    for thief in [47, 48] {
        let lines = ignored(met.alice.principal, Device::new(thief).id);
        let late = lines
            .iter()
            .filter(|line| line.contains("journaled after a further device"));
        assert_eq!(late.count(), 2, "{lines:?}");
    }
}

/// §4.6: a member hears of a first code before it read the journal as far. What stands before is not
/// known then, a second device perhaps, so the code waits.
#[tokio::test]
async fn a_first_code_heard_of_out_of_turn_waits_for_the_journal() {
    let pki = Pki::new(Arc::new(ManualClock::new(SystemClock.now())));
    let alice = Member::enroll(&pki, 9_581, PrincipalKind::Human).await;
    let key = rtk_crypto::KeyStore::signing_key(&*alice.keystore, rtk_sdk::DEVICE_KEY);
    let code = other_code(9_582);
    let binding = binding(alice.principal, &code, &key.unwrap().unwrap(), pki.now());
    let bound = IdentityRecord::DeviceSet(DeviceSetChange::RecoveryBound { binding });
    let notice = journaled(&pki, 5, pki.now(), bound);
    let taken = alice.endpoint.take_identity_notices(vec![notice]).await;
    taken.unwrap();
    let held = alice.endpoint.identity_facts(alice.principal).await;
    assert_eq!(held.unwrap().recovery_key, None);
}

/// §4.6, §7.6: somebody has the key of Alice's only device and journals a first code before hers. The
/// others go by that one. She is shown it, and hers never counts. It stays with her until she decided,
/// since nobody would take another in its place, and she can object to a recovery with the foreign one.
/// Where she says that it is her own after all, as after a restore from an older backup, it takes the
/// place of the one made here.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_first_code_that_somebody_else_made_is_shown_to_the_person() {
    let mut met = Met::new([9_591, 9_592]).await;
    let (key, since) = met.first_device();
    with_code(&mut met.alice).await;
    let owned = met.alice.facts.recovery_binding.clone();
    assert!(owned.is_some());
    let foreign = other_code(9_593);
    met.bind(&foreign, &key, since).await;
    let journaled = met.alice.endpoint.journal_first_code(&met.a).await;
    assert!(!journaled.unwrap());
    assert_eq!(met.alerts().await, [(foreign.verifying_key(), true)]);
    let held = met.read_by(0).await;
    assert_eq!(held.recovery_key, Some(foreign.verifying_key()));

    let alice = &met.alice;
    assert_eq!(alice.endpoint.recovery_binding_owed().await.unwrap(), owned);
    let handoff = alice.endpoint.prepare_recovery_handoff().await;
    assert_eq!(handoff.unwrap(), None);
    let next = other_code(9_594).verifying_key();
    let replaced = alice
        .endpoint
        .replace_unreleased_code(&met.a, next, None)
        .await;
    assert!(!replaced.unwrap());
    let alerts = alice.endpoint.transparency_status().await.unwrap().alerts;
    let accept = rtk_sdk::identity_ops::IdentityDecision::AcceptAlerts { alerts };
    let proposal = alice.endpoint.prepare_identity_decision(accept).await;
    let proposal = proposal.unwrap();
    let confirmation = common::confirmed(alice, proposal).await;
    let accepted = alice
        .endpoint
        .confirm_identity(&met.a, proposal, confirmation)
        .await;
    accepted.unwrap();
    assert!(met.alerts().await.is_empty());
    let own = alice.endpoint.identity_facts(alice.principal).await;
    assert_eq!(own.unwrap().recovery_key, Some(foreign.verifying_key()));
    let made = alice.endpoint.unsaved_recovery_code().await.unwrap();
    assert!(made.is_none(), "the one made here is destroyed");
    let journaled = alice.endpoint.journal_first_code(&met.a).await;
    assert!(journaled.unwrap());
}

/// A rotation can name the locally generated public key again. That does
/// not mean the owner has accepted the first signer in this history (§4.6).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rotation_back_to_the_local_key_does_not_clear_the_first_code_alert() {
    let mut met = Met::new([9_601]).await;
    let (key, since) = met.first_device();
    let local = with_code(&mut met.alice).await;
    let foreign = other_code(9_602);
    met.bind(&foreign, &key, since).await;
    let endpoint = &met.alice.endpoint;
    endpoint.sync_identity(&met.a).await.unwrap();
    let rotation = RecoveryKeyRotation {
        role: None,
        controllers: None,
        backup_key: None,
        principal: met.alice.principal,
        new_key: local.verifying_key(),
        rotated_at: met
            .pki
            .now()
            .max(since.saturating_add(DurationMs::from_millis(1))),
        old_key: Some(foreign.verifying_key()),
    };
    met.submit(IdentityRecord::DeviceSet(
        DeviceSetChange::RecoveryRotated {
            device_signature: key
                .sign(DEVICE_SET_RECOVERY_KEY_ROTATION, &rotation)
                .unwrap(),
            rotation: signed(rotation, &foreign),
            signer: key.verifying_key(),
        },
    ))
    .await;
    endpoint.sync_identity(&met.a).await.unwrap();
    assert_eq!(
        endpoint.recovery_signer().await.unwrap(),
        Some(local.verifying_key())
    );
    assert!(endpoint.foreign_first_code().await.unwrap().is_some());
    assert!(endpoint.unsaved_recovery_code().await.unwrap().is_none());
    assert!(endpoint.prepare_recovery_handoff().await.unwrap().is_none());
    assert!(
        !endpoint
            .replace_unreleased_code(&met.a, other_code(9_603).verifying_key(), None)
            .await
            .unwrap()
    );
}

/// §4.6: somebody recovers with the code of theirs that Alice's journal goes by, while her computer
/// keeps the one it made. The others take the device on. She sees the recovery all the same, and her
/// objection counts for them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_person_objects_to_a_recovery_with_a_code_that_is_not_theirs() {
    let mut met = Met::new([9_595, 9_596]).await;
    let (key, since) = met.first_device();
    with_code(&mut met.alice).await;
    let foreign = other_code(9_597);
    met.bind(&foreign, &key, since).await;
    let thief = Device::new(52);
    met.recover(&foreign, &thief).await;
    assert!(devices(&met.read_by(0).await).contains(&thief.id));

    let alice = &met.alice;
    alice.endpoint.sync_identity(&met.a).await.unwrap();
    assert_eq!(met.alerts().await, [(foreign.verifying_key(), true)]);
    let known = alice.endpoint.identity_events(alice.principal).await;
    let known = known.unwrap().recoveries;
    let [recovery] = &known[..] else {
        panic!("{known:?}");
    };
    assert_eq!(recovery.announcement.statement.device, Some(thief.id));
    let digest = recovery.event.as_ref().unwrap().digest().unwrap();
    let objected = alice
        .endpoint
        .veto_as_device(&met.a, rtk_sdk::proposal_id(&digest))
        .await;
    objected.unwrap();
    met.read_by(0).await;
    let bob = &met.others[0].0.endpoint;
    let seen = bob.identity_events(alice.principal).await.unwrap();
    assert_eq!(
        seen.recoveries[0].state,
        rtk_identity::RecoveryState::Vetoed
    );
}

/// §4.6, §20.1: Alice has one computer, which her agents reach, and her journal goes by a code that
/// was not made there. She reads when it was recorded and what it does. No shell accepts it, whether
/// she has a device that decides or not, because an agent could do that alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nobody_accepts_a_code_in_a_shell() {
    let met = Met::new([9_641]).await;
    let (key, since) = met.first_device();
    let written = other_code(30);
    met.bind(&written, &key, since).await;
    met.alice.endpoint.sync_identity(&met.a).await.unwrap();
    let alice = &met.alice.endpoint;
    let code = alice.transparency_status().await.unwrap().alerts;
    assert_eq!(met.alerts().await, [(written.verifying_key(), true)]);
    let read = rtk_sdk::describe_alert(&code[0]);
    let recorded = met.recorded_at(&written).await.rfc3339();
    for told in [&*recorded, "takes effect", "check-code", "Do not accept"] {
        assert!(read.contains(told), "{told}: {read}");
    }
    for (generation, separation) in [
        (2, ControllerSeparation::Cc3),
        (3, ControllerSeparation::Cc1),
    ] {
        met.declare(generation, separation).await;
        let refused = met.accept_in_shell(&code).await;
        assert_eq!(refused.unwrap_err().outcome(), Outcome::SeparationRequired);
    }
    assert_eq!(alice.transparency_status().await.unwrap().alerts, code);
}

/// §20.1: once Alice had a device that her agents cannot reach, a shell links no other for her. That
/// holds also where only her org said so of that device, and it was removed since or its declaration
/// ran out.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_separate_device_that_is_gone_still_counts() {
    let mut met = Met::new([9_741]).await;
    met.declare(2, ControllerSeparation::Cc3).await;
    let had = async |met: &Met| met.alice.endpoint.had_separate_device().await.unwrap();
    let phone = met.link(9_742).await;
    assert!(!had(&met).await);
    let enforcement = rtk_types::EnforcementClass::X0;
    let posture = met.pki.posture(&phone.endpoint, 1, enforcement).await;
    met.alice.endpoint.record_posture(posture).await.unwrap();
    assert!(had(&met).await);
    let (key, _) = met.first_device();
    let removal = rtk_identity::DeviceSetRemoval {
        ground: None,
        principal: met.alice.principal,
        device: phone.device,
        removed_at: met.pki.now().saturating_add(DurationMs::from_millis(1)),
    };
    met.submit(IdentityRecord::DeviceSet(DeviceSetChange::Removed {
        removal: Signed::sign(removal, &key).unwrap(),
        signer: key.verifying_key(),
    }))
    .await;
    let facts = met.alice.endpoint.identity_facts(met.alice.principal).await;
    assert_eq!(facts.unwrap().removals.len(), 1);
    assert!(had(&met).await);

    let met = Met::new([9_751]).await;
    met.declare(2, ControllerSeparation::Cc3).await;
    assert!(!had(&met).await);
    let mut posture = met.pki.posture(&met.alice.endpoint, 3, enforcement).await;
    posture.statement.expires = met.pki.now().saturating_add(DurationMs::from_millis(2_000));
    let posture = Signed::sign(posture.statement, &met.pki.root).unwrap();
    met.alice.endpoint.record_posture(posture).await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(2_100)).await;
    assert!(had(&met).await);
}

/// §20.1: a device that decides for Alice is in her journal, and her computer has not read that yet.
/// Before its shell links another one it reads the journal, and then it does not link it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_shell_reads_the_journal_before_it_links_a_device() {
    let mut met = Met::new([9_761]).await;
    met.declare(2, ControllerSeparation::Cc3).await;
    let phone = met.link(9_762).await;
    let p = BrokerClient::start(phone.endpoint.clone(), met.broker.connector());
    p.connected(WAIT).await.unwrap();
    let principal = met.alice.principal;
    let keys = common::controller_keys(principal).into();
    let host = rtk_identity::HostMark::default();
    let standing = phone.endpoint.standing_for(principal, host, keys).await;
    let standing = IdentityRecord::DeviceStanding(standing.unwrap());
    let stated = phone.endpoint.submit_identity_record(&p, standing).await;
    stated.unwrap();
    let alice = &met.alice.endpoint;
    assert!(!alice.had_separate_device().await.unwrap());

    let place = tempfile::tempdir().unwrap();
    let store = rtk_store::EndpointStore::open(place.path().join("endpoint.db")).unwrap();
    let keystore = Arc::new(rtk_crypto::MemoryKeyStore::new());
    let other = rtk_sdk::Endpoint::create(store, met.pki.config(keystore, 9_763)).await;
    let invitation = alice.link_invitation().await.unwrap();
    let offer = other.unwrap().link_offer(invitation.clone()).await;
    let proposed = alice.propose_link(invitation, offer.unwrap().0).await;
    let rtk_sdk::LinkProposal::Pending(proposal) = proposed.unwrap() else {
        panic!("nobody confirmed the link yet");
    };
    let refused = met.confirm_in_shell(proposal).await;
    assert_eq!(refused.unwrap_err().outcome(), Outcome::SeparationRequired);
    let facts = alice.identity_facts(principal).await.unwrap();
    assert_eq!(devices(&facts), [met.alice.device, phone.device]);
}

/// §4.5, §4.6: Alice's only device announces its new key to Bob and is lost before it journals that.
/// Bob, who knew of no code of hers, still takes the code from her journal, and her recovery with it,
/// and keeps the new key.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_change_that_was_never_journaled_does_not_hide_the_code() {
    let mut met = Met::new([9_651, 9_652]).await;
    let code = with_code(&mut met.alice).await;
    let journaled = met.alice.endpoint.journal_first_code(&met.a).await;
    assert!(journaled.unwrap());

    // The server takes nothing for a journal meanwhile, so the new key gets as far as the space.
    met.broker.serve_journal_pages(JournalPage::Genuine);
    let device = met.alice.device;
    let rotate = rtk_sdk::identity_ops::IdentityDecision::RotateDevice { device };
    let proposal = met.alice.endpoint.prepare_identity_decision(rotate).await;
    let proposal = proposal.unwrap();
    let confirmation = common::confirmed(&met.alice, proposal).await;
    let principal = met.alice.principal;
    let bob = &met.others[0].0.endpoint;
    let heard = || async { bob.identity_facts(principal).await.unwrap().rotations.len() == 1 };
    tokio::select! {
        _ = met.alice.endpoint.confirm_identity(&met.a, proposal, confirmation) => {}
        () = eventually(bob, heard) => {}
    }
    eventually(bob, heard).await;
    let before = bob.identity_facts(principal).await.unwrap();
    assert_eq!(before.recovery_key, None);
    met.broker.serve_journal_pages(JournalPage::Kept);

    let new = Device::new(51);
    met.recover(&code, &new).await;
    let held = met.read_by(0).await;
    assert_eq!(held.recovery_key, Some(code.verifying_key()));
    assert_eq!(held.rotations, before.rotations);
    assert!(devices(&held).contains(&new.id));
}

/// A pending rotation is already in the journal. The device still uses
/// its installed key until a session opens with the next one (§4.5).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_local_ceremony_uses_the_installed_key_until_the_switch() {
    let met = Met::new([9_654]).await;
    let alice = &met.alice;
    let endpoint = &alice.endpoint;
    let setup = endpoint.prepare_recovery_handoff().await.unwrap().unwrap();
    assert!(endpoint.journal_first_code(&met.a).await.unwrap());
    let rotate = rtk_sdk::identity_ops::IdentityDecision::RotateDevice {
        device: alice.device,
    };
    let proposal = endpoint.prepare_identity_decision(rotate).await.unwrap();
    let confirmation = common::confirmed(alice, proposal).await;
    endpoint
        .confirm_identity(&met.a, proposal, confirmation)
        .await
        .unwrap();
    let changes = endpoint.device_rotations(alice.principal).await.unwrap();
    assert_eq!(changes[0].old_key, endpoint.device_key());
    let confirmation = common::confirmed(alice, setup).await;
    let code = endpoint.take_recovery_handoff(confirmation).await.unwrap();
    assert_eq!(
        RecoveryCode::from_bytes(&code).unwrap().verifying_key(),
        endpoint.recovery_signer().await.unwrap().unwrap()
    );
}

/// §4.6: a server that takes the first code and does not show it in the journal has not recorded it.
/// Nobody would ever accept that code, so no further device is let in on it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_code_that_the_server_does_not_record_lets_no_device_in() {
    let mut met = Met::new([9_595]).await;
    met.broker.serve_journal_pages(JournalPage::Withheld);
    with_code(&mut met.alice).await;
    for _ in 0..2 {
        let journaled = met.alice.endpoint.journal_first_code(&met.a).await;
        assert_eq!(journaled.unwrap_err().outcome(), Outcome::PolicyInputStale);
    }
    met.broker.serve_journal_pages(JournalPage::Kept);
    let journaled = met.alice.endpoint.journal_first_code(&met.a).await;
    assert!(journaled.unwrap());
}

/// §4.6: Alice makes a code, links a phone, changes the code, and then removes the phone or links a
/// tablet as well. Bob reads all that in their space before he reads her journal, and knows of no
/// code of hers until then. He comes to the same history as Carol, who read each change when it was
/// made, so he takes the code that Alice has on paper.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_who_was_away_takes_every_change_in_the_order_of_the_journal() {
    for (seed, removed) in [(9_610, false), (9_600, true)] {
        let mut met = Met::new([seed, seed + 1, seed + 2]).await;
        let principal = met.alice.principal;
        let (bob, client) = met.others.remove(0);
        client.close().await;
        let first = with_code(&mut met.alice).await;
        let journaled = met.alice.endpoint.journal_first_code(&met.a).await;
        assert!(journaled.unwrap());
        met.read_by(0).await;
        let phone = met.link(seed + 3).await;
        met.read_by(0).await;

        let (key, _) = met.first_device();
        let second = other_code(seed + 4);
        let rotation = RecoveryKeyRotation {
            role: None,
            controllers: None,
            backup_key: None,
            principal,
            new_key: second.verifying_key(),
            rotated_at: met.pki.now(),
            old_key: Some(first.verifying_key()),
        };
        let device_signature = key.sign(DEVICE_SET_RECOVERY_KEY_ROTATION, &rotation);
        met.submit(IdentityRecord::DeviceSet(
            DeviceSetChange::RecoveryRotated {
                rotation: signed(rotation, &first),
                device_signature: device_signature.unwrap(),
                signer: key.verifying_key(),
            },
        ))
        .await;
        met.read_by(0).await;
        if removed {
            let removal = rtk_identity::DeviceSetRemoval {
                ground: None,
                principal,
                device: phone.device,
                removed_at: met.pki.now().saturating_add(DurationMs::from_millis(1)),
            };
            met.submit(IdentityRecord::DeviceSet(DeviceSetChange::Removed {
                removal: Signed::sign(removal, &key).unwrap(),
                signer: key.verifying_key(),
            }))
            .await;
        } else {
            met.link(seed + 5).await;
        }

        let back = BrokerClient::start(bob.endpoint.clone(), met.broker.connector());
        back.connected(WAIT).await.unwrap();
        eventually(&bob.endpoint, || async {
            let heard = bob.endpoint.identity_notices_of(principal).await;
            heard.unwrap().len() == 4
        })
        .await;
        met.others.push((bob, back));
        let (carol, bob) = (met.read_by(0).await, met.read_by(1).await);
        assert_eq!(carol.recovery_changes.len(), 1);
        assert_eq!(bob.recovery_key, Some(first.verifying_key()));
        assert_eq!(bob.recovery_changes, carol.recovery_changes);
        assert_eq!(bob.chain, carol.chain);
        assert_eq!(bob.removals, carol.removals);

        let new = Device::new(49);
        met.recover(&second, &new).await;
        for other in 0..2 {
            assert!(devices(&met.read_by(other).await).contains(&new.id));
        }
    }
}

/// Somebody recovers with a stolen code of Alice's and removes her device. She is in spaces of Bob's,
/// and a third member, whose turn in a round comes before hers, is in the first of them.
struct Stolen {
    pki: Pki,
    broker: common::SqliteBroker,
    alice: Member,
    bob: Member,
    a: BrokerClient,
    b: BrokerClient,
    carol: (Member, BrokerClient),
    spaces: Vec<rtk_types::SpaceId>,
    recovery: rtk_sdk::IdentityNotice,
    /// It stands ahead of the removal, which then counts for nothing.
    objection: rtk_sdk::IdentityNotice,
    removal: rtk_sdk::IdentityNotice,
}
impl Stolen {
    async fn from_spaces(spaces: usize) -> Self {
        let pki = common::system_pki();
        let broker = pki.sqlite_broker();
        broker.keep_journal(Vec::new());
        let bob = Member::enroll(&pki, 9_542, PrincipalKind::Agent).await;
        let mut alice = Member::enroll(&pki, 9_541, PrincipalKind::Agent).await;
        let mut carol = Member::enroll(&pki, 9_543, PrincipalKind::Agent).await;
        if alice.principal < carol.principal {
            std::mem::swap(&mut alice, &mut carol);
        }
        let code = with_code(&mut alice).await;
        let client = async |member: &Member| {
            let client = BrokerClient::start(member.endpoint.clone(), broker.connector());
            client.connected(WAIT).await.unwrap();
            client
        };
        let (a, b, c) = (
            client(&alice).await,
            client(&bob).await,
            client(&carol).await,
        );
        for (one, other) in [(&alice, &bob), (&carol, &bob), (&alice, &carol)] {
            introduce(one, other).await;
        }
        let mut shared = Vec::new();
        for _ in 0..spaces {
            let template = pki.template(SpaceTemplate::Swarm);
            let space = bob.endpoint.create_space(template, SpaceKind::Group).await;
            let space = space.unwrap();
            join(&pki, &bob, &b, &alice, space).await;
            shared.push(space);
        }
        join(&pki, &bob, &b, &carol, shared[0]).await;
        for member in [&alice, &bob] {
            let acknowledged = member.endpoint.acknowledge_membership(shared[0], None);
            acknowledged.await.unwrap();
        }

        let thief = Device::new(41);
        let recovered_at = pki.now();
        let certificate = thief.recovered(alice.principal, &code, recovered_at);
        let recovery = thief.announcement(&certificate, &code);
        let recovery = journaled(&pki, 1, recovered_at, recovery);
        let objection = objection(&certificate, recovered_at, &key_of(&alice));
        let objection = journaled(&pki, 2, pki.now(), objection);
        let removal = removed_by(&pki, 3, &alice, &thief).await;
        Self {
            pki,
            broker,
            alice,
            bob,
            a,
            b,
            carol: (carol, c),
            spaces: shared,
            recovery,
            objection,
            removal,
        }
    }
    /// Bob hears of `notices` in their space, wherever they stand in the journal.
    async fn hear(&self, notices: &[&rtk_sdk::IdentityNotice]) {
        let (bob, space) = (&self.bob.endpoint, self.spaces[0]);
        let thread = bob.space_info(space).await.unwrap().main_thread;
        for notice in notices {
            let control = ControlPayload::Domain {
                name: "rtk-sdk.identity".into(),
                body: rtk_codec::to_vec(notice).unwrap(),
            };
            let notice = Compose::new(space, thread, Payload::Control(control));
            let id = self.alice.endpoint.send(notice).await.unwrap();
            let seq = self.a.wait_accepted(id, WAIT).await.unwrap();
            let heard = async || bob.space_info(space).await.unwrap().cursor >= seq;
            eventually(bob, heard).await;
        }
    }
    /// Whether Bob holds a removal of Alice's device.
    async fn is_removed(&self) -> bool {
        let facts = self.bob.endpoint.identity_facts(self.alice.principal).await;
        let removals = facts.unwrap().removals;
        let mut removals = removals.iter().map(|held| &held.removal.statement);
        removals.any(|removal| removal.device == self.alice.device)
    }
    /// In how many of the spaces Alice's device is.
    async fn is_in(&self) -> usize {
        let mut inside = 0;
        for space in &self.spaces {
            let info = self.bob.endpoint.space_info(*space).await.unwrap();
            inside += usize::from(info.devices.contains(&self.alice.device));
        }
        inside
    }
    async fn look(&self) {
        self.bob.endpoint.remove_departed(&self.b).await.unwrap();
    }
    async fn round(&self) -> Vec<PrincipalId> {
        self.broker.take_identity_reads();
        self.bob.endpoint.maintain_members(&self.b).await.unwrap();
        self.broker
            .take_identity_reads()
            .into_iter()
            .map(|(principal, ..)| principal)
            .collect()
    }
    async fn close(self) {
        self.a.close().await;
        self.b.close().await;
        self.carol.1.close().await;
    }
}
fn key_of(member: &Member) -> rtk_crypto::SigningKey {
    let key = rtk_crypto::KeyStore::signing_key(&*member.keystore, rtk_sdk::DEVICE_KEY);
    key.unwrap().unwrap()
}
/// The removal of `gone` by its other device `by`, journaled at `position`.
async fn removed_by(
    pki: &Pki,
    position: u64,
    gone: &Member,
    by: &Device,
) -> rtk_sdk::IdentityNotice {
    // A change is dated after what it builds on.
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    let removal = rtk_identity::DeviceSetRemoval {
        ground: None,
        principal: gone.principal,
        device: gone.device,
        removed_at: pki.now(),
    };
    let removal = DeviceSetChange::Removed {
        removal: Signed::sign(removal, &by.key).unwrap(),
        signer: by.key.verifying_key(),
    };
    journaled(pki, position, pki.now(), IdentityRecord::DeviceSet(removal))
}

/// §4.6, §4.7: Bob hears of the recovery and of the removal, and not of the objection between them. He
/// reads Alice's journal before he takes anybody out, and only without an objection there she has to
/// go.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nobody_is_taken_out_of_a_space_for_a_removal_that_may_not_count() {
    for objected in [true, false] {
        let stolen = Stolen::from_spaces(1).await;
        let (recovery, removal) = (&stolen.recovery, &stolen.removal);
        // The current identity layer defers the recovery until its
        // journal position is covered. Only the removal arrives ahead.
        stolen.broker.keep_journal(vec![recovery.clone()]);
        stolen.round().await;
        stolen.hear(&[removal]).await;
        assert!(stolen.is_removed().await);
        assert!(
            stolen
                .bob
                .endpoint
                .departures(stolen.spaces[0])
                .await
                .unwrap()
                .is_empty()
        );
        stolen.round().await;
        assert_eq!(stolen.is_in().await, 1, "for what her journal does not say");

        let mut journal = vec![recovery.clone(), removal.clone()];
        if objected {
            journal.insert(1, stolen.objection.clone());
        }
        stolen.broker.keep_journal(journal);
        stolen.round().await;
        assert_eq!(stolen.is_in().await == 1, objected);
        assert_eq!(stolen.is_removed().await, !objected);
        stolen.close().await;
    }
}

/// The caller can name every space whose membership change did not land (§4.7).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unconfirmed_removals_name_each_remaining_space() {
    let stolen = Stolen::from_spaces(2).await;
    stolen.broker.keep(&[stolen.alice.device]);
    let targets = stolen.spaces.iter().map(|s| (*s, stolen.alice.device));
    let result = stolen
        .bob
        .endpoint
        .take_out_revoked(&stolen.b, targets)
        .await;
    assert_eq!(
        result.left,
        stolen.spaces.iter().copied().collect::<BTreeSet<_>>()
    );
    assert_eq!(stolen.is_in().await, 2);
    stolen.close().await;
}

/// §4.7: the org takes away one device of Alice's by its own word. Her journal holds no removal by her
/// then, so nothing else is waited for. The device it names goes, and no other.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_word_of_the_org_about_one_device_takes_out_that_device_alone() {
    for named in [true, false] {
        let stolen = Stolen::from_spaces(1).await;
        let (pki, alice) = (&stolen.pki, &stolen.alice);
        let device = match named {
            true => alice.device,
            false => Device::new(43).id,
        };
        let expulsion = rtk_identity::Expulsion {
            device: Some(device),
            principal: alice.principal,
            org: pki.org,
            at: pki.now(),
        };
        let word = IdentityRecord::Expulsion {
            expulsion: Signed::sign(expulsion, &pki.authority).unwrap(),
            authority: pki.authority_cert.clone(),
        };
        let word = journaled(pki, 1, pki.now(), word);
        stolen.broker.keep_journal(vec![word]);
        stolen.round().await;
        assert_eq!(stolen.is_in().await == 0, named);
        stolen.close().await;
    }
}

/// §4.7: Alice's journal says twice that her device is removed. What it said first counts for nothing,
/// and Bob read that. He has only heard of the second, and what stands ahead of that he does not know.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_removal_that_was_read_does_not_vouch_for_a_later_one() {
    let stolen = Stolen::from_spaces(1).await;
    let mut journal = vec![
        stolen.recovery.clone(),
        stolen.objection.clone(),
        stolen.removal.clone(),
    ];
    stolen.broker.keep_journal(journal.clone());
    stolen.round().await;
    assert!(!stolen.is_removed().await);

    let (pki, alice, other) = (&stolen.pki, &stolen.alice, Device::new(42));
    let key = key_of(alice);
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    let by = Admitter::Device(alice.device);
    let linked = other.certificate(alice.principal, by, pki.now());
    let certificate = Signed::sign(linked, &key).unwrap();
    let linked = DeviceSetChange::Admitted {
        proof: rtk_identity::DeviceProof::direct(&certificate, &other.key).unwrap(),
        certificate,
        signer: key.verifying_key(),
    };
    let linked = journaled(pki, 4, pki.now(), IdentityRecord::DeviceSet(linked));
    let removal = removed_by(pki, 5, alice, &other).await;
    stolen.hear(&[&linked, &removal]).await;
    assert!(stolen.is_removed().await);
    stolen.look().await;
    assert_eq!(stolen.is_in().await, 1, "for what was not read yet");

    journal.extend([linked, removal]);
    stolen.broker.keep_journal(journal);
    stolen.round().await;
    assert_eq!(stolen.is_in().await, 0);
    stolen.close().await;
}

/// §4.7: Bob holds a removal of Alice's device from elsewhere, and no entry of her journal names it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_removal_that_no_journal_holds_takes_nobody_out() {
    let stolen = Stolen::from_spaces(1).await;
    let (bob, alice) = (&stolen.bob.endpoint, &stolen.alice);
    stolen.broker.keep_journal(vec![stolen.recovery.clone()]);
    stolen.round().await;
    let removal = IdentityEvent::from_authority(&stolen.removal.event);
    let Some(IdentityEvent::Record(IdentityRecord::DeviceSet(DeviceSetChange::Removed {
        removal,
        signer,
    }))) = removal.unwrap()
    else {
        panic!("it is a removal");
    };
    let mut facts = bob.identity_facts(alice.principal).await.unwrap();
    facts.removals.push(rtk_sdk::DeviceRemoval {
        removal,
        signer,
        after_certificates: facts.chain.len(),
        signed_after: None,
    });
    bob.record_principal(facts).await.unwrap();
    assert!(stolen.is_removed().await);
    stolen.round().await;
    assert_eq!(stolen.is_in().await, 1);

    let journal = vec![stolen.recovery.clone(), stolen.removal.clone()];
    stolen.broker.keep_journal(journal);
    stolen.round().await;
    assert_eq!(stolen.is_in().await, 0);
    stolen.close().await;
}

/// §4.7: Alice has to leave four spaces of Bob's, and her journal cannot be read. His device asks for
/// it once in a round, however many spaces wait for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_journal_that_many_spaces_wait_for_is_asked_for_once_a_round() {
    let stolen = Stolen::from_spaces(4).await;
    let (recovery, removal) = (&stolen.recovery, &stolen.removal);
    stolen.hear(&[recovery, removal]).await;
    let unreadable = JournalPage::EmptyUnsigned { through: 0 };
    stolen.broker.serve_journal_pages(unreadable);
    let (alice, carol) = (stolen.alice.principal, stolen.carol.0.principal);
    for _ in 0..2 {
        let mut reads = stolen.round().await;
        reads.sort();
        assert_eq!(reads, [carol, alice]);
        assert_eq!(stolen.is_in().await, 4);
    }
    let journal = vec![recovery.clone(), removal.clone()];
    stolen.broker.keep_journal(journal);
    stolen.round().await;
    assert_eq!(stolen.is_in().await, 0);
    stolen.close().await;
}

/// The very next journal reply never arrives during the observation. Nor
/// does the first space's acceptance. Neither can delay the second space.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_committed_page_wakes_every_space_before_the_tail_or_first_acceptance() {
    let stolen = Stolen::from_spaces(2).await;
    let endpoint = &stolen.bob.endpoint;
    let mut spaces = stolen.spaces.clone();
    let order = endpoint.spaces().await.unwrap();
    spaces.sort_by_key(|space| order.iter().position(|s| s == space));
    let first = spaces[0];
    let second = spaces[1];
    let gone = stolen.alice.device;
    stolen
        .broker
        .keep_journal(vec![stolen.recovery.clone(), stolen.removal.clone()]);
    stolen
        .broker
        .hold_answers(stolen.alice.principal, 3, Some(first));
    let during = async {
        eventually(endpoint, || async {
            stolen.broker.held_answers() == 2
                && !endpoint
                    .space_info(second)
                    .await
                    .unwrap()
                    .devices
                    .contains(&gone)
        })
        .await;
        assert!(
            endpoint
                .space_info(first)
                .await
                .unwrap()
                .devices
                .contains(&gone)
        );
        // The shared endpoint cannot launch a competing ordered reader.
        let error = endpoint
            .clone()
            .sync_member_identities(&stolen.b)
            .await
            .unwrap_err();
        assert_eq!(error.outcome(), Outcome::Overloaded);
        stolen.broker.release_answers().await;
    };
    let (_, reads) = tokio::join!(during, stolen.round());
    assert_eq!(
        reads
            .iter()
            .filter(|p| **p == stolen.alice.principal)
            .count(),
        2
    );
    assert_eq!(stolen.is_in().await, 0);
    stolen.close().await;
}

/// An authority read races an older stationary member response. Reopen
/// must resume at the position actually committed by the authority.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_late_member_page_cannot_move_the_authority_cursor_back() {
    use rtk_broker::wire::{AuthorityAccess, IdentityAuthorityAccess};
    let mut stolen = Stolen::from_spaces(1).await;
    let principal = stolen.alice.principal;
    stolen.broker.hold_answers(principal, 0, None);
    let authority = async {
        let endpoint = &stolen.bob.endpoint;
        eventually(endpoint, || async { stolen.broker.held_answers() == 1 }).await;
        stolen.broker.keep_journal(vec![stolen.recovery.clone()]);
        let access = IdentityAuthorityAccess {
            org: stolen.pki.org,
            principal,
            issued_at: stolen.pki.now(),
        };
        let access = AuthorityAccess {
            access: Signed::sign(access, &stolen.pki.authority).unwrap(),
            authority: stolen.pki.authority_cert.clone(),
        };
        assert_eq!(endpoint.authority_sync(&stolen.b, access).await.unwrap(), 1);
        stolen.broker.release_answers().await;
    };
    let ((), read) = tokio::join!(
        authority,
        stolen.bob.endpoint.sync_member_identities(&stolen.b)
    );
    read.unwrap();
    stolen.b.close().await;
    stolen.bob.reopen(&stolen.pki).await;
    stolen.b = BrokerClient::start(stolen.bob.endpoint.clone(), stolen.broker.connector());
    stolen.b.connected(WAIT).await.unwrap();
    stolen.broker.take_log_requests();
    stolen
        .bob
        .endpoint
        .sync_member_identities(&stolen.b)
        .await
        .unwrap();
    let requests = stolen.broker.take_log_requests();
    assert_eq!(
        requests
            .iter()
            .find(|r| r.principal == principal)
            .unwrap()
            .after,
        1
    );
    stolen.close().await;
}

/// §4.1, §4.6: whoever hears in their space of an entry of Alice's journal before an earlier one knows
/// the same, once they read the journal, as somebody who only read it: a used-up code lets nobody in, a
/// removed device stays removed, and a device that was let in stays, also where the device that signed
/// the earlier entry was removed later or has a new key.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_was_heard_of_first_does_not_change_what_the_journal_says() {
    #[derive(Clone, Copy, Debug)]
    enum Case {
        SpentCode,
        RemovedByRemoved,
        RemovedByEarlierKey,
        AdmittedByRemoved,
        AdmittedByEarlierKey,
        RemovedWithNewKey,
        AdmittedBeforeToldKey,
        ToldOfAfterItsAdmitterLeft,
    }
    use Case::*;
    let cases = [
        SpentCode,
        RemovedByRemoved,
        RemovedByEarlierKey,
        AdmittedByRemoved,
        AdmittedByEarlierKey,
        RemovedWithNewKey,
        AdmittedBeforeToldKey,
        ToldOfAfterItsAdmitterLeft,
    ];
    for (seed, case) in (9_800..).step_by(10).zip(cases) {
        let mut met = Met::new([seed]).await;
        let principal = met.alice.principal;
        let (key, since) = met.first_device();
        let [phone, tablet, desk, new] = [71, 72, 73, 74].map(Device::new);
        let first = (met.alice.device, &key);
        let linked = |device: &Device, (by, key): (DeviceId, &SigningKey), at| {
            let certificate = device.certificate(principal, Admitter::Device(by), at);
            {
                let certificate = Signed::sign(certificate, key).unwrap();
                ChainEntry {
                    proof: rtk_identity::DeviceProof::direct(&certificate, &device.key).unwrap(),
                    certificate,
                    signer: key.verifying_key(),
                }
            }
        };
        let now = async || {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            met.pki.now()
        };
        let removed = |device, key: &SigningKey, removed_at| {
            let removal = rtk_identity::DeviceSetRemoval {
                ground: None,
                principal,
                device,
                removed_at,
            };
            DeviceSetChange::Removed {
                removal: Signed::sign(removal, key).unwrap(),
                signer: key.verifying_key(),
            }
        };
        let admitted = |entry: ChainEntry| DeviceSetChange::Admitted {
            proof: entry.proof,
            certificate: entry.certificate,
            signer: entry.signer,
        };
        let rekeyed = |(device, key): (DeviceId, &SigningKey), at| {
            let next = device_key(75);
            DeviceSetChange::KeyRotated {
                principal,
                rotation: DeviceKeyRotation::sign(principal, device, key, &next, at).unwrap(),
            }
        };
        let known = [
            linked(&phone, first, now().await),
            linked(&tablet, first, now().await),
        ];
        let code = other_code(9_850);
        // Told with the person.
        let mut told_key = None;
        let mut told_device = None;
        let changes = match case {
            SpentCode => {
                let rotation = RecoveryKeyRotation {
                    role: None,
                    controllers: None,
                    backup_key: None,
                    principal,
                    new_key: other_code(9_851).verifying_key(),
                    rotated_at: now().await,
                    old_key: Some(code.verifying_key()),
                };
                let bound = DeviceSetChange::RecoveryBound {
                    binding: binding(principal, &code, &key, since),
                };
                let change = DeviceSetChange::RecoveryRotated {
                    device_signature: key
                        .sign(DEVICE_SET_RECOVERY_KEY_ROTATION, &rotation)
                        .unwrap(),
                    rotation: signed(rotation, &code),
                    signer: key.verifying_key(),
                };
                vec![bound, change]
            }
            RemovedByRemoved => vec![
                removed(tablet.id, &key, now().await),
                removed(first.0, &phone.key, now().await),
            ],
            RemovedByEarlierKey => {
                vec![
                    removed(tablet.id, &key, now().await),
                    rekeyed(first, now().await),
                ]
            }
            AdmittedByRemoved => vec![
                admitted(linked(&desk, (phone.id, &phone.key), now().await)),
                removed(phone.id, &key, now().await),
            ],
            AdmittedByEarlierKey => vec![
                admitted(linked(&desk, first, now().await)),
                rekeyed(first, now().await),
            ],
            RemovedWithNewKey => {
                let removal = removed(phone.id, &key, now().await);
                told_key = Some(rekeyed((phone.id, &phone.key), now().await));
                vec![removal]
            }
            AdmittedBeforeToldKey => {
                let by = (phone.id, &phone.key);
                let desk = admitted(linked(&desk, by, now().await));
                let rotated = rekeyed(by, now().await);
                vec![desk, rotated]
            }
            ToldOfAfterItsAdmitterLeft => {
                let desk = linked(&desk, (phone.id, &phone.key), now().await);
                told_device = Some(desk.clone());
                vec![removed(phone.id, &key, now().await), admitted(desk)]
            }
        };
        if matches!(case, AdmittedBeforeToldKey) {
            told_key = changes.last().cloned();
        }
        let before = known.iter().cloned().map(admitted);
        let before = before.filter(|_| !matches!(case, SpentCode));
        let changes = before.chain(changes);
        let mut records: Vec<_> = changes.map(IdentityRecord::DeviceSet).collect();
        if matches!(case, SpentCode) {
            let certificate = new.recovered(principal, &code, now().await);
            records.push(new.announcement(&certificate, &code));
        }
        let mut journal = Vec::new();
        for (index, record) in records.into_iter().enumerate() {
            let position = 2 * (index as u64 + 1);
            journal.push(journaled(&met.pki, position, now().await, record));
        }

        if !matches!(case, SpentCode) {
            met.alice.facts.chain.extend(known);
        }
        met.alice.facts.chain.extend(told_device);
        let after_certificates = met.alice.facts.chain.len();
        if let Some(DeviceSetChange::KeyRotated { rotation, .. }) = told_key {
            met.alice.facts.rotations.push(rtk_sdk::KeyRotationRecord {
                after_certificates,
                rotation,
            });
        }
        let mut spaces = Vec::new();
        for other in 1..3 {
            let met_her = Member::enroll(&met.pki, seed + other, PrincipalKind::Human).await;
            introduce(&met.alice, &met_her).await;
            let client = BrokerClient::start(met_her.endpoint.clone(), met.broker.connector());
            client.connected(WAIT).await.unwrap();
            spaces.push(common::direct_space(&met.pki, &met.alice, &met.a, &met_her).await);
            met.others.push((met_her, client));
        }
        // What was told already is not said again first.
        if !matches!(case, AdmittedBeforeToldKey | ToldOfAfterItsAdmitterLeft) {
            met.say_to(0, spaces[0], journal.last().unwrap()).await;
        }
        met.broker.keep_journal(journal);
        let (heard, read) = (met.read_by(0).await, met.read_by(1).await);
        assert_eq!(heard.chain, read.chain, "{case:?}");
        assert_eq!(heard.removals, read.removals, "{case:?}");
        assert_eq!(heard.recovery_changes, read.recovery_changes, "{case:?}");
        let (last, gone) = match case {
            SpentCode => (first.0, vec![]),
            RemovedByRemoved => (tablet.id, vec![tablet.id, first.0]),
            RemovedByEarlierKey => (tablet.id, vec![tablet.id]),
            AdmittedByRemoved => (desk.id, vec![phone.id]),
            AdmittedByEarlierKey => (desk.id, vec![]),
            RemovedWithNewKey | ToldOfAfterItsAdmitterLeft => (tablet.id, vec![phone.id]),
            AdmittedBeforeToldKey => (desk.id, vec![]),
        };
        assert_eq!(devices(&read).last(), Some(&last), "{case:?}");
        let removals = read.removals.iter();
        let left: Vec<_> = removals
            .map(|removal| removal.removal.statement.device)
            .collect();
        assert_eq!(left, gone, "{case:?}");
    }
}

/// §4.6: an earlier version let a device in with a code that the journal contradicts, and kept it. The
/// next time the journal is read it goes, also where nothing new was journaled. While the root of the
/// org is not usable nothing can be checked: then what is held stays, and the first read after that
/// takes the device out.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_an_earlier_version_kept_is_put_right_once_the_root_is_usable() {
    let mut met = Met::new([9_900]).await;
    let principal = met.alice.principal;
    let told = other_code(9_901);
    met.told(9_902, &told).await;
    let (key, since) = met.first_device();
    let (phone, thief) = (Device::new(81), Device::new(82));
    let named = DeviceSetChange::RecoveryBound {
        binding: binding(principal, &other_code(9_903), &key, since),
    };
    let phone_in = {
        let certificate = Signed::sign(
            phone.certificate(principal, Admitter::Device(met.alice.device), met.pki.now()),
            &key,
        )
        .unwrap();
        ChainEntry {
            proof: rtk_identity::DeviceProof::direct(&certificate, &phone.key).unwrap(),
            certificate,
            signer: key.verifying_key(),
        }
    };
    let admitted = DeviceSetChange::Admitted {
        proof: phone_in.proof.clone(),
        certificate: phone_in.certificate.clone(),
        signer: phone_in.signer,
    };
    let certificate = thief.recovered(principal, &told, met.pki.now());
    let records = [
        IdentityRecord::DeviceSet(named),
        IdentityRecord::DeviceSet(admitted),
        thief.announcement(&certificate, &told),
    ];
    let journal = (1..).zip(records);
    let journal = journal.map(|(at, record)| journaled(&met.pki, at, met.pki.now(), record));
    met.broker.keep_journal(journal.collect());
    let right = met.read_by(0).await;
    assert_eq!(devices(&right), [met.alice.device, phone.id]);

    // The store as the earlier version left it.
    let (mut bob, client) = met.others.pop().unwrap();
    client.close().await;
    let mut kept = right.clone();
    kept.chain.push(ChainEntry {
        proof: rtk_identity::DeviceProof::direct(&certificate, &thief.key).unwrap(),
        certificate,
        signer: told.verifying_key(),
    });
    let kept = rtk_codec::to_vec(&kept).unwrap();
    let in_store = |db: &std::path::Path, statement: &str, values: &[&[u8]]| {
        let store = rtk_store::EndpointStore::open(db).unwrap();
        let changed = store.with_txn(|tx| {
            tx.execute(statement, rusqlite::params_from_iter(values))
                .map_err(|error| rtk_store::StoreError::Backend(error.to_string()))
        });
        assert_eq!(changed.unwrap(), 1, "{statement}");
    };
    in_store(
        &bob.db,
        "UPDATE sdk_records SET value = ?1 WHERE kind = 'peer' AND key = ?2",
        &[&kept, principal.as_bytes()],
    );
    in_store(
        &bob.db,
        "UPDATE sdk_records SET kind = 'device-history-derived' WHERE kind = 'device-history-derived-v3' AND key = ?1",
        &[principal.as_bytes()],
    );
    bob.reopen(&met.pki).await;
    let compromise = rtk_identity::RootCompromiseStatement {
        org: met.pki.org,
        root: met.pki.root.verifying_key(),
        compromised_since: met.pki.now(),
    };
    let compromise = Signed::sign(compromise, &met.pki.root).unwrap();
    let compromise = rtk_identity::OrgRootStatement::Compromise(compromise);
    assert!(bob.endpoint.relay_org_root(compromise).await.unwrap());
    let client = BrokerClient::start(bob.endpoint.clone(), met.broker.connector());
    client.connected(WAIT).await.unwrap();
    met.others.push((bob, client));
    let meanwhile = devices(&met.read_by(0).await);
    assert_eq!(meanwhile, [met.alice.device, phone.id, thief.id]);

    // As where the root is pinned again.
    let (mut bob, client) = met.others.pop().unwrap();
    client.close().await;
    in_store(
        &bob.db,
        "DELETE FROM sdk_records WHERE kind = 'org-root' AND key = ?1",
        &[met.pki.org.as_bytes()],
    );
    bob.reopen(&met.pki).await;
    let client = BrokerClient::start(bob.endpoint.clone(), met.broker.connector());
    client.connected(WAIT).await.unwrap();
    met.others.push((bob, client));
    assert_eq!(devices(&met.read_by(0).await), devices(&right));
}

/// §4.6: Bob met Alice when a recovered device of hers counted already. It counts all the while he
/// reads her journal, also between two pages that end before the recovery.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_recovered_device_counts_while_the_journal_is_read_up_to_it() {
    let mut met = Met::new([9_910]).await;
    let principal = met.alice.principal;
    let (key, since) = met.first_device();
    let (phone, new) = (Device::new(83), Device::new(84));
    let code = other_code(9_911);
    let bound = DeviceSetChange::RecoveryBound {
        binding: binding(principal, &code, &key, since),
    };
    let phone_in = phone.certificate(principal, Admitter::Device(met.alice.device), met.pki.now());
    let admitted = {
        let certificate = Signed::sign(phone_in, &key).unwrap();
        DeviceSetChange::Admitted {
            proof: rtk_identity::DeviceProof::direct(&certificate, &phone.key).unwrap(),
            certificate,
            signer: key.verifying_key(),
        }
    };
    let certificate = new.recovered(principal, &code, met.pki.now());
    let records = [
        IdentityRecord::DeviceSet(bound),
        IdentityRecord::DeviceSet(admitted),
        new.announcement(&certificate, &code),
    ];
    let journal = (1..).zip(records);
    let journal: Vec<_> = journal
        .map(|(at, record)| journaled(&met.pki, at, met.pki.now(), record))
        .collect();
    met.alice.facts.chain.push(ChainEntry {
        proof: rtk_identity::DeviceProof::direct(&certificate, &new.key).unwrap(),
        certificate,
        signer: code.verifying_key(),
    });
    let space = met.told(9_912, &code).await;
    let there = [met.alice.device, new.id];
    assert_eq!(met.say_to(0, space, &journal[2]).await, there);
    for read in 1..=3 {
        met.broker.keep_journal(journal[..read].to_vec());
        let held = devices(&met.read_by(0).await);
        assert!(held.contains(&new.id), "after {read} entries: {held:?}");
    }
    let held = met.read_by(0).await;
    assert_eq!(devices(&held), [met.alice.device, phone.id, new.id]);
    assert_eq!(held.recovery_changes.len(), 1);
}

/// §4.6: a space told Bob of the next key of Alice's phone, and of a device that the phone let in with
/// its key before. He reads her journal in two pages, and the first one ends before that device. It is
/// there once he has read the second.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_that_was_told_keeps_nobody_out_of_a_later_page() {
    let mut met = Met::new([9_920]).await;
    let principal = met.alice.principal;
    let (key, since) = met.first_device();
    let (phone, desk) = (Device::new(85), Device::new(86));
    let code = other_code(9_921);
    let linked = |device: &Device, by, key: &SigningKey| {
        let certificate = device.certificate(principal, Admitter::Device(by), met.pki.now());
        {
            let certificate = Signed::sign(certificate, key).unwrap();
            ChainEntry {
                proof: rtk_identity::DeviceProof::direct(&certificate, &device.key).unwrap(),
                certificate,
                signer: key.verifying_key(),
            }
        }
    };
    let phone_in = linked(&phone, met.alice.device, &key);
    let desk_in = linked(&desk, phone.id, &phone.key);
    let next = device_key(87);
    let at = phone_in.certificate.statement.issued_at;
    let at = at.saturating_add(DurationMs::from_millis(1));
    let changes = [
        DeviceSetChange::RecoveryBound {
            binding: binding(principal, &code, &key, since),
        },
        DeviceSetChange::Admitted {
            proof: phone_in.proof.clone(),
            certificate: phone_in.certificate.clone(),
            signer: phone_in.signer,
        },
        DeviceSetChange::Admitted {
            proof: desk_in.proof,
            certificate: desk_in.certificate,
            signer: desk_in.signer,
        },
    ];
    let journal: Vec<_> = (1..)
        .zip(changes)
        .map(|(position, change)| {
            let record = IdentityRecord::DeviceSet(change);
            journaled(&met.pki, position, met.pki.now(), record)
        })
        .collect();
    met.alice.facts.chain.push(phone_in);
    met.alice.facts.rotations.push(rtk_sdk::KeyRotationRecord {
        after_certificates: 2,
        rotation: DeviceKeyRotation::sign(principal, phone.id, &phone.key, &next, at).unwrap(),
    });
    let space = met.told(9_922, &code).await;
    met.say_to(0, space, &journal[2]).await;
    for read in 2..=3 {
        met.broker.keep_journal(journal[..read].to_vec());
        met.read_by(0).await;
    }
    let held = met.read_by(0).await;
    assert_eq!(devices(&held), [met.alice.device, phone.id, desk.id]);
    assert_eq!(held.rotations.len(), 1);
}

/// §4.6: Alice's desk let a phone in and got a new key. That is journaled in this order, but that Alice
/// let the desk in comes only between the two. Whoever reads it knows the same devices, wherever the
/// pages end that they read.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_entry_that_stands_before_what_it_builds_on_counts_wherever_a_page_ends() {
    let met = Met::new([9_930, 9_931, 9_932, 9_933]).await;
    let principal = met.alice.principal;
    let (key, _) = met.first_device();
    let (desk, phone) = (Device::new(88), Device::new(89));
    let admitted = |device: &Device, by, key: &SigningKey| {
        let certificate = device.certificate(principal, Admitter::Device(by), met.pki.now());
        {
            let certificate = Signed::sign(certificate, key).unwrap();
            DeviceSetChange::Admitted {
                proof: rtk_identity::DeviceProof::direct(&certificate, &device.key).unwrap(),
                certificate,
                signer: key.verifying_key(),
            }
        }
    };
    let desk_in = admitted(&desk, met.alice.device, &key);
    let phone_in = admitted(&phone, desk.id, &desk.key);
    let next = device_key(90);
    let later = met.pki.now().saturating_add(DurationMs::from_millis(1));
    let rekeyed = DeviceSetChange::KeyRotated {
        principal,
        rotation: DeviceKeyRotation::sign(principal, desk.id, &desk.key, &next, later).unwrap(),
    };
    let journal: Vec<_> = (1..)
        .zip([phone_in, desk_in, rekeyed])
        .map(|(position, change)| {
            let record = IdentityRecord::DeviceSet(change);
            journaled(&met.pki, position, met.pki.now(), record)
        })
        .collect();
    for (reader, first_page) in [3, 1, 2].into_iter().enumerate() {
        met.broker.keep_journal(journal[..first_page].to_vec());
        met.read_by(reader).await;
        met.broker.keep_journal(journal.clone());
        let held = met.read_by(reader).await;
        let there = [met.alice.device, desk.id, phone.id];
        assert_eq!(devices(&held), there, "first page of {first_page}");
        assert_eq!(held.rotations.len(), 1, "first page of {first_page}");
    }
}

/// Bob knows Alice with a phone, a tablet and a recovery code, and reads what her journal has then.
struct Journal {
    met: Met,
    key: SigningKey,
    code: RecoveryCode,
    phone: Device,
    tablet: Device,
    space: SpaceId,
    start: u64,
}

impl Journal {
    /// `told` are new keys and removals that Bob is told of with her.
    async fn new(seed: u64, told: impl FnOnce(&Self) -> Vec<DeviceSetChange>) -> Self {
        let mut journal = Self::before_introduction(seed, told).await;
        journal.space = journal.met.told(seed + 1, &journal.code).await;
        journal
    }

    async fn before_introduction(
        seed: u64,
        told: impl FnOnce(&Self) -> Vec<DeviceSetChange>,
    ) -> Self {
        let met = Met::new([seed]).await;
        let (key, since) = met.first_device();
        // What is dated in the next moments below has happened by then.
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        let mut journal = Self {
            start: since.as_millis() + 1,
            met,
            key,
            code: other_code(9_921),
            phone: Device::new(91),
            tablet: Device::new(92),
            space: SpaceId::from_bytes([0; 16]),
        };
        for device in [&journal.phone, &journal.tablet] {
            let by = (journal.met.alice.device, &journal.key);
            let entry = journal.linked(device, by, 0);
            journal.met.alice.facts.chain.push(entry);
        }
        for change in told(&journal) {
            let facts = &mut journal.met.alice.facts;
            let after_certificates = facts.chain.len();
            match change {
                DeviceSetChange::KeyRotated { rotation, .. } => {
                    facts.rotations.push(rtk_sdk::KeyRotationRecord {
                        after_certificates,
                        rotation,
                    });
                }
                DeviceSetChange::Removed { removal, signer } => {
                    facts.removals.push(rtk_sdk::DeviceRemoval {
                        after_certificates,
                        removal,
                        signer,
                        signed_after: None,
                    });
                }
                other => panic!("neither a new key nor a removal: {other:?}"),
            }
        }
        journal
    }

    /// So many milliseconds after the devices were linked.
    fn at(&self, after: i64) -> Timestamp {
        Timestamp::from_millis(self.start.saturating_add_signed(after))
    }

    fn linked(&self, device: &Device, (by, key): (DeviceId, &SigningKey), at: i64) -> ChainEntry {
        let principal = self.met.alice.principal;
        let certificate = device.certificate(principal, Admitter::Device(by), self.at(at));
        {
            let certificate = Signed::sign(certificate, key).unwrap();
            ChainEntry {
                proof: rtk_identity::DeviceProof::direct(&certificate, &device.key).unwrap(),
                certificate,
                signer: key.verifying_key(),
            }
        }
    }

    fn removed(&self, device: &Device, by: &SigningKey, at: i64) -> DeviceSetChange {
        let removal = rtk_identity::DeviceSetRemoval {
            ground: None,
            principal: self.met.alice.principal,
            device: device.id,
            removed_at: self.at(at),
        };
        DeviceSetChange::Removed {
            removal: Signed::sign(removal, by).unwrap(),
            signer: by.verifying_key(),
        }
    }

    fn rekeyed(&self, id: DeviceId, from: &SigningKey, to: u8, at: i64) -> DeviceSetChange {
        DeviceSetChange::KeyRotated {
            principal: self.met.alice.principal,
            rotation: DeviceKeyRotation::sign(
                self.met.alice.principal,
                id,
                from,
                &device_key(to),
                self.at(at),
            )
            .unwrap(),
        }
    }

    fn recoded(&self, from: &RecoveryCode, to: u64, by: &SigningKey, at: i64) -> DeviceSetChange {
        let rotation = RecoveryKeyRotation {
            role: None,
            controllers: None,
            backup_key: None,
            principal: self.met.alice.principal,
            new_key: other_code(to).verifying_key(),
            rotated_at: self.at(at),
            old_key: Some(from.verifying_key()),
        };
        DeviceSetChange::RecoveryRotated {
            device_signature: by
                .sign(DEVICE_SET_RECOVERY_KEY_ROTATION, &rotation)
                .unwrap(),
            rotation: signed(rotation, from),
            signer: by.verifying_key(),
        }
    }

    /// The journal that has the phone, the tablet and `changes`, in that order.
    fn entries(&self, changes: Vec<DeviceSetChange>) -> Vec<IdentityNotice> {
        let linked = &self.met.alice.facts.chain[1..3];
        let changes = linked.iter().cloned().map(admitted).chain(changes);
        let entries = (1u64..).zip(changes).map(|(position, change)| {
            let record = IdentityRecord::DeviceSet(change);
            journaled(&self.met.pki, position, self.met.pki.now(), record)
        });
        entries.collect()
    }

    /// What Bob knows after the journal had `changes`, in that order. Every device in it that is not
    /// removed counts for him.
    async fn read(&self, changes: Vec<DeviceSetChange>) -> PrincipalFacts {
        self.met.broker.keep_journal(self.entries(changes));
        let read = self.met.read_by(0).await;
        let bob = &self.met.others[0].0.endpoint;
        let there = bob.identity_devices(self.met.alice.principal).await;
        let mut there: Vec<_> = there
            .unwrap()
            .iter()
            .map(|held| held.statement.device)
            .collect();
        let mut expected = devices(&read);
        expected.retain(|device| !gone(&read).contains(device));
        there.sort();
        expected.sort();
        assert_eq!(there, expected);
        read
    }
}

fn admitted(entry: ChainEntry) -> DeviceSetChange {
    DeviceSetChange::Admitted {
        proof: entry.proof,
        certificate: entry.certificate,
        signer: entry.signer,
    }
}

fn gone(facts: &PrincipalFacts) -> Vec<DeviceId> {
    let removals = facts.removals.iter();
    removals.map(|held| held.removal.statement.device).collect()
}

/// §4.5, §4.7: a stolen phone gives itself a new key, or changes the recovery code whose words were
/// stolen with it, and dates that before, at or after its removal. The removal counts all the same for
/// whoever reads the journal, wherever the journal has that change, and where Bob was told of the new
/// key alone. A change of the code counts where the journal has it before the removal, and only there.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_removed_device_does_not_undo_its_removal() {
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Change {
        KeyBefore,
        KeyAfter,
        KeyTold,
        CodeBefore,
        CodeAfter,
    }
    use Change::*;
    let mut failed = Vec::new();
    let changes = [KeyBefore, KeyAfter, KeyTold, CodeBefore, CodeAfter];
    let dated = [-5i64, 0, 5, 3_600_000];
    let cases = changes
        .iter()
        .flat_map(|change| dated.map(|by| (*change, by)));
    for (seed, (change, by)) in (10_000..).step_by(10).zip(cases) {
        let new_key = |journal: &Journal| {
            let phone = &journal.phone;
            journal.rekeyed(phone.id, &phone.key, 93, 20 + by)
        };
        let journal = Journal::new(seed, |journal| match change {
            KeyTold => vec![new_key(journal)],
            _ => Vec::new(),
        })
        .await;
        let removal = journal.removed(&journal.phone, &journal.key, 20);
        let recoded = journal.recoded(&journal.code, 9_922, &journal.phone.key, 20 + by);
        let read = journal
            .read(match change {
                KeyBefore => vec![new_key(&journal), removal],
                KeyAfter => vec![removal, new_key(&journal)],
                KeyTold => vec![removal],
                CodeBefore => vec![recoded, removal],
                CodeAfter => vec![removal, recoded],
            })
            .await;
        let kept = (read.rotations.len(), read.recovery_changes.len());
        let expected = match change {
            KeyBefore | KeyAfter | KeyTold => (1, 0),
            CodeBefore => (0, 1),
            CodeAfter => (0, 0),
        };
        if gone(&read) != [journal.phone.id] || kept != expected {
            failed.push((change, by, gone(&read).len(), kept));
        }
    }
    assert!(failed.is_empty(), "{failed:?}");
}

/// §4.5: a new key of a removed device counts for nothing, but its signatures are recognized. So one
/// that the device could not have made before its removal either is not kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_key_of_a_removed_device_still_has_to_follow_its_last_one() {
    let journal = Journal::new(10_300, |_| Vec::new()).await;
    let phone = &journal.phone;
    let first = journal.rekeyed(phone.id, &phone.key, 94, 40);
    let mut forged = journal.rekeyed(phone.id, &phone.key, 95, 30);
    if let DeviceSetChange::KeyRotated { rotation, .. } = &mut forged {
        rotation.new_key = device_key(96).verifying_key();
    }
    let read = journal
        .read(vec![
            journal.removed(phone, &journal.key, 20),
            journal.rekeyed(phone.id, &device_key(95), 96, 30),
            forged,
            first,
            journal.rekeyed(phone.id, &phone.key, 97, 50),
            journal.rekeyed(phone.id, &device_key(94), 97, 40),
            journal.rekeyed(phone.id, &device_key(94), 94, 50),
            journal.rekeyed(phone.id, &device_key(94), 91, 50),
            journal.rekeyed(phone.id, &device_key(94), 98, 60),
        ])
        .await;
    assert_eq!(gone(&read), [phone.id]);
    let kept: Vec<_> = read
        .rotations
        .iter()
        .map(|held| held.rotation.new_key)
        .collect();
    assert_eq!(kept, [94, 98].map(|key| device_key(key).verifying_key()));
}

/// §4.5, §4.7: the stolen phone removes the tablet and dates that an hour ahead. Alice removes the
/// phone from her first device, which has a new key later, dated before that hour is over. All three
/// count, and so does what the new key signs. The earlier key removes nobody any more, whatever date it
/// writes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_removal_dated_ahead_does_not_stand_against_the_next_key_of_another_device() {
    let journal = Journal::new(10_310, |_| Vec::new()).await;
    let (first, key) = (journal.met.alice.device, &journal.key);
    let (phone, tablet) = (&journal.phone, &journal.tablet);
    let next = device_key(99);
    let [desk, other] = [Device::new(93), Device::new(94)];
    let admitted = |entry: ChainEntry| DeviceSetChange::Admitted {
        proof: entry.proof,
        certificate: entry.certificate,
        signer: entry.signer,
    };
    let read = journal
        .read(vec![
            admitted(journal.linked(&other, (first, key), 5)),
            journal.removed(tablet, &phone.key, 3_600_000),
            journal.removed(phone, key, 20),
            journal.rekeyed(first, key, 99, 30),
            journal.removed(&other, key, 25),
            admitted(journal.linked(&desk, (first, &next), 40)),
        ])
        .await;
    assert_eq!(read.rotations.len(), 1);
    assert_eq!(devices(&read).last(), Some(&desk.id));
    assert_eq!(gone(&read), [tablet.id, phone.id]);
}

/// §4.5, §4.7: Bob was told that the tablet removed the phone and got a new key, and the phone one too.
/// The journal has none of that yet, only a further device. The phone stays removed for him.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_told_removal_outlasts_the_next_key_of_its_signer() {
    let journal = Journal::new(10_330, |journal| {
        let (phone, tablet) = (&journal.phone, &journal.tablet);
        vec![
            journal.removed(phone, &tablet.key, 10),
            journal.rekeyed(tablet.id, &tablet.key, 96, 20),
            journal.rekeyed(phone.id, &phone.key, 97, 30),
        ]
    })
    .await;
    let desk = Device::new(95);
    let by = (journal.met.alice.device, &journal.key);
    let entry = journal.linked(&desk, by, 40);
    let read = journal
        .read(vec![DeviceSetChange::Admitted {
            proof: entry.proof,
            certificate: entry.certificate,
            signer: entry.signer,
        }])
        .await;
    assert_eq!(devices(&read).last(), Some(&desk.id));
    assert_eq!(gone(&read), [journal.phone.id]);
    assert_eq!(read.rotations.len(), 2);
}

/// §4.5, §4.6: a device signs a change and gets a new key after that, twice over, and the second time
/// what it signed needs what the first one signed with its new key. Nothing says how these go together,
/// and all of it counts.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_a_device_signed_counts_beside_its_next_key() {
    let journal = Journal::new(10_340, |_| Vec::new()).await;
    let (phone, tablet) = (&journal.phone, &journal.tablet);
    let by = (journal.met.alice.device, &journal.key);
    let desk = Device::new(95);
    let entry = journal.linked(&desk, by, 5);
    let read = journal
        .read(vec![
            DeviceSetChange::Admitted {
                proof: entry.proof,
                certificate: entry.certificate,
                signer: entry.signer,
            },
            journal.removed(&desk, &tablet.key, 10),
            journal.rekeyed(tablet.id, &tablet.key, 96, 20),
            journal.recoded(&journal.code, 9_922, &device_key(96), 30),
            journal.recoded(&other_code(9_922), 9_923, &phone.key, 40),
            journal.rekeyed(phone.id, &phone.key, 97, 50),
        ])
        .await;
    assert_eq!(gone(&read), [desk.id]);
    assert_eq!((read.rotations.len(), read.recovery_changes.len()), (2, 2));
}

/// §4.3, §4.5: the clock of Alice's phone runs ahead when it gets a new key, and is right when it
/// removes the tablet with that key. What Alice says to Bob then is judged by what was known at that
/// time, and the new key is part of that.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_key_dated_ahead_does_not_hide_what_it_signed() {
    let journal = Journal::new(10_320, |_| Vec::new()).await;
    let (phone, tablet) = (&journal.phone, &journal.tablet);
    let read = journal
        .read(vec![
            journal.rekeyed(phone.id, &phone.key, 98, 3_600_000),
            journal.removed(tablet, &device_key(98), 20),
        ])
        .await;
    assert_eq!(gone(&read), [tablet.id]);
    let alice = &journal.met.alice.endpoint;
    let thread = alice.space_info(journal.space).await.unwrap().main_thread;
    let text = Payload::Text(rtk_proto::TextPayload {
        text: "still here".into(),
        supersedes: None,
    });
    let said = alice.send(Compose::new(journal.space, thread, text)).await;
    let accepted = journal.met.a.wait_accepted(said.unwrap(), WAIT).await;
    let accepted = accepted.unwrap();
    let bob = &journal.met.others[0].0.endpoint;
    eventually(bob, || async {
        bob.space_info(journal.space).await.unwrap().cursor >= accepted
    })
    .await;
    assert_eq!(bob.inbox().await.unwrap().len(), 1);
}

/// §4.5, §4.6: a thief recovers with a stolen code and removes the tablet, which gets a new key after
/// that. The new key counts for nothing until somebody hears of the objection to that recovery. Then
/// the tablet is there again, with that key.
#[tokio::test]
async fn a_new_key_counts_again_once_the_removal_does_not() {
    let clock = Arc::new(ManualClock::new(SystemClock.now()));
    let pki = Pki::new(clock.clone());
    let mut alice = Member::enroll(&pki, 9_541, PrincipalKind::Human).await;
    let principal = alice.principal;
    let code = with_code(&mut alice).await;
    let phone = alice.link_device(&pki, 9_542).await;
    let key = rtk_crypto::KeyStore::signing_key(&*alice.keystore, rtk_sdk::DEVICE_KEY);
    let key = key.unwrap().unwrap();
    let (tablet, thief, desk) = (Device::new(61), Device::new(62), Device::new(63));
    let next = device_key(64);
    let mut position = 0;
    let mut entry = |record| {
        clock.advance(DurationMs::from_mins(1));
        position += 1;
        journaled(&pki, position, pki.now(), record)
    };
    let admitted = |device: &Device, by, key: &SigningKey| {
        let certificate = device.certificate(principal, Admitter::Device(by), pki.now());
        IdentityRecord::DeviceSet({
            let certificate = Signed::sign(certificate, key).unwrap();
            DeviceSetChange::Admitted {
                proof: rtk_identity::DeviceProof::direct(&certificate, &device.key).unwrap(),
                certificate,
                signer: key.verifying_key(),
            }
        })
    };
    let linked = entry(admitted(&tablet, alice.device, &key));
    let certificate = thief.recovered(principal, &code, pki.now());
    let recovered = entry(thief.announcement(&certificate, &code));
    let recovered_at = recovered.receipt.statement.sequenced_at;
    let objected = entry(objection(&certificate, recovered_at, &key));
    let removal = rtk_identity::DeviceSetRemoval {
        ground: None,
        principal,
        device: tablet.id,
        removed_at: pki.now(),
    };
    let removed = entry(IdentityRecord::DeviceSet(DeviceSetChange::Removed {
        removal: Signed::sign(removal, &thief.key).unwrap(),
        signer: thief.key.verifying_key(),
    }));
    let rotation =
        DeviceKeyRotation::sign(principal, tablet.id, &tablet.key, &next, pki.now()).unwrap();
    let rekeyed = entry(IdentityRecord::DeviceSet(DeviceSetChange::KeyRotated {
        principal,
        rotation,
    }));
    let further = entry(admitted(&desk, tablet.id, &next));

    let take = async |notices| {
        let took = phone.endpoint.take_identity_notices(notices).await;
        took.unwrap();
        phone.endpoint.identity_facts(principal).await.unwrap()
    };
    let before = take(vec![linked, recovered, removed, rekeyed, further]).await;
    assert_eq!(
        (gone(&before), before.rotations.len()),
        (vec![tablet.id], 1)
    );
    assert!(!devices(&before).contains(&desk.id));
    let after = take(vec![objected]).await;
    assert_eq!((gone(&after), after.rotations.len()), (vec![], 1));
    assert!(devices(&after).contains(&desk.id));
}

/// §4.5, §4.7: a device that knows of its removal gets no new key, although the history of the person
/// could hold one.
#[tokio::test]
async fn a_removed_device_does_not_start_a_new_key() {
    let mut met = Met::new([9_940]).await;
    let phone = met.link(9_941).await;
    let device = phone.device;
    let (key, _) = met.first_device();
    let removal = rtk_identity::DeviceSetRemoval {
        ground: None,
        principal: met.alice.principal,
        device,
        removed_at: met.pki.now(),
    };
    let removal = Signed::sign(removal, &key).unwrap();
    let rotate = rtk_sdk::identity_ops::IdentityDecision::RotateDevice { device };
    let proposal = phone.endpoint.prepare_identity_decision(rotate).await;
    let proposal = proposal.unwrap();
    let confirmation = common::confirmed(&phone, proposal).await;
    let signer = key.verifying_key();
    let recorded = phone.endpoint.record_device_removal(removal, signer).await;
    recorded.unwrap();
    let refused = phone
        .endpoint
        .confirm_identity(&met.a, proposal, confirmation)
        .await;
    assert_eq!(refused.unwrap_err().outcome(), Outcome::NotAdmitted);
    let facts = phone.endpoint.identity_facts(met.alice.principal).await;
    assert!(facts.unwrap().rotations.is_empty());
}

/// §4.5–§4.7: whoever was shown a device of Alice's before the journal has it, or has it for good,
/// comes to the same as somebody who was shown none, in one page or in two. The journal alone says what
/// stands before what.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_that_was_told_of_changes_nothing_that_the_journal_has() {
    #[derive(Clone, Copy, Debug)]
    enum Case {
        /// Alice removes the phone with a clock that is ahead, the tablet changes the code without
        /// knowing of that, and then she links the device that was told of.
        CodeChangedBefore,
        /// The device that was told of came from the phone, and stands behind the phone's removal.
        AdmitterRemovedBefore,
        /// The same device, and the journal never has it. Whoever has the phone let it in.
        NeverJournaled,
    }
    use Case::*;
    let mut failed = Vec::new();
    for (seed, case) in
        (10_400..)
            .step_by(10)
            .zip([CodeChangedBefore, AdmitterRemovedBefore, NeverJournaled])
    {
        let mut journal = Journal::new(seed, |_| Vec::new()).await;
        let (first, key) = (journal.met.alice.device, journal.key.clone());
        let told_of = Device::new(95);
        let (by, at) = match case {
            CodeChangedBefore => ((first, &key), 40),
            AdmitterRemovedBefore | NeverJournaled => ((journal.phone.id, &journal.phone.key), 10),
        };
        let shown = journal.linked(&told_of, by, at);
        let [phone, tablet] = [&journal.phone, &journal.tablet];
        let changes = journal.entries(match case {
            CodeChangedBefore => vec![
                journal.removed(phone, &key, 60_000),
                journal.recoded(&journal.code, 9_922, &tablet.key, 30),
                admitted(shown.clone()),
            ],
            AdmitterRemovedBefore => vec![
                journal.removed(phone, &key, 20),
                admitted(shown.clone()),
                journal.removed(tablet, &told_of.key, 30),
            ],
            NeverJournaled => vec![
                journal.removed(phone, &tablet.key, 20),
                journal.removed(tablet, &told_of.key, 30),
            ],
        });

        // Bob and Ben were shown the phone and the tablet, Carol and Dora the further device as well.
        let code = &journal.code;
        journal.met.told(seed + 2, code).await;
        journal.met.alice.facts.chain.push(shown);
        journal.met.told(seed + 3, code).await;
        journal.met.told(seed + 4, code).await;
        // One page, or two that part before what was told of, or where it would have been.
        let part = Some(if matches!(case, CodeChangedBefore) {
            4
        } else {
            3
        });
        let mut seen = Vec::new();
        for (reader, first_page) in [None, part, None, part].into_iter().enumerate() {
            for page in first_page.into_iter().chain([changes.len()]) {
                journal.met.broker.keep_journal(changes[..page].to_vec());
                journal.met.read_by(reader).await;
            }
            let read = journal.met.read_by(reader).await;
            let mut there = devices(&read);
            there.retain(|device| !gone(&read).contains(device));
            there.sort();
            seen.push((there, read.recovery_changes.len()));
        }
        let mut there = match case {
            CodeChangedBefore => vec![first, tablet.id, told_of.id],
            AdmitterRemovedBefore | NeverJournaled => vec![first, tablet.id],
        };
        there.sort();
        let expected = (there, usize::from(matches!(case, CodeChangedBefore)));
        if seen.iter().any(|seen| *seen != expected) {
            failed.push((case, seen));
        }
    }
    assert!(failed.is_empty(), "{failed:#?}");
}

/// §4.6: Bob and Carol met Alice before she had a recovery code. Bob was shown a device of hers that the
/// journal never has. The first code that it names counts for both, and so does the device that Alice
/// recovers with it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_that_was_told_of_does_not_hold_back_the_first_code() {
    let mut met = Met::new([10_440, 10_441, 10_442]).await;
    let (key, since) = met.first_device();
    let certificate = Device::new(95).certificate(
        met.alice.principal,
        Admitter::Device(met.alice.device),
        met.pki.now(),
    );
    met.alice.facts.chain.push({
        let certificate = Signed::sign(certificate, &key).unwrap();
        ChainEntry {
            proof: rtk_identity::DeviceProof::direct(&certificate, &Device::new(95).key).unwrap(),
            certificate,
            signer: key.verifying_key(),
        }
    });
    let bob = &met.others[0].0.endpoint;
    let shown = bob.record_principal(met.alice.facts.clone()).await;
    shown.unwrap();
    assert_eq!(devices(&met.read_by(0).await).len(), 2);

    let (code, new) = (other_code(10_443), Device::new(96));
    met.bind(&code, &key, since).await;
    met.recover(&code, &new).await;
    for reader in [0, 1] {
        let read = met.read_by(reader).await;
        let first = read
            .recovery_binding
            .as_ref()
            .map(|held| held.statement.key);
        assert_eq!(first, Some(code.verifying_key()), "{reader}");
        assert!(devices(&read).contains(&new.id), "{reader}");
    }
}

/// §4.6: a thief recovers with a stolen code, Alice objects, and what the recovered device signs after
/// that counts for nothing. Nor does what rests on it, whoever signed that and wherever it stands. The
/// journal can be read on, also a page for each entry, and what Alice does counts.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_rests_on_a_void_change_counts_for_nothing_either() {
    #[derive(Clone, Copy, Debug)]
    enum Case {
        /// The recovered device changes the code, and the stolen phone the one that came of that.
        CodeChange,
        /// The recovered device lets another one in, whose removal of the tablet stands before that.
        Admission,
        /// The recovered device removed the desk. Bob was told of that, and the journal has no such thing.
        Told,
    }
    use Case::*;
    let mut failed = Vec::new();
    for (seed, case) in (10_450..).step_by(10).zip([CodeChange, Admission, Told]) {
        let mut journal = Journal::new(seed, |_| Vec::new()).await;
        let principal = journal.met.alice.principal;
        let by_first = (journal.met.alice.device, &journal.key);
        let [thief, other, desk, late] = [101, 102, 103, 104].map(Device::new);
        let next = RecoveryCode::generate(&mut SeededRng::from_u64(7));
        let set = |change| IdentityRecord::DeviceSet(change);
        let desk_in = journal.linked(&desk, by_first, 5);
        let certificate = thief.recovered(principal, &journal.code, journal.at(10));
        let recovery = thief.announcement(&certificate, &journal.code);
        let [mut before, mut behind] = [Vec::new(), Vec::new()];
        match case {
            CodeChange => behind.extend([
                journal.recoded(&next, 9_922, &thief.key, 30),
                journal.recoded(&other_code(9_922), 9_923, &journal.phone.key, 40),
            ]),
            Admission => {
                before.push(journal.removed(&journal.tablet, &other.key, 30));
                behind.push(admitted(journal.linked(&other, (thief.id, &thief.key), 25)));
            }
            Told => {}
        }
        // Alice's own: a removal, not of the phone where she does not know what it did, and one more
        // device.
        let lost = match case {
            CodeChange => &journal.tablet,
            Admission | Told => &journal.phone,
        };
        behind.push(journal.removed(lost, &journal.key, 50));
        behind.push(admitted(journal.linked(&late, by_first, 60)));

        let linked = &journal.met.alice.facts.chain[1..3];
        let linked = linked.iter().cloned().chain([desk_in.clone()]);
        let mut records: Vec<_> = linked.map(|entry| set(admitted(entry))).collect();
        records.push(recovery);
        let recovered = records.len() as u64;
        records.extend(before.into_iter().map(set));
        let mut entries: Vec<_> = (1u64..)
            .zip(records)
            .map(|(at, record)| journaled(&journal.met.pki, at, journal.met.pki.now(), record))
            .collect();
        let recovered_at = entries[recovered as usize - 1]
            .receipt
            .statement
            .sequenced_at;
        let objected = objection(&certificate, recovered_at, &journal.key);
        for record in std::iter::once(objected).chain(behind.into_iter().map(set)) {
            let at = entries.len() as u64 + 1;
            entries.push(journaled(
                &journal.met.pki,
                at,
                journal.met.pki.now(),
                record,
            ));
        }

        journal.met.told(seed + 2, &journal.code).await;
        if matches!(case, Told) {
            // As far as the recovery, and then a card with the removal.
            journal
                .met
                .broker
                .keep_journal(entries[..recovered as usize].to_vec());
            let mut shown = journal.met.read_by(0).await;
            let DeviceSetChange::Removed { removal, signer } =
                journal.removed(&desk, &thief.key, 45)
            else {
                unreachable!()
            };
            shown.removals.push(rtk_sdk::DeviceRemoval {
                after_certificates: shown.chain.len(),
                removal,
                signer,
                signed_after: None,
            });
            let bob = &journal.met.others[0].0.endpoint;
            bob.record_principal(shown).await.unwrap();
            assert_eq!(gone(&journal.met.read_by(0).await), [desk.id]);
        }
        // The last one was told of no further device, so it judges each entry by what it holds.
        journal.met.alice.facts.chain.truncate(1);
        journal.met.told(seed + 3, &journal.code).await;
        let all = entries.len();
        let mut seen = Vec::new();
        for (reader, pages) in [vec![all], (1..=all).collect(), vec![all]]
            .into_iter()
            .enumerate()
        {
            for page in pages {
                journal.met.broker.keep_journal(entries[..page].to_vec());
                journal.met.read_by(reader).await;
            }
            let read = journal.met.read_by(reader).await;
            seen.push((devices(&read), gone(&read), read.recovery_changes.len()));
        }
        let first = by_first.0;
        let [phone, tablet] = [journal.phone.id, journal.tablet.id];
        let there = vec![first, phone, tablet, desk.id, thief.id, late.id];
        let expected = (there, vec![lost.id], 1);
        if seen.iter().any(|seen| *seen != expected) {
            failed.push((case, expected, seen));
        }
    }
    assert!(failed.is_empty(), "{failed:#?}");
}

/// §4.6: Alice's tablet objects to a recovery with a stolen code, and the recovered device removes the
/// phone after that. The journal has the entry that let the tablet in only behind all this, because of
/// the device that let it in. Once that is read the objection counts from its own place on, and the
/// phone is there again. So it is wherever a page ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_objection_that_counts_only_later_takes_back_what_came_after_it() {
    let mut journal = Journal::new(10_480, |_| Vec::new()).await;
    let principal = journal.met.alice.principal;
    let (first, key) = (journal.met.alice.device, &journal.key);
    let [thief, desk, laptop] = [101, 103, 105].map(Device::new);
    let certificate = thief.recovered(principal, &journal.code, journal.at(20));
    let set = |change| IdentityRecord::DeviceSet(change);
    let entries = journal.entries(vec![
        // Not yet: the desk is let in at the end.
        admitted(journal.linked(&laptop, (desk.id, &desk.key), 10)),
    ]);
    let pki = &journal.met.pki;
    let mut entries = entries;
    let mut add = |record| {
        let entry = journaled(pki, entries.len() as u64 + 1, pki.now(), record);
        let at = entry.receipt.statement.sequenced_at;
        entries.push(entry);
        at
    };
    let recovered_at = add(thief.announcement(&certificate, &journal.code));
    add(objection(&certificate, recovered_at, &laptop.key));
    add(set(journal.removed(&journal.phone, &thief.key, 40)));
    add(set(admitted(journal.linked(&desk, (first, key), 5))));

    journal.met.told(10_482, &journal.code).await;
    for (reader, pages) in [vec![7], vec![6, 7]].into_iter().enumerate() {
        for page in pages {
            journal.met.broker.keep_journal(entries[..page].to_vec());
            let read = journal.met.read_by(reader).await;
            let expected = if page == 7 {
                vec![]
            } else {
                vec![journal.phone.id]
            };
            assert_eq!(gone(&read), expected, "{reader} {page}");
        }
        let read = journal.met.read_by(reader).await;
        assert!(devices(&read).contains(&laptop.id), "{reader}");
    }
}

/// §4.5, §4.11: whoever has Alice's phone tells Bob of one new key and one device after the other, and
/// journals none. All of it counts for him behind what the journal says, and what another device told
/// stays. Once the journal says that the phone is gone, the devices that it let in are gone too: nobody
/// can tell any more whether it did that before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_a_device_tells_without_the_journal_stands_behind_it() {
    const TOLD: u8 = 20;
    let mut journal = Journal::new(10_490, |_| Vec::new()).await;
    let (phone, tablet) = (&journal.phone, &journal.tablet);
    let mut keys = Vec::new();
    let mut key = phone.key.clone();
    let linked: Vec<_> = (0..TOLD)
        .map(|n| {
            let by = (phone.id, &phone.key);
            journal.linked(&Device::new(130 + n), by, 1)
        })
        .collect();
    for n in 0..TOLD {
        keys.push(journal.rekeyed(phone.id, &key, 160 + n, 5 + i64::from(n)));
        key = device_key(160 + n);
    }
    let of_tablet = journal.rekeyed(tablet.id, &tablet.key, 190, 40);
    let lost = Device::new(191).recovered(
        journal.met.alice.principal,
        &other_code(9_990),
        journal.at(1),
    );
    let by_first = (journal.met.alice.device, &journal.key);
    let desk = admitted(journal.linked(&Device::new(192), by_first, 50));

    let mut entries = journal.entries(Vec::new());
    journal.met.broker.keep_journal(entries.clone());
    journal.met.read_by(0).await;
    let facts = &mut journal.met.alice.facts;
    facts.chain.extend(linked.clone());
    let after_certificates = facts.chain.len();
    for change in keys.iter().chain([&of_tablet]) {
        let DeviceSetChange::KeyRotated { rotation, .. } = change.clone() else {
            unreachable!()
        };
        facts.rotations.push(rtk_sdk::KeyRotationRecord {
            after_certificates,
            rotation,
        });
    }
    let read = async |journal: &Journal, entries: &[IdentityNotice]| {
        journal.met.broker.keep_journal(entries.to_vec());
        let read = journal.met.read_by(0).await;
        (read.chain.len(), read.rotations.len())
    };
    let all = (3 + usize::from(TOLD), 1 + usize::from(TOLD));
    let bob = &journal.met.others[0].0.endpoint;
    let shown = bob.record_principal(journal.met.alice.facts.clone()).await;
    shown.unwrap();

    let mut add = |record| {
        let at = entries.len() as u64 + 1;
        entries.push(journaled(
            &journal.met.pki,
            at,
            journal.met.pki.now(),
            record,
        ));
        entries.clone()
    };
    let alice = &journal.met.alice;
    let controllers = common::controller_keys(alice.principal).into();
    let host = rtk_identity::HostMark::default();
    let standing = alice
        .endpoint
        .standing_for(alice.principal, host, controllers);
    let standing = add(IdentityRecord::DeviceStanding(standing.await.unwrap()));
    assert_eq!(read(&journal, &standing).await, all);
    let other = add(objection(&lost, journal.at(1), &journal.key));
    assert_eq!(read(&journal, &other).await, all);
    let changed = add(IdentityRecord::DeviceSet(desk));
    assert_eq!(read(&journal, &changed).await, (all.0 + 1, all.1));
    let held = bob.identity_facts(journal.met.alice.principal).await;
    let mut held = held.unwrap().rotations.into_iter();
    assert!(held.any(|held| held.rotation.device == tablet.id));

    let gone = journal.removed(&journal.phone, &journal.key, 60);
    let gone = add(IdentityRecord::DeviceSet(gone));
    assert_eq!(read(&journal, &gone).await, (4, all.1));
}

/// §4.6: the journal ends with Alice's objection to a recovery with a stolen code. Whoever reads all of
/// it at once, and so the objection together with what stands before it, has her devices, the recovered
/// one among them until she removes it. So has whoever read it an entry at a time.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_page_that_ends_with_an_objection_is_read_whole() {
    let mut journal = Journal::new(10_500, |_| Vec::new()).await;
    let principal = journal.met.alice.principal;
    let mut entries = journal.entries(Vec::new());
    journal.met.alice.facts.chain.truncate(1);
    journal.met.told(10_502, &journal.code).await;
    journal.met.told(10_503, &journal.code).await;
    let pki = &journal.met.pki;
    let thief = Device::new(101);
    let certificate = thief.recovered(principal, &journal.code, journal.at(10));
    let recovery = thief.announcement(&certificate, &journal.code);
    entries.push(journaled(pki, 3, pki.now(), recovery));
    let recovered_at = entries[2].receipt.statement.sequenced_at;
    let objected = objection(&certificate, recovered_at, &journal.key);
    entries.push(journaled(pki, 4, pki.now(), objected));
    let first = journal.met.alice.device;
    let all = [first, journal.phone.id, journal.tablet.id, thief.id];
    for (reader, pages) in [vec![4], vec![4], vec![1, 2, 3, 4]].into_iter().enumerate() {
        for page in pages {
            journal.met.broker.keep_journal(entries[..page].to_vec());
            journal.met.read_by(reader).await;
        }
        let read = journal.met.read_by(reader).await;
        assert_eq!(devices(&read), all, "{reader}");
    }
}

/// §4.6: Bob hears in a space that the recovered device removed the phone, and then of the objection,
/// which the journal has before that. The phone is there again at once, before he reads the journal.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_objection_counts_as_soon_as_it_is_heard_of() {
    let journal = Journal::new(10_510, |_| Vec::new()).await;
    let principal = journal.met.alice.principal;
    let mut entries = journal.entries(Vec::new());
    let pki = &journal.met.pki;
    let thief = Device::new(101);
    let certificate = thief.recovered(principal, &journal.code, journal.at(10));
    let recovery = thief.announcement(&certificate, &journal.code);
    entries.push(journaled(pki, 3, pki.now(), recovery));
    journal.met.broker.keep_journal(entries.clone());
    journal.met.read_by(0).await;
    let recovered_at = entries[2].receipt.statement.sequenced_at;
    let objected = objection(&certificate, recovered_at, &journal.key);
    let objected = journaled(pki, 4, pki.now(), objected);
    let removed = journal.removed(&journal.phone, &thief.key, 20);
    let removed = journaled(pki, 5, pki.now(), IdentityRecord::DeviceSet(removed));
    let bob = &journal.met.others[0].0.endpoint;
    for (heard, expected) in [(removed, vec![journal.phone.id]), (objected, vec![])] {
        journal.met.say(journal.space, &heard, bob).await;
        let held = bob.identity_facts(principal).await.unwrap();
        assert_eq!(gone(&held), expected);
    }
}

/// The journal did not carry the phone, but its removal is signed by the known first device.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_journaled_removal_also_ends_a_device_known_only_from_a_card() {
    let journal = Journal::new(10_699, |_| Vec::new()).await;
    let removal = journal.removed(&journal.phone, &journal.key, 20);
    let pki = &journal.met.pki;
    journal.met.broker.keep_journal(vec![journaled(
        pki,
        1,
        pki.now(),
        IdentityRecord::DeviceSet(removal),
    )]);
    for _ in 0..2 {
        assert_eq!(gone(&journal.met.read_by(0).await), [journal.phone.id]);
    }
}

/// Alice's journal has a phone, a tablet, and the tablet's removal, signed by a device that the
/// journal never lets in. Bob was told nothing of that device, Carol was shown it. Both read the whole
/// journal, in one page and in several.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_entry_of_a_told_device_counts_for_nobody() {
    let mut journal = Journal::new(10_700, |_| Vec::new()).await;
    let first = (journal.met.alice.device, &journal.key.clone());
    let unlisted = Device::new(95);
    let shown = journal.linked(&unlisted, first, 10);
    let entries = journal.entries(vec![journal.removed(&journal.tablet, &unlisted.key, 20)]);
    journal.met.alice.facts.chain.push(shown);
    let code = &journal.code;
    journal.met.told(10_702, code).await;
    journal.met.told(10_703, code).await;
    let mut seen = Vec::new();
    for (reader, pages) in [vec![3], vec![3], vec![1, 2, 3]].into_iter().enumerate() {
        for page in pages {
            journal.met.broker.keep_journal(entries[..page].to_vec());
            journal.met.read_by(reader).await;
        }
        seen.push(gone(&journal.met.read_by(reader).await));
    }
    assert_eq!(seen, [vec![], vec![], vec![]]);
}

/// Bob read Alice's journal to its end: a recovery with a stolen code, and her objection.
/// Then the recovered device announces in their space a device that it let in.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_void_admission_told_after_the_objection_counts_for_nothing() {
    let journal = Journal::new(10_710, |_| Vec::new()).await;
    let principal = journal.met.alice.principal;
    let mut entries = journal.entries(Vec::new());
    let pki = &journal.met.pki;
    let (thief, let_in) = (Device::new(101), Device::new(102));
    let certificate = thief.recovered(principal, &journal.code, journal.at(10));
    entries.push(journaled(
        pki,
        3,
        pki.now(),
        thief.announcement(&certificate, &journal.code),
    ));
    let recovered_at = entries[2].receipt.statement.sequenced_at;
    entries.push(journaled(
        pki,
        4,
        pki.now(),
        objection(&certificate, recovered_at, &journal.key),
    ));
    journal.met.broker.keep_journal(entries);
    journal.met.read_by(0).await;
    let entry = journal.linked(&let_in, (thief.id, &thief.key), 20);
    let alice = &journal.met.alice.endpoint;
    let thread = alice.space_info(journal.space).await.unwrap().main_thread;
    let control = ControlPayload::Domain {
        name: "rtk-sdk.device-set".into(),
        body: rtk_codec::to_vec(&DeviceSetNotice { entry }).unwrap(),
    };
    let said = alice.send(Compose::new(
        journal.space,
        thread,
        Payload::Control(control),
    ));
    let seq = journal
        .met
        .a
        .wait_accepted(said.await.unwrap(), WAIT)
        .await
        .unwrap();
    let bob = &journal.met.others[0].0.endpoint;
    eventually(bob, || async {
        bob.space_info(journal.space).await.unwrap().cursor >= seq
    })
    .await;
    let told = devices(&bob.identity_facts(principal).await.unwrap());
    let read = devices(&journal.met.read_by(0).await);
    assert!(!told.contains(&let_in.id) && !read.contains(&let_in.id));
}

/// Bob holds Alice's card, where her phone has had ten new keys. Before he reads any of her
/// journal he hears in a space that it has another device, behind all that.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_entry_heard_before_the_first_read_drops_nothing_of_a_card() {
    let journal = Journal::new(10_720, |journal| {
        let mut key = journal.phone.key.clone();
        (0..10)
            .map(|n| {
                let change = journal.rekeyed(journal.phone.id, &key, 160 + n, 5 + i64::from(n));
                key = device_key(160 + n);
                change
            })
            .collect()
    })
    .await;
    let by_first = (journal.met.alice.device, &journal.key);
    let desk = admitted(journal.linked(&Device::new(192), by_first, 50));
    let pki = &journal.met.pki;
    let heard = journaled(pki, 13, pki.now(), IdentityRecord::DeviceSet(desk));
    let bob = &journal.met.others[0].0.endpoint;
    let principal = journal.met.alice.principal;
    let keys = async || bob.identity_facts(principal).await.unwrap().rotations.len();
    let before = keys().await;
    journal.met.say_to(0, journal.space, &heard).await;
    assert_eq!(keys().await, before);
}

/// The key of that number of a device that has very many.
fn one_of_many(number: u64) -> SigningKey {
    let mut rng = SeededRng::from_u64(1_000_000 + number);
    SigningKey::generate(&mut rng, rtk_crypto::KeyClass::Device)
}

impl Journal {
    /// So many new keys of `device`, each following the one before.
    fn many_keys(&self, device: &Device, count: u64) -> Vec<IdentityRecord> {
        let mut from = device.key.clone();
        let keys = (0..count).map(|number| {
            let to = one_of_many(number);
            let at = self.at(10 + i64::try_from(number).unwrap());
            let rotation =
                DeviceKeyRotation::sign(self.met.alice.principal, device.id, &from, &to, at);
            from = to;
            IdentityRecord::DeviceSet(DeviceSetChange::KeyRotated {
                principal: self.met.alice.principal,
                rotation: rotation.unwrap(),
            })
        });
        keys.collect()
    }

    /// `by` and `code` settle that `device` is removed and another code is in force.
    fn settled(
        &self,
        device: &Device,
        by: &SigningKey,
        (code, to): (&RecoveryCode, u64),
        at: i64,
    ) -> IdentityRecord {
        let (principal, device) = (self.met.alice.principal, device.id);
        let (removed_at, rotated_at) = (self.at(at), self.at(at));
        let consent = rtk_identity::DeviceSetRecoveryRemoval {
            role: None,
            principal,
            device,
            removed_at,
        };
        let removal = rtk_identity::DeviceSetRemoval {
            ground: None,
            principal,
            device,
            removed_at,
        };
        let rotation = RecoveryKeyRotation {
            role: None,
            controllers: None,
            backup_key: None,
            principal,
            new_key: other_code(to).verifying_key(),
            rotated_at,
            old_key: Some(code.verifying_key()),
        };
        IdentityRecord::Settlement(Box::new(rtk_identity::RecoverySettlement {
            removal: Signed::sign(removal, by).unwrap(),
            signer: by.verifying_key(),
            consent: signed(consent, code),
            device_signature: by
                .sign(DEVICE_SET_RECOVERY_KEY_ROTATION, &rotation)
                .unwrap(),
            rotation: signed(rotation, code),
        }))
    }

    /// The journal that has the phone, the tablet and `records`, in that order.
    fn listed(&self, records: Vec<IdentityRecord>) -> Vec<IdentityNotice> {
        let mut entries = self.entries(Vec::new());
        for record in records {
            let (pki, position) = (&self.met.pki, entries.len() as u64 + 1);
            entries.push(journaled(pki, position, pki.now(), record));
        }
        entries
    }

    /// How many entries about Alice's devices there were, and how many steps Bob took, each time that
    /// he derived her devices since the caller's snapshot. Other readers keep their lines.
    fn derived_since(&self, offset: usize) -> Vec<(f64, f64)> {
        let principal = self.met.alice.principal.to_string();
        logged()[offset..]
            .iter()
            .filter(|row| {
                row["sentence"] == "derived the devices of an identity"
                    && row["fields"]["principal"] == principal.as_str()
            })
            .map(|row| {
                let number = |name: &str| row["fields"][name].as_f64().unwrap();
                (number("entries"), number("steps"))
            })
            .collect()
    }

    /// The most steps that he took at once for each entry.
    fn steps_per_entry(&self) -> f64 {
        let derived = self.derived_since(0).into_iter();
        derived
            .map(|(entries, steps)| steps / entries.max(1.0))
            .reduce(f64::max)
            .unwrap()
    }
}

/// §4.6: a settlement whose device was removed before, and dated so that its code cannot count either,
/// changes nothing. Whoever reads it goes on, also where the key that signed it comes behind it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_settlement_that_changes_nothing_is_read_like_any_other_entry() {
    let set = IdentityRecord::DeviceSet;
    let journal = Journal::new(20_000, |_| Vec::new()).await;
    let first = journal.met.alice.device;
    let entries = journal.listed(vec![
        journal.settled(&journal.phone, &device_key(150), (&journal.code, 9_950), 10),
        set(journal.removed(&journal.phone, &journal.key, 50)),
        set(journal.rekeyed(first, &journal.key, 150, 60)),
    ]);
    journal.met.broker.keep_journal(entries);
    let read = journal.met.read_by(0).await;
    assert_eq!(gone(&read), [journal.phone.id]);
    assert_eq!(read.rotations.len(), 1);
}

/// The same where Bob hears of the settlement in the space before he reads as far.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_settlement_that_changes_nothing_is_heard_of_like_any_other_entry() {
    let set = IdentityRecord::DeviceSet;
    let journal = Journal::new(20_010, |_| Vec::new()).await;
    let entries = journal.listed(vec![
        set(journal.removed(&journal.phone, &journal.key, 50)),
        journal.settled(&journal.phone, &journal.key, (&journal.code, 9_950), 10),
    ]);
    journal.met.broker.keep_journal(entries[..3].to_vec());
    journal.met.read_by(0).await;
    journal.met.say_to(0, journal.space, &entries[3]).await;
    journal.met.broker.keep_journal(entries);
    assert_eq!(gone(&journal.met.read_by(0).await), [journal.phone.id]);
}

/// §4.7: whoever has a stolen phone journals more new keys of it than anybody keeps. The person can
/// still remove it and link another device.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_is_removed_however_many_keys_it_had() {
    let journal = Journal::new(20_020, |_| Vec::new()).await;
    let desk = Device::new(103);
    let mut records = journal.many_keys(&journal.phone, 4_097);
    let removed = journal.removed(&journal.phone, &journal.key, 20);
    let by = (journal.met.alice.device, &journal.key);
    let linked = admitted(journal.linked(&desk, by, 30));
    records.extend([removed, linked].map(IdentityRecord::DeviceSet));
    journal.met.broker.keep_journal(journal.listed(records));
    let read = journal.met.read_by(0).await;
    assert_eq!(gone(&read), [journal.phone.id]);
    let bob = &journal.met.others[0].0.endpoint;
    let there = bob.identity_devices(journal.met.alice.principal).await;
    let there: Vec<_> = (there.unwrap().iter())
        .map(|held| held.statement.device)
        .collect();
    assert!(!there.contains(&journal.phone.id));
    assert!(there.contains(&desk.id));
}

/// Somebody who fills their journal makes nobody else work much longer on each entry of it. This counts
/// the changes that were tried and the entries that were gone through, which no other work on the
/// machine changes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_long_journal_takes_no_more_steps_for_each_entry() {
    logged();
    let set = IdentityRecord::DeviceSet;

    // Every new key stands before the one it follows.
    let journal = Journal::new(20_030, |_| Vec::new()).await;
    let mut records = journal.many_keys(&journal.phone, 200);
    records.reverse();
    journal.met.broker.keep_journal(journal.listed(records));
    assert_eq!(journal.met.read_by(0).await.rotations.len(), 200);
    let reversed = journal.steps_per_entry();

    // Nobody lets the signer of these removals in, and a key that counts follows each of them.
    let journal = Journal::new(20_040, |_| Vec::new()).await;
    let refused = |at| set(journal.removed(&journal.tablet, &device_key(200), at));
    let mut records: Vec<_> = (0..200).map(refused).collect();
    records.extend(journal.many_keys(&journal.phone, 200));
    journal.met.broker.keep_journal(journal.listed(records));
    let read = journal.met.read_by(0).await;
    assert_eq!((read.rotations.len(), gone(&read).len()), (200, 0));
    let refused = journal.steps_per_entry();

    // Each recovery is objected to by a device that only the end of the journal lets in.
    let journal = Journal::new(20_050, |_| Vec::new()).await;
    let read = journal.objected_late(12).await;
    let late = journal.steps_per_entry();
    assert_eq!(read.chain.len(), 3 + 3 * 12);

    let steps = [reversed, refused, late];
    assert!(steps.iter().all(|steps| *steps < 20.0), "{steps:?}");
}

impl Journal {
    /// Bob reads that many recoveries, each with the code that the one before put in force, and an
    /// objection to each by a laptop that a desk let in, which the last entries let in.
    async fn objected_late(&self, count: u8) -> PrincipalFacts {
        let set = IdentityRecord::DeviceSet;
        let (principal, pki) = (self.met.alice.principal, &self.met.pki);
        let desk = |number: u8| Device::new(110 + number);
        let laptop = |number: u8| Device::new(180 + number);
        let laptops = (0..count).map(|number| {
            let by = desk(number);
            set(admitted(self.linked(&laptop(number), (by.id, &by.key), 10)))
        });
        let mut entries = self.listed(laptops.collect());
        let mut last = None;
        for number in 0..count {
            let code = last.as_ref().unwrap_or(&self.code);
            let thief = Device::new(10 + number);
            let certificate = thief.recovered(principal, code, self.at(20 + i64::from(number)));
            let next = other_code(5_000 + u64::from(number));
            let recovery = thief.announcement_with(&certificate, code, &next);
            let position = entries.len() as u64 + 1;
            let recovery = journaled(pki, position, pki.now(), recovery);
            let at = recovery.receipt.statement.sequenced_at;
            let vetoed = objection(&certificate, at, &laptop(count - 1 - number).key);
            entries.push(recovery);
            entries.push(journaled(pki, position + 1, pki.now(), vetoed));
            last = Some(next);
        }
        for number in 0..count {
            let by = (self.met.alice.device, &self.key);
            let linked = set(admitted(self.linked(&desk(number), by, 5)));
            entries.push(journaled(pki, entries.len() as u64 + 1, pki.now(), linked));
        }
        self.met.broker.keep_journal(entries);
        self.met.read_by(0).await
    }
}

/// The device of that number of an identity that has very many.
fn device_of_many(number: u64) -> Device {
    let mut id = [77; 16];
    id[..8].copy_from_slice(&number.to_be_bytes());
    Device {
        id: DeviceId::from_bytes(id),
        key: one_of_many(1_000_000 + number),
    }
}

/// How many devices an identity may have had, beside those that recoveries bring.
const DEVICES: u64 = 992;
/// How many recoveries of an identity count.
const RECOVERIES: u8 = 32;

/// §4.6, §4.7: whoever has a stolen phone fills every list of the identity with it. What protects the
/// person still counts for Bob: the new key of their own device, the removal of the phone that this key
/// signs, and a recovery. Only what the phone adds beyond the limits does not, and neither does another
/// device or a second new key.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_full_identity_still_takes_what_protects_a_person() {
    let set = IdentityRecord::DeviceSet;
    let journal = Journal::new(20_060, |_| Vec::new()).await;
    let first = journal.met.alice.device;
    let by_phone = (journal.phone.id, &journal.phone.key);
    // The first device, the phone and the tablet are there already.
    let mut records: Vec<_> = (0..DEVICES - 3 + 1)
        .map(|number| {
            set(admitted(journal.linked(
                &device_of_many(number),
                by_phone,
                1,
            )))
        })
        .collect();
    records.extend(journal.many_keys(&journal.phone, 4_100));
    let next = device_key(150);
    let desk = Device::new(103);
    let recovered = Device::new(104);
    // The journal records it below. A recovery dated after its receipt would not count.
    let certificate = recovered.recovered(
        journal.met.alice.principal,
        &journal.code,
        journal.met.pki.now(),
    );
    records.extend([
        set(journal.rekeyed(first, &journal.key, 150, 8_000)),
        set(journal.rekeyed(first, &next, 151, 8_001)),
        set(admitted(journal.linked(&desk, (first, &next), 8_002))),
        set(journal.removed(&journal.phone, &next, 8_003)),
        recovered.announcement(&certificate, &journal.code),
    ]);
    journal.met.broker.keep_journal(journal.listed(records));
    let read = journal.met.read_by(0).await;
    let there = devices(&read);
    assert_eq!(there.len() as u64, DEVICES + 1);
    assert_eq!(there.last(), Some(&recovered.id));
    let own = read
        .rotations
        .iter()
        .filter(|held| held.rotation.device == first);
    assert_eq!(own.count(), 1);
    // 4,096 keys, and one more of each device.
    assert_eq!(read.rotations.len(), 4_098);
    assert_eq!(gone(&read), [journal.phone.id]);
}

/// §4.6: one recovery too many counts for nobody, and a removal behind it does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_so_many_recoveries_count() {
    let journal = Journal::new(20_070, |_| Vec::new()).await;
    let mut last = None;
    let mut records = Vec::new();
    for number in 0..=RECOVERIES {
        let code = last.as_ref().unwrap_or(&journal.code);
        let device = Device::new(110 + number);
        let at = journal.at(10 + i64::from(number));
        let certificate = device.recovered(journal.met.alice.principal, code, at);
        let next = other_code(6_000 + u64::from(number));
        records.push(device.announcement_with(&certificate, code, &next));
        last = Some(next);
    }
    let removed = journal.removed(&journal.phone, &journal.key, 100);
    records.push(IdentityRecord::DeviceSet(removed));
    journal.met.broker.keep_journal(journal.listed(records));
    let read = journal.met.read_by(0).await;
    let last = Device::new(110 + RECOVERIES - 1);
    assert_eq!(devices(&read).len(), 3 + usize::from(RECOVERIES));
    assert_eq!(devices(&read).last(), Some(&last.id));
    assert_eq!(gone(&read), [journal.phone.id]);
}

/// §4.6: neither an invalid objection nor thousands of them count. A real
/// objection behind them still prevents the recovered device from linking.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_signed_objections_end_what_a_recovery_may_do() {
    for (seed, links) in [(20_080, true), (20_090, false)] {
        let journal = Journal::new(seed, |_| Vec::new()).await;
        let pki = &journal.met.pki;
        let recovered = Device::new(104);
        let desk = Device::new(103);
        let certificate =
            recovered.recovered(journal.met.alice.principal, &journal.code, journal.at(20));
        let mut entries = journal.listed(vec![recovered.announcement(&certificate, &journal.code)]);
        let at = entries.last().unwrap().receipt.statement.sequenced_at;
        let nobody = (0..2_800).map(|number| objection(&certificate, at, &one_of_many(number)));
        let valid = (!links).then(|| objection(&certificate, at, &journal.key));
        let linked = journal.linked(&desk, (recovered.id, &recovered.key), 30);
        for record in nobody
            .chain(valid)
            .chain([IdentityRecord::DeviceSet(admitted(linked))])
        {
            entries.push(journaled(pki, entries.len() as u64 + 1, pki.now(), record));
        }
        journal.met.broker.keep_journal(entries);
        let there = devices(&journal.met.read_by(0).await);
        assert!(there.contains(&recovered.id));
        assert_eq!(there.contains(&desk.id), links);
    }
}

/// §4.3: where an identity has room for no other device, the person's own device says so before it
/// links one that nobody would count.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_full_identity_links_no_device() {
    let met = Met::new([20_100]).await;
    met.declare(2, ControllerSeparation::Cc3).await;
    let (key, since) = met.first_device();
    let (alice, principal) = (&met.alice.endpoint, met.alice.principal);
    let mut facts = alice.identity_facts(principal).await.unwrap();
    let by = Admitter::Device(met.alice.device);
    facts.chain.extend((1..DEVICES).map(|number| {
        let device = device_of_many(number);
        {
            let certificate = Signed::sign(device.certificate(principal, by, since), &key).unwrap();
            ChainEntry {
                proof: rtk_identity::DeviceProof::direct(&certificate, &device.key).unwrap(),
                certificate,
                signer: key.verifying_key(),
            }
        }
    }));
    alice.record_principal(facts).await.unwrap();
    let there = alice.identity_facts(principal).await.unwrap().chain.len();
    assert_eq!(there as u64, DEVICES);

    // Importing a complete card must preserve the recovery reservation too.
    let mut card = alice.identity_facts(principal).await.unwrap();
    let extra = device_of_many(DEVICES);
    card.chain.push({
        let certificate = Signed::sign(extra.certificate(principal, by, since), &key).unwrap();
        ChainEntry {
            proof: rtk_identity::DeviceProof::direct(&certificate, &extra.key).unwrap(),
            certificate,
            signer: key.verifying_key(),
        }
    });
    let refused = alice.record_principal(card).await.unwrap_err();
    assert_eq!(refused.outcome(), Outcome::NotAdmitted);
    assert!(refused.explanation().unwrap().contains("linked devices"));

    let place = tempfile::tempdir().unwrap();
    let store = rtk_store::EndpointStore::open(place.path().join("endpoint.db")).unwrap();
    let keystore = Arc::new(rtk_crypto::MemoryKeyStore::new());
    let other = rtk_sdk::Endpoint::create(store, met.pki.config(keystore, 20_103)).await;
    let invitation = alice.link_invitation().await.unwrap();
    let offer = other.unwrap().link_offer(invitation.clone()).await;
    let proposed = alice.propose_link(invitation, offer.unwrap().0).await;
    let rtk_sdk::LinkProposal::Pending(proposal) = proposed.unwrap() else {
        panic!("nobody confirmed the link yet");
    };
    let refused = met.confirm_in_shell(proposal).await.unwrap_err();
    assert_eq!(refused.outcome(), Outcome::NotAdmitted);
    let reason = refused.explanation().unwrap();
    assert!(reason.contains("linked devices") && reason.contains("organization"));
    let held = alice.identity_facts(principal).await.unwrap().chain.len();
    assert_eq!(held, there);
}

/// §4.5: a device gets a new key, removes another device with it and gets the next key, all behind the
/// same certificate. Each of the three counts, and so does what the last key signs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_a_new_key_signed_counts_beside_the_one_after_it() {
    let journal = Journal::new(20_110, |_| Vec::new()).await;
    let first = journal.met.alice.device;
    let (one, two) = (device_key(150), device_key(151));
    let desk = Device::new(103);
    let changes = vec![
        journal.rekeyed(first, &journal.key, 150, 10),
        journal.removed(&journal.phone, &one, 11),
        journal.rekeyed(first, &one, 151, 12),
        journal.recoded(&journal.code, 9_970, &two, 13),
        admitted(journal.linked(&desk, (first, &two), 14)),
    ];
    let read = journal.read(changes).await;
    assert_eq!(gone(&read), [journal.phone.id]);
    assert_eq!((read.rotations.len(), read.recovery_changes.len()), (2, 1));
    assert_eq!(devices(&read).last(), Some(&desk.id));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cancelling_a_read_resumes_after_the_last_verified_page() {
    let met = Met::new([20_117]).await;
    met.broker.serve_journal_pages(JournalPage::StallAfterFirst);
    let endpoint = &met.alice.endpoint;
    tokio::select! {
        result = endpoint.sync_identity(&met.a) => panic!("unexpected completion: {:?}", result.err()),
        Ok(()) = tokio::time::timeout(WAIT, async {
            while !met.broker.take_identity_reads().iter().any(|read| read.2 == 1) {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        }) => {}
    }
    met.broker
        .serve_journal_pages(JournalPage::EmptyUnsigned { through: 2 });
    assert!(endpoint.sync_identity(&met.a).await.is_err());
    assert_eq!(met.broker.take_identity_reads()[0].2, 1);
    assert_eq!(endpoint.identity_journal_through().await.unwrap(), 1);
}

/// Deriving somebody's devices goes through all of their journal. Bob does it once for all the pages
/// that are there, not once for each.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_pages_of_a_journal_are_taken_on_together() {
    logged();
    let journal = Journal::new(20_120, |_| Vec::new()).await;
    let records = journal.many_keys(&journal.phone, 1_000);
    journal.met.broker.keep_journal(journal.listed(records));
    let offset = logged().len();
    assert_eq!(journal.met.read_by(0).await.rotations.len(), 1_000);
    let entries: Vec<_> = journal
        .derived_since(offset)
        .iter()
        .map(|(entries, _)| *entries)
        .collect();
    assert_eq!(entries, [1_002.0]);
}

/// §4.6. A grant can wait for publication. A different spend in the journal ends it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pending_grant_yields_only_to_a_recorded_spend() {
    let met = Met::new([10_010, 10_011]).await;
    let (key, since) = met.first_device();
    let first = other_code(10_012);
    met.bind(&first, &key, since).await;
    met.read_by(0).await;
    let endpoint = &met.others[0].0.endpoint;
    let principal = met.alice.principal;
    let admit = async |device: Device, signer: &RecoveryCode| {
        let certificate = device.recovered(principal, signer, met.pki.now());
        let IdentityRecord::Recovery {
            announcement,
            code: Some(code),
            ..
        } = device.announcement(&certificate, signer)
        else {
            panic!("missing spend")
        };
        let admission = rtk_identity::RecoveryAdmission {
            certificate,
            rotation: code.rotation,
            device_signature: code.device_signature,
            announcement,
            controllers: None,
        };
        endpoint
            .admit_recovered_device(admission, met.pki.authority_cert.key)
            .await
            .unwrap();
    };
    admit(Device::new(60), &first).await;
    met.read_by(0).await;
    assert_eq!(
        endpoint.unannounced_devices(principal).await.unwrap(),
        [Device::new(60).id]
    );
    let next = other_code(10_013);
    let rotation = RecoveryKeyRotation {
        role: None,
        controllers: None,
        backup_key: None,
        principal,
        new_key: next.verifying_key(),
        rotated_at: met.pki.now(),
        old_key: Some(first.verifying_key()),
    };
    let device_signature = key
        .sign(DEVICE_SET_RECOVERY_KEY_ROTATION, &rotation)
        .unwrap();
    met.submit(IdentityRecord::DeviceSet(
        DeviceSetChange::RecoveryRotated {
            rotation: signed(rotation, &first),
            device_signature,
            signer: key.verifying_key(),
        },
    ))
    .await;
    let held = met.read_by(0).await;
    assert_eq!(devices(&held), [met.alice.device]);
    assert_eq!(held.recovery_changes.len(), 1);
    assert!(
        endpoint
            .unannounced_devices(principal)
            .await
            .unwrap()
            .is_empty()
    );
    admit(Device::new(61), &next).await;
    assert_eq!(
        endpoint.unannounced_devices(principal).await.unwrap(),
        [Device::new(61).id]
    );
}

/// Same three signed changes before and after advancing the journal cursor (§4.3, §4.5).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn review_notices_retry_the_link_before_the_next_key() {
    let j = Journal::new(20_200, |_| vec![]).await;
    let desk = Device::new(93);
    let laptop = Device::new(94);
    let entries = j.entries(vec![
        admitted(j.linked(&laptop, (desk.id, &desk.key), 2)),
        admitted(j.linked(&desk, (j.met.alice.device, &j.key), 1)),
        j.rekeyed(desk.id, &desk.key, 95, 3),
    ]);
    j.met.broker.keep_journal(entries[..2].to_vec());
    let initial = j.met.read_by(0).await;
    assert_eq!(
        devices(&initial),
        [j.met.alice.device, j.phone.id, j.tablet.id]
    );
    for notice in &entries[2..] {
        j.met.say_to(0, j.space, notice).await;
    }
    let bob = &j.met.others[0].0.endpoint;
    let heard = bob.identity_devices(j.met.alice.principal).await.unwrap();
    j.met.broker.keep_journal(entries);
    let read = j.met.read_by(0).await;
    let expected = [
        j.met.alice.device,
        j.phone.id,
        j.tablet.id,
        desk.id,
        laptop.id,
    ];
    assert_eq!(devices(&read), expected);
    assert_eq!(read.rotations.len(), 1);
    assert_eq!(
        heard.iter().map(|c| c.statement.device).collect::<Vec<_>>(),
        expected
    );
}

/// An ordinary code change can wait on a sequence of earlier changes (§4.6).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn review_code_waits_until_its_predecessor_arrives() {
    for predecessors in [16_u64, 17] {
        let j = Journal::new(20_210 + 2 * predecessors, |_| vec![]).await;
        let mut previous = None;
        let mut changes = Vec::new();
        for n in 1..=predecessors + 1 {
            let seed = 50_000 + n;
            let from = previous.as_ref().unwrap_or(&j.code);
            changes.push(j.recoded(from, seed, &j.key, i64::try_from(n).unwrap()));
            previous = Some(other_code(seed));
        }
        changes.rotate_right(1);
        let held = j.read(changes).await;
        assert_eq!(held.recovery_changes.len() as u64, predecessors + 1);
        assert_eq!(
            held.recovery_changes
                .last()
                .unwrap()
                .rotation
                .statement
                .new_key,
            previous.unwrap().verifying_key()
        );
    }
}

/// Both parts of a settlement count once its target is known (§4.6, §4.7).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn review_settlement_waits_for_its_device() {
    let j = Journal::new(20_220, |_| vec![]).await;
    let desk = Device::new(96);
    let link = admitted(j.linked(&desk, (j.met.alice.device, &j.key), 1));
    let entries = j.listed(vec![
        j.settled(&desk, &j.key, (&j.code, 50_100), 2),
        IdentityRecord::DeviceSet(link),
    ]);
    j.met.broker.keep_journal(entries);
    let read = j.met.read_by(0).await;
    assert!(devices(&read).contains(&desk.id));
    assert_eq!(read.recovery_changes.len(), 1);
    assert_eq!(gone(&read), [desk.id]);
}

/// The writer should learn that the recovery list is full before recording the new device (§4.6).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn review_recovery_limit_is_checked_before_recording() {
    let j = Journal::new(20_230, |_| vec![]).await;
    let principal = j.met.alice.principal;
    let mut previous = None;
    let mut records = Vec::new();
    for n in 0..RECOVERIES {
        let device = Device::new(110 + n);
        let from = previous.as_ref().unwrap_or(&j.code);
        let to = other_code(51_000 + u64::from(n));
        let certificate = device.recovered(principal, from, j.at(1 + i64::from(n)));
        records.push(device.announcement_with(&certificate, from, &to));
        previous = Some(to);
    }
    j.met.broker.keep_journal(j.listed(records));
    let before = j.met.read_by(0).await;
    assert_eq!(before.recovery_changes.len(), usize::from(RECOVERIES));
    let new = Device::new(150);
    let from = previous.unwrap();
    let certificate = new.recovered(principal, &from, j.met.pki.now());
    let IdentityRecord::Recovery {
        announcement,
        code: Some(code),
        ..
    } = new.announcement(&certificate, &from)
    else {
        unreachable!()
    };
    let admission = rtk_identity::RecoveryAdmission {
        certificate,
        rotation: code.rotation,
        device_signature: code.device_signature,
        announcement,
        controllers: None,
    };
    let authority = &j.met.others[0].0.endpoint;
    let result = authority
        .admit_recovered_device(admission, j.met.pki.authority_cert.key)
        .await;
    let after = authority.identity_facts(principal).await.unwrap();
    assert_eq!(after.chain.len(), before.chain.len());
    assert_eq!(after.recovery_changes, before.recovery_changes);
    assert_eq!(
        result.err().map(|error| error.outcome()),
        Some(Outcome::NotAdmitted)
    );
}

/// A full ordinary code list must be detected before a settlement is submitted (§4.6).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn review_full_code_list_is_checked_before_settlement() {
    let j = Journal::before_introduction(20_240, |_| vec![]).await;
    let principal = j.met.alice.principal;
    let (_, since) = j.met.first_device();
    let bound = DeviceSetChange::RecoveryBound {
        binding: binding(principal, &j.code, &j.key, since),
    };
    let mut changes = vec![bound, admitted(j.met.alice.facts.chain[1].clone())];
    let mut previous = None;
    for n in 1..=4_064_u64 {
        let seed = 52_000 + n;
        let from = previous.as_ref().unwrap_or(&j.code);
        changes.push(j.recoded(from, seed, &j.key, i64::try_from(n).unwrap()));
        previous = Some(other_code(seed));
    }
    let pki = &j.met.pki;
    let entries = (1..).zip(changes).map(|(position, change)| {
        journaled(pki, position, pki.now(), IdentityRecord::DeviceSet(change))
    });
    j.met.broker.keep_journal(entries.collect());
    let alice = &j.met.alice.endpoint;
    alice.sync_identity(&j.met.a).await.unwrap();
    let before = alice.identity_facts(principal).await.unwrap();
    assert_eq!(before.recovery_changes.len(), 4_064);
    let cursor = alice.identity_journal_through().await.unwrap();
    let request = alice.settlement_request(j.phone.id).await.unwrap();
    let from = previous.unwrap();
    let proof = rtk_identity::SettlementProof {
        consent: signed(
            rtk_identity::DeviceSetRecoveryRemoval {
                role: None,
                principal,
                device: j.phone.id,
                removed_at: request.not_before,
            },
            &from,
        ),
        rotation: signed(
            RecoveryKeyRotation {
                role: None,
                controllers: None,
                backup_key: None,
                principal,
                new_key: other_code(57_000).verifying_key(),
                rotated_at: request.not_before,
                old_key: None,
            },
            &from,
        ),
    };
    // The last accepted rotation is idempotent even though a new one has no room.
    let last = before.recovery_changes.last().unwrap().rotation.clone();
    alice.change_recovery_code(&j.met.a, last).await.unwrap();
    let ordinary = alice
        .change_recovery_code(&j.met.a, proof.rotation.clone())
        .await;
    assert_eq!(ordinary.unwrap_err().outcome(), Outcome::NotAdmitted);
    let signature = j
        .key
        .sign(DEVICE_SET_RECOVERY_KEY_ROTATION, &proof.rotation.statement)
        .unwrap();
    let refused = alice
        .record_recovery_change(proof.rotation.clone(), signature, j.key.verifying_key())
        .await
        .unwrap_err();
    assert_eq!(refused.outcome(), Outcome::NotAdmitted);
    assert!(refused.explanation().unwrap().contains("code changes"));
    let result = alice.settle_recovery(&j.met.a, proof).await;
    alice.sync_identity(&j.met.a).await.unwrap();
    let after = alice.identity_facts(principal).await.unwrap();
    assert_eq!(gone(&after), gone(&before));
    assert_eq!(after.recovery_changes, before.recovery_changes);
    assert_eq!(alice.identity_journal_through().await.unwrap(), cursor);
    assert_eq!(
        result.err().map(|error| error.outcome()),
        Some(Outcome::NotAdmitted)
    );
}

/// §4.6, §4.7, §4.11: the journal's order decides what follows what, and no date does. A settlement
/// that its signers dated before another removal counts whole where it stands.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_settlement_counts_where_it_stands_whatever_its_date() {
    let j = Journal::new(20_260, |_| vec![]).await;
    j.met.broker.keep_journal(j.listed(vec![
        IdentityRecord::DeviceSet(j.removed(&j.tablet, &j.key, 30)),
        j.settled(&j.phone, &j.key, (&j.code, 51_111), 20),
    ]));
    let held = j.met.read_by(0).await;
    assert_eq!(gone(&held), [j.tablet.id, j.phone.id]);
    let [change] = &held.recovery_changes[..] else {
        panic!("{:?}", held.recovery_changes);
    };
    let next = other_code(51_111).verifying_key();
    assert_eq!(change.rotation.statement.new_key, next);
}

/// §4.3, §4.6: a removed device signed a change of the code while it was there, and somebody kept a
/// code that was used up since and signed another next one with it. Whatever they dated it, brought
/// into the journal behind the removal or behind the next code it changes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_change_of_the_code_brought_late_counts_for_nothing_whatever_its_date() {
    let j = Journal::new(20_265, |_| vec![]).await;
    let good = other_code(51_113);
    let mut late = Vec::new();
    for (n, at) in [10, 25, 90].into_iter().enumerate() {
        let to = 51_114 + 10 * n as u64;
        late.extend([
            // The removed device, with the code in force and with the one before.
            j.recoded(&good, to, &j.tablet.key, at),
            j.recoded(&j.code, to + 1, &j.tablet.key, at),
            // A device that is still there, with the code before.
            j.recoded(&j.code, to + 2, &j.key, at),
        ]);
    }
    let mut changes = vec![
        j.removed(&j.tablet, &j.key, 20),
        j.recoded(&j.code, 51_113, &j.key, 30),
    ];
    changes.extend(late);
    j.met.broker.keep_journal(j.entries(changes));
    let held = j.met.read_by(0).await;
    assert_eq!(gone(&held), [j.tablet.id]);
    let [change] = &held.recovery_changes[..] else {
        panic!("{:?}", held.recovery_changes);
    };
    assert_eq!(change.rotation.statement.new_key, good.verifying_key());
}

/// §4.6. A different removal cannot authorize this settlement's code change.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_settlement_cannot_change_the_code_without_its_removal() {
    let j = Journal::new(20_270, |_| vec![]).await;
    j.met.broker.keep_journal(j.listed(vec![
        IdentityRecord::DeviceSet(j.removed(&j.phone, &j.key, 10)),
        j.settled(&j.phone, &j.key, (&j.code, 51_112), 20),
    ]));
    let held = j.met.read_by(0).await;
    assert_eq!(gone(&held), [j.phone.id]);
    assert!(held.recovery_changes.is_empty());
}

/// Count the complete derivation including previous pages, date checks and the
/// final candidate. The last read appends just one change to a long history.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn code_history_work_is_bounded_per_entry_in_each_derivation() {
    logged();
    let j = Journal::new(20_280, |_| vec![]).await;
    let mut codes = Vec::new();
    let mut previous = None;
    for n in 1..=257_u64 {
        let seed = 58_000 + n;
        let from = previous.as_ref().unwrap_or(&j.code);
        codes.push(j.recoded(from, seed, &j.key, i64::try_from(n).unwrap()));
        previous = Some(other_code(seed));
    }
    let entries = j.entries(codes);
    for changes in [64, 256, 257] {
        let count = changes + 2;
        j.met.broker.keep_journal(entries[..count].to_vec());
        let offset = logged().len();
        let read = j.met.read_by(0).await;
        assert_eq!(read.recovery_changes.len(), changes);
        let work = j.derived_since(offset);
        assert_eq!(work.len(), 1, "{work:?}");
        let (records, steps) = work[0];
        assert_eq!(records, count as f64);
        // Loading, indexing, trying and checking the result all visit the
        // prefix. A scan of all preceding code dates per change is too much.
        assert!((4.0 * records..12.0 * records).contains(&steps), "{work:?}");
    }
}

/// §4.6: Alice's computer is its own identity authority and made a code. Whoever has
/// its key had another first code journaled before. Nobody accepted that one here, so the computer
/// itself admits nobody with it. Once she accepted it, it does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_authority_admits_nobody_to_itself_with_a_code_its_owner_did_not_accept() {
    let mut met = Met::new([30_100]).await;
    let (key, since) = met.first_device();
    with_code(&mut met.alice).await;
    let foreign = other_code(30_101);
    met.bind(&foreign, &key, since).await;
    let alice = &met.alice;
    alice.endpoint.sync_identity(&met.a).await.unwrap();
    assert_eq!(met.alerts().await, [(foreign.verifying_key(), true)]);
    let new = Device::new(59);
    let certificate = new.recovered(alice.principal, &foreign, met.pki.now());
    let IdentityRecord::Recovery {
        announcement,
        code: Some(code),
        ..
    } = new.announcement(&certificate, &foreign)
    else {
        panic!("no recovery");
    };
    let admission = rtk_identity::RecoveryAdmission {
        certificate,
        rotation: code.rotation,
        device_signature: code.device_signature,
        announcement,
        controllers: None,
    };
    let admit = async || {
        let authority = met.pki.authority_cert.key;
        let admitted = alice
            .endpoint
            .admit_recovered_device(admission.clone(), authority);
        admitted.await.map(|_| ()).map_err(|error| error.outcome())
    };
    assert_eq!(admit().await, Err(Outcome::NotAdmitted));

    let alerts = alice.endpoint.transparency_status().await.unwrap().alerts;
    let accept = rtk_sdk::identity_ops::IdentityDecision::AcceptAlerts { alerts };
    let proposal = alice
        .endpoint
        .prepare_identity_decision(accept)
        .await
        .unwrap();
    let confirmation = common::confirmed(alice, proposal).await;
    let accepted = alice
        .endpoint
        .confirm_identity(&met.a, proposal, confirmation);
    accepted.await.unwrap();
    assert_eq!(admit().await, Ok(()));
}

/// §4.6: a recovery with a code that people know from a card and that no entry names yet. Then the
/// first device names it, behind a further device: that counts for nobody, so the recovery does not
/// either, whoever had taken it before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_first_code_journaled_after_a_recovery_takes_it_back_for_everybody() {
    let mut j = Journal::new(30_110, |_| Vec::new()).await;
    let code = other_code(9_921);
    j.met.told(30_112, &code).await;
    let (principal, new) = (j.met.alice.principal, Device::new(98));
    let certificate = new.recovered(principal, &j.code, j.at(20));
    let since = j.met.first_device().1;
    let entries = j.listed(vec![
        new.announcement(&certificate, &j.code),
        IdentityRecord::DeviceSet(DeviceSetChange::RecoveryBound {
            binding: binding(principal, &j.code, &j.key, since),
        }),
    ]);
    j.met.broker.keep_journal(entries[..3].to_vec());
    assert!(devices(&j.met.read_by(0).await).contains(&new.id));
    j.met.broker.keep_journal(entries);
    for reader in [0, 1] {
        let held = j.met.read_by(reader).await;
        assert_eq!(
            devices(&held),
            [j.met.alice.device, j.phone.id, j.tablet.id]
        );
    }
}

/// Alice's devices that count and the recovery code in force, as somebody holds them.
fn counting(facts: &PrincipalFacts) -> (BTreeSet<DeviceId>, Option<VerifyingKey>) {
    let gone = gone(facts);
    let mut there: BTreeSet<_> = devices(facts).into_iter().collect();
    there.retain(|device| !gone.contains(device));
    let last = facts.recovery_changes.last();
    let code = last.map(|change| change.rotation.statement.new_key);
    (there, code)
}

impl Journal {
    /// Three people who know Alice's first devices and her code read `entries`. One hears of them in a
    /// space, the last one first, and then reads them all. One reads them one by one and restarts before the last page. One was
    /// never told of anything and reads them at once. The first two were shown `card` with her as well.
    /// Returns what all of them hold in the end.
    async fn agreed(
        &mut self,
        entries: &[IdentityNotice],
        card: &[ChainEntry],
    ) -> (BTreeSet<DeviceId>, Option<VerifyingKey>) {
        let genuine = self.met.alice.facts.clone();
        self.met.alice.facts.chain.extend(card.iter().cloned());
        let first = self.met.others.len();
        let seed = self.start + 1_000 * first as u64;
        self.met.broker.keep_journal(entries[..2].to_vec());
        let space = self.met.told(seed, &self.code).await;
        self.met.told(seed + 1, &self.code).await;
        self.met.alice.facts = genuine;
        self.met.told(seed + 2, &self.code).await;
        for heard in entries[2..].iter().rev() {
            self.met.say_to(first, space, heard).await;
        }
        for read in 2..=entries.len() {
            self.met.broker.keep_journal(entries[..read].to_vec());
            self.met.read_by(first + 1).await;
            if read + 1 == entries.len() {
                self.met.reopen_reader(first + 1).await;
            }
        }
        let once = self.met.read_by(first + 2).await;
        let journaled = devices(&once);
        for reader in [first, first + 1] {
            let mut held = self.met.read_by(reader).await;
            assert_eq!(counting(&held), counting(&once));
            // A card can also name a removed device whose certificate has
            // not reached the journal. Only card readers can attach that removal.
            for entry in card {
                let id = entry.certificate.statement.device;
                if !journaled.contains(&id) && devices(&held).contains(&id) {
                    assert!(gone(&held).contains(&id));
                    held.chain.retain(|e| e.certificate.statement.device != id);
                    held.removals.retain(|r| r.removal.statement.device != id);
                }
            }
            assert_eq!(held.chain, once.chain);
            assert_eq!(held.rotations, once.rotations);
            assert_eq!(held.removals, once.removals);
            assert_eq!(held.recovery_changes, once.recovery_changes);
        }
        counting(&once)
    }

    /// The same for `changes` behind the phone and the tablet.
    async fn agreed_on(
        &mut self,
        changes: Vec<DeviceSetChange>,
    ) -> (BTreeSet<DeviceId>, Option<VerifyingKey>) {
        let entries = self.entries(changes);
        self.agreed(&entries, &[]).await
    }

    /// Alice's first devices.
    fn own(&self) -> [DeviceId; 3] {
        [self.met.alice.device, self.phone.id, self.tablet.id]
    }

    /// `records` behind the phone and the tablet, each taken at so many milliseconds after the devices
    /// were linked by the server's clock.
    fn taken_at(&self, records: Vec<(i64, IdentityRecord)>) -> Vec<IdentityNotice> {
        let mut entries = self.entries(Vec::new());
        for (at, record) in records {
            let position = entries.len() as u64 + 1;
            entries.push(journaled(&self.met.pki, position, self.at(at), record));
        }
        entries
    }

    /// `device` states that it holds Alice's controllers.
    fn decides(&self, device: &Device) -> IdentityRecord {
        let principal = self.met.alice.principal;
        let holding = |key: &SigningKey| {
            let holding = rtk_identity::ControllerHolding {
                principal,
                device: device.id,
                key: key.verifying_key(),
            };
            Signed::sign(holding, key).unwrap()
        };
        let standing = rtk_identity::DeviceStanding {
            principal,
            device: device.id,
            host: rtk_identity::HostMark::default(),
            serves_agents: false,
            controllers: common::controller_keys(principal)
                .iter()
                .map(holding)
                .collect(),
            classes: None,
            at: self.at(5),
        };
        IdentityRecord::DeviceStanding(Signed::sign(standing, &device.key).unwrap())
    }
}

/// §4.6: changes of the code that no code of Alice's made, settlements with one, and changes that wait
/// for the key of a device which comes and goes. Whoever derives her devices looks at each of them a
/// few times at most, however many good changes follow. What counts is the same for everybody.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn changes_that_never_count_do_not_multiply_the_work() {
    logged();
    let mut j = Journal::new(30_200, |_| vec![]).await;
    let foreign = |n: u64| other_code(70_000 + n);
    let desks: Vec<_> = (120..180).map(Device::new).collect();
    let mut records = Vec::new();
    for (n, desk) in (0..300).zip(desks.iter().cycle()) {
        let named = j.recoded(&foreign(n), 80_000 + n, &j.key, 60_000);
        let mut unnamed = named.clone();
        if let DeviceSetChange::RecoveryRotated {
            rotation,
            device_signature,
            ..
        } = &mut unnamed
        {
            rotation.statement.old_key = None;
            *device_signature = (j.key)
                .sign(DEVICE_SET_RECOVERY_KEY_ROTATION, &rotation.statement)
                .unwrap();
            *rotation = signed(rotation.statement.clone(), &foreign(n));
        }
        // Each desk signs five changes and is removed as soon as it arrives.
        let waits = j.recoded(&j.code, 85_000 + n, &desk.key, 60_000);
        records.extend([named, unnamed, waits].map(IdentityRecord::DeviceSet));
        if n % 10 == 0 {
            records.push(j.settled(&j.tablet, &j.key, (&foreign(n), 90_000 + n), 60_000));
        }
    }
    // Each removal stands before the changes waiting for its signer.
    let removed = |device: &Device| IdentityRecord::DeviceSet(j.removed(device, &device.key, 50));
    records.splice(0..0, desks.iter().map(removed));
    for (n, device) in (0..).zip(&desks) {
        let entry = j.linked(device, (j.met.alice.device, &j.key), 100 + n);
        records.push(IdentityRecord::DeviceSet(admitted(entry)));
    }
    let mut previous = None;
    for n in 1..=300_u64 {
        let from = previous.as_ref().unwrap_or(&j.code);
        let at = 61_000 + i64::try_from(n).unwrap();
        let change = j.recoded(from, 58_000 + n, &j.key, at);
        records.push(IdentityRecord::DeviceSet(change));
        previous = Some(other_code(58_000 + n));
    }
    let entries = j.listed(records);
    j.met.told(30_202, &j.code).await;
    j.met.broker.keep_journal(entries.clone());
    let held = counting(&j.met.read_by(0).await);
    let steps = j.steps_per_entry();
    assert!(
        steps < 12.0,
        "{steps} for each of {} entries",
        entries.len()
    );
    assert_eq!(held.1, previous.map(|code| code.verifying_key()));
    assert_eq!(held.0, j.own().into());

    // In parts, with a part that ends amid what waits.
    for read in [3, 500, entries.len() - 200, entries.len()] {
        j.met.broker.keep_journal(entries[..read].to_vec());
        j.met.read_by(1).await;
    }
    assert_eq!(counting(&j.met.read_by(1).await), held);
}

/// §4.6: a change of the code can stand in the journal before the one that puts its code in force: two
/// of Alice's devices wrote at the same time. It says which code it replaces, and counts once that is
/// in force. One that names a wrong code keeps no other out, and of two that replace the same one the
/// first counts.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_change_of_the_code_that_comes_early_waits_for_the_code_it_names() {
    let mut j = Journal::new(30_210, |_| vec![]).await;
    let [second, third] = [30_211, 30_212].map(other_code);
    let mut wrong = j.recoded(&j.code, 30_213, &j.key, 5);
    if let DeviceSetChange::RecoveryRotated {
        rotation,
        device_signature,
        ..
    } = &mut wrong
    {
        // Signed with the first code, which knows nothing of the second.
        rotation.statement.old_key = Some(second.verifying_key());
        *device_signature = (j.key)
            .sign(DEVICE_SET_RECOVERY_KEY_ROTATION, &rotation.statement)
            .unwrap();
        *rotation = signed(rotation.statement.clone(), &j.code);
    }
    let changes = vec![
        wrong,
        j.recoded(&second, 30_212, &j.phone.key, 20),
        j.recoded(&second, 30_214, &j.key, 21),
        j.recoded(&j.code, 30_211, &j.key, 10),
        j.recoded(&j.code, 30_215, &j.key, 30),
    ];
    let held = j.agreed_on(changes).await;
    assert_eq!(held, (j.own().into(), Some(third.verifying_key())));
}

/// §4.3, §4.7: Alice's first device removes a desk that her tablet linked and that the journal does not
/// have yet, and then changes its key or is removed itself. The desk is gone for everybody, whether
/// they knew it from a card or not and whether the journal lets it in later or never does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_removal_outlasts_its_signer_and_waits_for_its_device() {
    for (seed, goes) in [(30_220, false), (30_230, true)] {
        let mut j = Journal::new(seed, |_| vec![]).await;
        let desk = Device::new(97);
        let entry = j.linked(&desk, (j.tablet.id, &j.tablet.key), 10);
        let first = Device {
            id: j.met.alice.device,
            key: j.key.clone(),
        };
        let next = if goes {
            j.removed(&first, &j.phone.key, 30)
        } else {
            j.rekeyed(first.id, &j.key, 150, 30)
        };
        let further = Device::new(98);
        let by_desk = j.linked(&further, (desk.id, &desk.key), 40);
        let changes = vec![
            j.removed(&desk, &j.key, 20),
            next,
            admitted(entry.clone()),
            admitted(by_desk),
        ];
        let entries = j.entries(changes);
        let mut own = BTreeSet::from(j.own());
        if goes {
            own.remove(&first.id);
        }
        for read in [4, 5, 6] {
            let held = j
                .agreed(&entries[..read], std::slice::from_ref(&entry))
                .await;
            assert_eq!(held.0, own, "after {read} entries, signer gone: {goes}");
        }
    }
}

/// §4.3: a device that was removed is out for good, whether anybody knew it then or not. The same
/// computer comes back as a new device, in both cases.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_removed_before_anybody_knew_it_comes_back_like_any_other() {
    for (seed, known) in [(30_240, true), (30_250, false)] {
        let mut j = Journal::new(seed, |_| vec![]).await;
        let first = (j.met.alice.device, &j.key.clone());
        let [desk, new] = [97, 98].map(Device::new);
        let again = |at| admitted(j.linked(&desk, first, at));
        let removal = j.removed(&desk, &j.key, 20);
        let before = if known {
            vec![again(10), removal]
        } else {
            vec![removal, again(10)]
        };
        let after = [again(30), admitted(j.linked(&new, first, 40))];
        let changes = before.into_iter().chain(after).collect();
        let held = j.agreed_on(changes).await.0;
        let mut expected = BTreeSet::from(j.own());
        expected.insert(new.id);
        assert_eq!(held, expected, "known: {known}");
    }
}

/// §4.6, §4.11: the first device and the code settle that a desk goes, which some know from a card
/// alone. It goes for them too, the code changes for everybody, and the desk stays out where the
/// journal lets it in later.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_settlement_ends_a_device_that_the_journal_does_not_have() {
    let mut j = Journal::new(30_260, |_| vec![]).await;
    let desk = Device::new(97);
    let entry = j.linked(&desk, (j.tablet.id, &j.tablet.key), 10);
    let entries = j.listed(vec![
        j.settled(&desk, &j.key, (&j.code, 30_261), 20),
        IdentityRecord::DeviceSet(j.rekeyed(j.met.alice.device, &j.key, 150, 30)),
        IdentityRecord::DeviceSet(admitted(entry.clone())),
    ]);
    let next = other_code(30_261).verifying_key();
    for read in [3, 4, 5] {
        let held = j
            .agreed(&entries[..read], std::slice::from_ref(&entry))
            .await;
        assert_eq!(held, (j.own().into(), Some(next)), "after {read} entries");
    }
}

/// §4.6, §4.11: a thief with Alice's code and her tablet has a settlement journaled that would remove
/// her deciding phone, signed with a key that the tablet does not have yet. The phone objects to the
/// thief's recovery and ends it, and with it the code. Then the tablet takes that key. The settlement
/// comes to count only there, where the code is void: so it changes nothing for anybody.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_settlement_that_waited_is_judged_by_the_code_where_it_would_count() {
    let mut j = Journal::new(30_270, |_| vec![]).await;
    let principal = j.met.alice.principal;
    let thief = Device::new(101);
    let certificate = thief.recovered(principal, &j.code, j.at(10));
    let theirs = other_code(30_271);
    let recovery = thief.announcement_with(&certificate, &j.code, &theirs);
    let next = device_key(150);
    let entries = j.taken_at(vec![
        (6, j.decides(&j.phone)),
        (15, recovery),
        (21, j.settled(&j.phone, &next, (&theirs, 30_272), 20)),
        (22, objection(&certificate, j.at(15), &j.phone.key)),
        (
            31,
            IdentityRecord::DeviceSet(j.removed(&thief, &j.phone.key, 30)),
        ),
        (
            41,
            IdentityRecord::DeviceSet(j.rekeyed(j.tablet.id, &j.tablet.key, 150, 40)),
        ),
    ]);
    let held = j.agreed(&entries, &[]).await;
    assert_eq!(held, (j.own().into(), Some(theirs.verifying_key())));
}

/// §4.3, §4.11: the server's clock was ahead and was set right. In between somebody journaled a new key,
/// a settlement or an objection that counts for nothing. Whom Alice removes afterwards is gone for
/// everybody, also where a recovery was objected to before and the code may be void.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_server_clock_that_was_set_back_stops_no_removal() {
    let mut j = Journal::new(30_280, |_| vec![]).await;
    let principal = j.met.alice.principal;
    let lost = Device::new(101);
    let certificate = lost.recovered(principal, &j.code, j.at(3));
    let next = other_code(30_283);
    let recovered = [
        (6, lost.announcement_with(&certificate, &j.code, &next)),
        (7, objection(&certificate, j.at(6), &j.phone.key)),
    ];
    let foreign = other_code(30_281);
    let ahead = [
        IdentityRecord::DeviceSet(j.rekeyed(j.tablet.id, &j.tablet.key, 151, 10)),
        j.settled(&j.phone, &j.phone.key, (&foreign, 30_282), 5),
        objection(&certificate, j.at(6), &j.key),
    ];
    let own = BTreeSet::from([j.met.alice.device, j.tablet.id]);
    let mut with_lost = own.clone();
    with_lost.insert(lost.id);
    for ahead in ahead {
        let after = [
            (365 * 24 * 3_600_000, ahead),
            (
                21,
                IdentityRecord::DeviceSet(j.removed(&j.phone, &j.key, 20)),
            ),
        ];
        let entries = j.taken_at(after.to_vec());
        assert_eq!(j.agreed(&entries, &[]).await, (own.clone(), None));
        let entries = j.taken_at([&recovered[..], &after].concat());
        let held = j.agreed(&entries, &[]).await;
        assert_eq!(held, (with_lost.clone(), Some(next.verifying_key())));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn order_review_first_of_two_waiters_for_the_same_code_wins() {
    let mut j = Journal::new(31_100, |_| vec![]).await;
    let a = other_code(31_101);
    let b = other_code(31_102);
    // Both changes of B first become usable in the same drain.
    let changes = vec![
        j.recoded(&b, 31_103, &j.key, 30),
        j.recoded(&a, 31_102, &j.key, 20),
        j.recoded(&b, 31_104, &j.phone.key, 40),
        j.recoded(&j.code, 31_101, &j.key, 10),
    ];
    let held = j.agreed_on(changes).await;
    assert_eq!(
        held,
        (j.own().into(), Some(other_code(31_103).verifying_key()))
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn order_review_a_second_objection_cannot_move_the_first_one() {
    let mut j = Journal::new(31_130, |_| vec![]).await;
    let principal = j.met.alice.principal;
    let [first, second, third] = [111, 112, 113].map(Device::new);
    let [a, b, c] = [31_131, 31_132, 31_133].map(other_code);
    let one = first.recovered(principal, &j.code, j.at(8));
    let two = second.recovered(principal, &a, j.at(15));
    let three = third.recovered(principal, &b, j.at(45));
    let mut expected = BTreeSet::from(j.own());
    expected.insert(first.id);
    for later in [42, 29] {
        // The second recovery inherits the first objection before the removal.
        // Only the date on the additional, later objection changes.
        let entries = j.taken_at(vec![
            (6, j.decides(&j.phone)),
            (10, first.announcement_with(&one, &j.code, &a)),
            (20, second.announcement_with(&two, &a, &b)),
            (30, objection(&one, j.at(10), &j.phone.key)),
            (
                40,
                IdentityRecord::DeviceSet(j.removed(&second, &j.phone.key, 39)),
            ),
            (later, objection(&two, j.at(20), &j.tablet.key)),
            (50, third.announcement_with(&three, &b, &c)),
        ]);
        assert_eq!(
            j.agreed(&entries, &[]).await,
            (expected.clone(), Some(b.verifying_key()))
        );
    }
}

/// §4.6. Announcements whose device never arrives have no work to do
/// each time somebody objects or another device changes its key.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn order_review_absent_devices_wait_for_their_own_certificate() {
    logged();
    let j = Journal::new(31_180, |_| vec![]).await;
    let principal = j.met.alice.principal;
    let mut records = Vec::new();
    let other = other_code(31_181);
    let first = Device::new(100);
    let cert = first.recovered(principal, &j.code, j.at(3));
    records.push(first.announcement(&cert, &j.code));
    for n in 101..201 {
        let absent = Device::new(n);
        let certificate = absent.recovered(principal, &other, j.at(4));
        records.push(absent.announcement(&certificate, &other));
    }
    let mut entries = j.listed(records);
    let at = entries[2].receipt.statement.sequenced_at;
    let record = objection(&cert, at, &j.key);
    entries.push(journaled(
        &j.met.pki,
        entries.len() as u64 + 1,
        j.met.pki.now(),
        record,
    ));
    for record in j.many_keys(&j.tablet, 100) {
        entries.push(journaled(
            &j.met.pki,
            entries.len() as u64 + 1,
            j.met.pki.now(),
            record,
        ));
    }
    j.met.broker.keep_journal(entries);
    let facts = j.met.read_by(0).await;
    assert_eq!(devices(&facts).len(), 4);
    assert_eq!(facts.rotations.len(), 100);
    let steps = j.steps_per_entry();
    assert!(steps < 16.0, "{steps} visits per record");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn order_review_waits_for_device_then_key_across_reopens() {
    let mut j = Journal::new(31_110, |_| vec![]).await;
    let desk = Device::new(111);
    let child = Device::new(112);
    let next = device_key(151);
    let changes = vec![
        admitted(j.linked(&child, (desk.id, &next), 30)),
        admitted(j.linked(&desk, (j.met.alice.device, &j.key), 10)),
        j.rekeyed(desk.id, &desk.key, 151, 20),
    ];
    let entries = j.entries(changes);
    for end in [3, 4] {
        j.met.broker.keep_journal(entries[..end].to_vec());
        let prefix = j.met.read_by(0).await;
        assert!(!devices(&prefix).contains(&child.id));
        assert_eq!(devices(&prefix).contains(&desk.id), end == 4);
        j.met.reopen_reader(0).await;
    }
    j.met.broker.keep_journal(entries.clone());
    let held = j.met.read_by(0).await;
    let mut expected = BTreeSet::from(j.own());
    expected.extend([desk.id, child.id]);
    assert_eq!(counting(&held), (expected.clone(), None));
    assert_eq!(held.chain.len(), 5);
    assert_eq!(held.rotations.len(), 1);
    assert_eq!(held.rotations[0].rotation.new_key, next.verifying_key());
    assert_eq!(j.agreed(&entries, &[]).await, (expected, None));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn order_review_legacy_change_does_not_wait_for_an_unnamed_code() {
    let mut j = Journal::new(31_170, |_| vec![]).await;
    let a = other_code(31_171);
    let rotation = RecoveryKeyRotation {
        role: None,
        controllers: None,
        backup_key: None,
        principal: j.met.alice.principal,
        old_key: None,
        new_key: other_code(31_172).verifying_key(),
        rotated_at: j.at(20),
    };
    let legacy = DeviceSetChange::RecoveryRotated {
        device_signature: j
            .key
            .sign(DEVICE_SET_RECOVERY_KEY_ROTATION, &rotation)
            .unwrap(),
        signer: j.key.verifying_key(),
        rotation: signed(rotation, &a),
    };
    let first = j.recoded(&j.code, 31_171, &j.key, 10);
    let early = j.agreed_on(vec![legacy.clone(), first.clone()]).await;
    assert_eq!(early.1, Some(a.verifying_key()));
    let current = j.agreed_on(vec![first, legacy]).await;
    assert_eq!(current.1, Some(other_code(31_172).verifying_key()));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_first_eligible_entry_owns_the_key_even_after_removal() {
    let mut j = Journal::new(31_120, |_| vec![]).await;
    let first = j.met.alice.device;
    let parent = Device::new(126);
    let waiting = Device::new(127);
    let early = Device::new(128);
    let later = Device::new(129);
    let by = (first, &j.key);
    let card = j.linked(&early, by, 1);
    let change = j.rekeyed(j.phone.id, &j.phone.key, 127, 3);
    let entries = j.entries(vec![
        admitted(j.linked(&waiting, (parent.id, &parent.key), 2)),
        change.clone(),
        change,
        admitted(j.linked(&parent, by, 4)),
        j.removed(&j.phone, &j.key, 6),
        j.rekeyed(j.phone.id, &waiting.key, 128, 5),
        admitted(card.clone()),
        j.rekeyed(j.tablet.id, &j.tablet.key, 128, 7),
        admitted(j.linked(&later, by, 8)),
    ]);
    let expected = BTreeSet::from([first, parent.id, j.tablet.id, later.id]);
    assert_eq!(j.agreed(&entries, &[card]).await, (expected, None));
    let facts = j.met.read_by(0).await;
    assert_eq!(facts.rotations.len(), 2);
    assert_eq!(facts.rotations[1].rotation.device, j.phone.id);
    assert_eq!(
        facts.rotations[1].rotation.new_key,
        early.key.verifying_key()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn first_code_repetitions_keep_the_first_verified_evidence_and_alert() {
    let mut met = Met::new([31_130, 31_131]).await;
    let (key, since) = met.first_device();
    with_code(&mut met.alice).await;
    let foreign = other_code(31_132);
    let later = since.saturating_add(DurationMs::from_millis(1));
    met.bind(&foreign, &device_key(46), since).await;
    met.alice.endpoint.sync_identity(&met.a).await.unwrap();
    assert!(met.alerts().await.is_empty());
    met.bind(&foreign, &key, later).await;
    met.alice.endpoint.sync_identity(&met.a).await.unwrap();
    let before = met
        .alice
        .endpoint
        .foreign_first_code()
        .await
        .unwrap()
        .unwrap();
    met.bind(&foreign, &key, since).await;
    let another = other_code(31_133);
    met.bind(&another, &key, later).await;
    met.bind(&another, &key, since).await;
    met.alice.endpoint.sync_identity(&met.a).await.unwrap();
    assert_eq!(
        met.alerts().await,
        [
            (foreign.verifying_key(), true),
            (another.verifying_key(), false)
        ]
    );
    assert_eq!(
        met.alice.endpoint.foreign_first_code().await.unwrap(),
        Some(before)
    );
    let facts = met.read_by(0).await;
    let first = binding(met.alice.principal, &foreign, &key, later);
    assert_eq!(facts.recovery_binding, Some(first.clone()));
    let reader = &met.others[0].0.endpoint;
    let mut repeated = facts.clone();
    repeated.recovery_binding = Some(binding(met.alice.principal, &foreign, &key, since));
    reader.record_principal(repeated.clone()).await.unwrap();
    assert_eq!(
        reader
            .identity_facts(met.alice.principal)
            .await
            .unwrap()
            .recovery_binding,
        Some(first)
    );
    repeated.recovery_binding = Some(binding(
        met.alice.principal,
        &foreign,
        &device_key(46),
        since,
    ));
    assert!(reader.record_principal(repeated).await.is_err());
}

/// §4.6, §7.6. An alert can already be on the owner's screen when an
/// earlier receipt for the same non-counting key arrives out of order.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn filling_a_gap_preserves_the_first_report_of_a_repeated_code() {
    let mut met = Met::new([31_135]).await;
    let (signer, _) = met.first_device();
    with_code(&mut met.alice).await;
    let endpoint = &met.alice.endpoint;
    assert!(endpoint.journal_first_code(&met.a).await.unwrap());
    let through = endpoint.identity_journal_through().await.unwrap();
    let code = other_code(31_136);
    let earlier = met.pki.now();
    let later = earlier.saturating_add(DurationMs::from_millis(1));
    let notice = |position, at| {
        let binding = binding(met.alice.principal, &code, &signer, at);
        journaled(
            &met.pki,
            position,
            at,
            IdentityRecord::DeviceSet(DeviceSetChange::RecoveryBound { binding }),
        )
    };
    let report = rtk_kt::MonitorAlert::UnexpectedRecoveryKey {
        key: code.verifying_key(),
        counts: false,
        recorded_at: later,
    };
    for next in [notice(through + 2, later), notice(through + 1, earlier)] {
        endpoint.take_identity_notices(vec![next]).await.unwrap();
        let alerts = endpoint.transparency_status().await.unwrap().alerts;
        assert_eq!(alerts.as_slice(), std::slice::from_ref(&report));
    }
}

/// §4.6. A broker receipt is no substitute for the deciding device's confirmation.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn members_require_the_deciding_devices_own_removal_confirmation() {
    use rtk_proto::{
        CeremonyChannel, CeremonyClass, CeremonyConfirmation, CeremonyDecision, Proposal,
    };
    let mut j = Journal::new(31_080, |_| vec![]).await;
    let principal = j.met.alice.principal;
    let device = j.phone.id;
    let expiry = j.at(100);
    let proposal = Proposal {
        id: rtk_types::ProposalId::from_bytes([8; 16]),
        class: CeremonyClass::DeviceLinking,
        principal,
        decision: Vec::new(),
        created_at: j.at(6),
        expiry,
    };
    let shown = rtk_identity::render_device_removal(principal, device, expiry);
    let confirmation = CeremonyConfirmation {
        proposal: proposal.id,
        class: proposal.class,
        decision: CeremonyDecision::Confirm,
        rendered: rtk_proto::rendered_digest(&proposal, &shown).unwrap(),
        channel: CeremonyChannel::SeparateDevice,
        device,
        confirmed_at: j.at(6),
    };
    let approved = |signer: &SigningKey| {
        Some(rtk_identity::RemovalGround::Confirmed {
            confirmation: Box::new(Signed::sign(confirmation.clone(), signer).unwrap()),
            expiry,
        })
    };
    let remove = |ground, time| {
        IdentityRecord::DeviceSet(DeviceSetChange::Removed {
            removal: Signed::sign(
                rtk_identity::DeviceSetRemoval {
                    principal,
                    device,
                    ground,
                    removed_at: j.at(time),
                },
                &j.tablet.key,
            )
            .unwrap(),
            signer: j.tablet.key.verifying_key(),
        })
    };
    let entries = j.taken_at(vec![
        (5, j.decides(&j.phone)),
        (6, remove(None, 6)),
        (
            7,
            remove(Some(rtk_identity::RemovalGround::Administrator), 7),
        ),
        (8, remove(approved(&j.tablet.key), 8)),
        (100, remove(approved(&j.phone.key), 9)),
        (10, remove(approved(&j.phone.key), 10)),
    ]);
    // The authority can disclose this one fact without a device's host
    // marks or the identities of any other device.
    let status = rtk_identity::ControllerStatus {
        principal,
        deciding: Some(device),
        set: common::controllers(principal),
        authority: j.met.pki.authority_cert.clone(),
        at: j.at(5),
    };
    let signed = Signed::sign(status, &j.met.pki.authority).unwrap();
    let mut forged = signed.clone();
    forged.statement.deciding = Some(j.tablet.id);
    let root = rtk_identity::OrgRoot::new(j.met.pki.org, j.met.pki.root.verifying_key());
    assert!(rtk_identity::ControllerStatus::verify(&forged, principal, &root, j.at(5)).is_err());
    let mut limited = entries.clone();
    let index = limited.len() - 6;
    limited[index] = journaled(
        &j.met.pki,
        limited[index].receipt.statement.position,
        j.at(5),
        IdentityRecord::Posture {
            principal,
            status: Some(Box::new(signed)),
            declaration: Vec::new(),
        },
    );
    assert!(
        j.agreed(&limited[..limited.len() - 1], &[])
            .await
            .0
            .contains(&device)
    );
    assert!(!j.agreed(&limited, &[]).await.0.contains(&device));
    let before = j.agreed(&entries[..entries.len() - 1], &[]).await;
    assert!(before.0.contains(&device));
    let after = j.agreed(&entries, &[]).await;
    assert!(!after.0.contains(&device));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_controller_threshold_replaces_a_lost_code_and_the_chain_replays_alone() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    broker.serve_journal_pages(JournalPage::Kept);
    let mut alice = Member::enroll(&pki, 9_581, PrincipalKind::Agent).await;
    let principal = alice.principal;
    let previous = with_code(&mut alice).await;
    let client = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    let state = alice.endpoint.identity_state().await.unwrap();
    let request = alice.endpoint.code_change_request().await.unwrap();
    let [first, second] = common::controller_keys(principal);
    let next = RecoveryCode::generate(&mut SeededRng::from_u64(482));
    let propose = |keys: &[&SigningKey]| {
        rtk_identity::ControllerHandover::propose(&request, &state, &next, keys)
    };
    assert!(propose(&[&first, &first]).is_err());
    let change = propose(&[&first, &second]).unwrap();
    assert!(change.verify(&previous.verifying_key()).is_err());
    alice
        .endpoint
        .change_recovery_code(&client, change)
        .await
        .unwrap();
    let facts = alice.endpoint.identity_facts(principal).await.unwrap();
    let base = &facts.chain[0];
    let mut set = rtk_identity::DeviceSet::from_initial(
        base.certificate.clone(),
        &base.signer,
        Some(previous.verifying_key()),
    )
    .unwrap()
    .with_enrolled_controllers(&facts.credential.statement)
    .unwrap();
    let held = &facts.recovery_changes[0];
    set.rotate_recovery_key(held.rotation.clone(), held.device_signature, &held.signer)
        .unwrap();
    assert_eq!(set.recovery_key(), Some(next.verifying_key()));
    assert!(
        set.rotate_recovery_key(held.rotation.clone(), held.device_signature, &held.signer)
            .is_err()
    );
    client.close().await;
}

/// A signed settlement trying to reinstate the first signer consumes no
/// authorization. Only the second settlement takes effect (§4.6).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_settlement_cannot_remove_a_device_without_retiring_the_code() {
    let j = Journal::new(31_601, |_| vec![]).await;
    let current = other_code(31_602);
    let entries = j.listed(vec![
        IdentityRecord::DeviceSet(j.recoded(&j.code, 31_602, &j.key, 10)),
        j.settled(&j.phone, &j.key, (&current, 9_921), 20),
        j.settled(&j.tablet, &j.key, (&current, 31_603), 30),
    ]);
    j.met.broker.keep_journal(entries);
    let held = j.met.read_by(0).await;
    assert_eq!(gone(&held), [j.tablet.id]);
    assert_eq!(counting(&held).1, Some(other_code(31_603).verifying_key()));
}
