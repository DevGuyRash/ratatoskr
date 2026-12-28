//! What one device of a person announces out of turn leaves the history of that person's devices
//! readable for everybody else (PRD §4.3, §4.6).

mod common;

use std::sync::{Arc, Mutex, OnceLock};

use common::broker::JournalPage;
use common::recovery::{Device, device_key, journaled, objection, signed, with_code};
use common::{Member, Pki, WAIT, eventually, introduce, join};
use rtk_crypto::{SeededRng, SigningKey};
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
use rtk_types::{
    ControllerSeparation, DeviceId, DurationMs, HasOutcome, Outcome, PrincipalId, SpaceId,
    Timestamp,
};

/// What the program logged in this process, from the first call on.
fn logged() -> &'static Mutex<Vec<u8>> {
    struct Log;
    impl std::io::Write for Log {
        fn write(&mut self, line: &[u8]) -> std::io::Result<usize> {
            logged().lock().unwrap().write(line)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    static LOGGED: OnceLock<Mutex<Vec<u8>>> = OnceLock::new();
    LOGGED.get_or_init(|| {
        tracing_subscriber::fmt()
            .with_max_level(tracing::Level::WARN)
            .with_ansi(false)
            .with_writer(|| Log)
            .init();
        Mutex::default()
    })
}

/// The lines that say that a recovery of `principal` on `device` is ignored, and why.
fn ignored(principal: PrincipalId, device: DeviceId) -> Vec<String> {
    let log = String::from_utf8(logged().lock().unwrap().clone()).unwrap();
    let names = [
        "a recovery of an identity is ignored".to_owned(),
        principal.to_string(),
        device.to_string(),
    ];
    log.lines()
        .filter(|line| names.iter().all(|name| line.contains(name)))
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
    let signer = rtk_crypto::KeyStore::signing_key(&*alice.keystore, rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap();
    let veto = objection(&certificate, recovered_at, &signer);
    let objected = journaled(&pki, 2, pki.now(), veto);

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
    assert!(alice.endpoint.bind_backup_key(old).await.is_err());
    alice.endpoint.bind_backup_key(named.clone()).await.unwrap();

    let signer = rtk_crypto::KeyStore::signing_key(&*alice.keystore, rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap();
    let veto = objection(&certificate, recovered_at, &signer);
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
/// The two differ, so that code recovers nobody there.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_code_told_in_private_recovers_nobody_when_the_journal_names_another() {
    let mut met = Met::new([9_551]).await;
    let told = other_code(9_552);
    met.told(9_553, &told).await;

    with_code(&mut met.alice).await;
    let journaled = met.alice.endpoint.journal_first_code(&met.a).await;
    assert!(journaled.unwrap());
    met.recover(&told, &Device::new(44)).await;
    let held = met.read_by(0).await;
    assert_eq!(held.recovery_key, Some(told.verifying_key()));
    assert_eq!(devices(&held), [met.alice.device]);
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
            principal,
            new_key: next.verifying_key(),
            rotated_at: now().await,
        };
        let change = IdentityRecord::DeviceSet(DeviceSetChange::RecoveryRotated {
            device_signature: key
                .sign(DEVICE_SET_RECOVERY_KEY_ROTATION, &rotation)
                .unwrap(),
            rotation: signed(rotation, &code),
            signer: key.verifying_key(),
        });
        let removal = rtk_identity::DeviceSetRemoval {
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
        for (index, record) in records.into_iter().chain([second]).enumerate() {
            let position = 2 * (index as u64 + 1);
            journal.push(journaled(&met.pki, position, now().await, record));
        }

        for (other, order) in orders.iter().enumerate() {
            for index in *order {
                let heard = met.say_to(other, spaces[other], &journal[*index]).await;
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
        principal,
        device: phone.device,
        removed_at: now().await,
    };
    let rotation = RecoveryKeyRotation {
        principal,
        new_key: next.verifying_key(),
        rotated_at: now().await,
    };
    let removal = rtk_identity::DeviceSetRemoval {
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
    let (first, own) = (met.alice.device, device_key(67).verifying_key());
    let rotated = DeviceKeyRotation::sign(first, &key, own, now().await).unwrap();
    let new = Device::new(66);
    let records = [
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
    for (other, order) in orders.iter().enumerate() {
        for index in *order {
            met.say_to(other, spaces[other], &journal[*index]).await;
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
        ChainEntry {
            certificate: Signed::sign(certificate, &key).unwrap(),
            signer: key.verifying_key(),
        }
    };
    let at = met.pki.now();
    let known = [linked(&phone, at), linked(&tablet, at)];
    met.alice.facts.chain.extend(known);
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
        principal,
        new_key: other_code(9_763).verifying_key(),
        rotated_at: now().await,
    };
    let change = DeviceSetChange::RecoveryRotated {
        device_signature: key
            .sign(DEVICE_SET_RECOVERY_KEY_ROTATION, &rotation)
            .unwrap(),
        rotation: signed(rotation, &code),
        signer: key.verifying_key(),
    };
    let removal = rtk_identity::DeviceSetRemoval {
        principal,
        device: phone.id,
        removed_at: now().await,
    };
    let removal = DeviceSetChange::Removed {
        removal: Signed::sign(removal, &tablet.key).unwrap(),
        signer: tablet.key.verifying_key(),
    };
    let next = device_key(65).verifying_key();
    let rotation = DeviceKeyRotation::sign(tablet.id, &tablet.key, next, now().await).unwrap();
    let rotated = DeviceSetChange::KeyRotated {
        principal,
        rotation,
    };
    let ChainEntry {
        certificate,
        signer,
    } = linked(&desk, now().await);
    let admitted = DeviceSetChange::Admitted {
        certificate,
        signer,
    };
    let behind = [change, removal, rotated, admitted].map(IdentityRecord::DeviceSet);
    let mut journal = Vec::new();
    for (index, record) in std::iter::once(recovery).chain(behind).enumerate() {
        let position = 2 * (index as u64 + 1);
        journal.push(journaled(&met.pki, position, now().await, record));
    }
    for notice in &journal[1..] {
        met.say_to(0, space, notice).await;
    }
    met.broker.keep_journal(journal);
    let held = met.read_by(0).await;
    let all = [met.alice.device, phone.id, tablet.id, desk.id, new.id];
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

    met.broker.keep_journal(vec![recovery]);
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
    let foreign = other_code(9_593);
    met.bind(&foreign, &key, since).await;
    let journaled = met.alice.endpoint.journal_first_code(&met.a).await;
    assert!(!journaled.unwrap());
    assert_eq!(met.alerts().await, [(foreign.verifying_key(), true)]);
    let held = met.read_by(0).await;
    assert_eq!(held.recovery_key, Some(foreign.verifying_key()));

    let alice = &met.alice;
    let handoff = alice.endpoint.prepare_recovery_handoff().await;
    assert_eq!(handoff.unwrap(), None);
    let next = other_code(9_594).verifying_key();
    let replaced = alice.endpoint.replace_unreleased_code(&met.a, next).await;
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
            principal,
            new_key: second.verifying_key(),
            rotated_at: met.pki.now(),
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
    let linked = DeviceSetChange::Admitted {
        certificate: Signed::sign(linked, &key).unwrap(),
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
