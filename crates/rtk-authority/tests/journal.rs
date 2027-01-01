//! §4.1, §4.6, §4.7, §12.9. What the authority makes of its principals' identity journals, which
//! their devices write at the broker.
mod support;
use rtk_authority::*;
use rtk_crypto::*;
use rtk_env::Clock;
use rtk_identity::{
    DeviceSetChange, IdentityEvent, IdentityRecord, JournaledIdentity, RecoveryAdmission,
    RecoveryAnnouncement, RecoveryCode, RecoveryKeyRotation, SpentCode,
};
use rtk_proto::*;
use rtk_store::*;
use rtk_types::*;
use std::{collections::BTreeSet, sync::Arc};
use support::Fixture;

type SA = Authority<SqlitePrimaryStore, SqliteJournalStore, MemoryKeyStore>;

async fn open(f: &Fixture) -> SA {
    f.open(
        Arc::new(SqlitePrimaryStore::in_memory().unwrap()),
        Arc::new(SqliteJournalStore::in_memory().unwrap()),
    )
    .await
}

/// A person with their first device and the journal the broker keeps of them.
struct Person {
    principal: PrincipalId,
    certificate: Signed<DeviceCertificate>,
    key: SigningKey,
    journal: Vec<JournaledIdentity>,
}
impl Person {
    /// With their recovery code.
    async fn new(f: &mut Fixture, a: &SA, n: u8) -> (Self, RecoveryCode) {
        let (enrolled, key) = f.enroll(a, n, PrincipalKind::Human).await;
        let principal = enrolled.credential.statement.principal_id;
        let person = Self {
            principal,
            certificate: enrolled.certificate,
            key,
            journal: Vec::new(),
        };
        (person, f.recovery.remove(&principal).unwrap())
    }
    fn device(&self) -> DeviceId {
        self.certificate.statement.device
    }
    fn write(&mut self, f: &Fixture, event: IdentityEvent) {
        self.journal.push(JournaledIdentity {
            position: self.journal.len() as u64 + 1,
            sequenced_at: f.clock.now(),
            event,
        });
        f.clock.advance(DurationMs::from_secs(1));
    }
    fn changes(&mut self, f: &Fixture, change: DeviceSetChange) {
        self.write(f, IdentityEvent::Record(IdentityRecord::DeviceSet(change)));
    }
    /// The device `by` links the device `id`, whose key is `key`.
    fn links(
        &mut self,
        f: &Fixture,
        (by, signer): (DeviceId, &SigningKey),
        id: u8,
        key: &SigningKey,
    ) {
        let certificate = DeviceCertificate {
            admitted_by: Admitter::Device(by),
            ..self.new_device(f, id, key)
        };
        self.changes(f, {
            let certificate = Signed::sign(certificate, signer).unwrap();
            DeviceSetChange::Admitted {
                proof: rtk_identity::DeviceProof::direct(&certificate, key).unwrap(),
                certificate,
                signer: signer.verifying_key(),
            }
        });
    }
    fn new_device(&self, f: &Fixture, id: u8, key: &SigningKey) -> DeviceCertificate {
        DeviceCertificate {
            device: device(id),
            principal: self.principal,
            device_key: key.verifying_key(),
            client_class: ClientClass::Native,
            key_custody: KeyCustody::PrincipalHeld,
            admitted_by: Admitter::RecoverySigner(self.principal),
            issued_at: f.clock.now(),
        }
    }
    /// The first device and `code` put `next` in force.
    fn replaces_code(&mut self, f: &Fixture, code: &RecoveryCode, next: &RecoveryCode) {
        let rotation = RecoveryKeyRotation {
            role: None,
            controllers: None,
            backup_key: None,
            principal: self.principal,
            new_key: next.verifying_key(),
            rotated_at: f.clock.now(),
            old_key: None,
        };
        let change = DeviceSetChange::RecoveryRotated {
            device_signature: self
                .key
                .sign(rtk_identity::DEVICE_SET_RECOVERY_KEY_ROTATION, &rotation)
                .unwrap(),
            signer: self.key.verifying_key(),
            rotation: Signed {
                signature: code.sign(&rotation).unwrap(),
                statement: rotation,
            },
        };
        self.changes(f, change);
    }
    /// What the new device `id` asks for with `code`, which gives way to `next`.
    fn recovers(
        &self,
        f: &Fixture,
        (code, next): (&RecoveryCode, &RecoveryCode),
        id: u8,
        key: &SigningKey,
    ) -> RecoveryAdmission {
        let certificate = self.new_device(f, id, key);
        let rotation = RecoveryKeyRotation {
            role: None,
            controllers: None,
            backup_key: None,
            principal: self.principal,
            new_key: next.verifying_key(),
            rotated_at: f.clock.now(),
            old_key: None,
        };
        RecoveryAdmission {
            device_signature: key
                .sign(rtk_identity::DEVICE_SET_RECOVERY_KEY_ROTATION, &rotation)
                .unwrap(),
            announcement: Signed::sign(RecoveryAnnouncement::recovered(&certificate), key).unwrap(),
            controllers: None,
            certificate: Signed {
                signature: code.sign(&certificate).unwrap(),
                statement: certificate,
            },
            rotation: Signed {
                signature: code.sign(&rotation).unwrap(),
                statement: rotation,
            },
        }
    }
    /// The broker journals the recovery the authority admitted.
    fn announces(&mut self, f: &Fixture, admission: &RecoveryAdmission, code: &RecoveryCode) {
        self.write(
            f,
            IdentityEvent::Record(IdentityRecord::Recovery {
                announcement: admission.announcement.clone(),
                authority: None,
                certificate: Some(admission.certificate.clone()),
                controllers: None,
                code: Some(SpentCode {
                    signer: code.verifying_key(),
                    rotation: admission.rotation.clone(),
                    device_signature: admission.device_signature,
                }),
            }),
        );
    }
    /// What the authority says once it read the journal, which has to be what KT says from then on.
    async fn read_by(&self, a: &SA) -> JournalStanding {
        let standing = a.follow_journal(self.principal, &self.journal).await;
        let standing = standing.unwrap().expect("a set that can be built");
        assert_eq!(listed(a, self.principal).await, standing.active);
        standing
    }
}

fn device(id: u8) -> DeviceId {
    DeviceId::from_bytes([id; 16])
}
fn device_key(f: &mut Fixture) -> SigningKey {
    SigningKey::generate(&mut f.rng, KeyClass::Device)
}
async fn listed(a: &SA, principal: PrincipalId) -> BTreeSet<DeviceId> {
    let of = rtk_kt::LookupIdentifier::Principal(principal);
    let rtk_kt::LookupResult::Found(found) = a.kt_lookup(of).await.unwrap() else {
        panic!("the principal is in KT")
    };
    found.entry.devices.iter().map(|held| held.device).collect()
}

/// §4.1: a device that another one linked is a device of the principal for the authority too, until
/// the journal says that it was removed.
#[tokio::test]
async fn a_linked_device_is_listed_until_the_journal_removes_it() {
    let mut f = Fixture::new();
    let a = open(&f).await;
    let (mut person, _) = Person::new(&mut f, &a, 2).await;
    let first = person.device();
    assert_eq!(person.read_by(&a).await.active, [first].into());

    let phone = device_key(&mut f);
    let signer = person.key.clone();
    person.links(&f, (first, &signer), 80, &phone);
    let read = person.read_by(&a).await;
    assert_eq!(read.active, [first, device(80)].into());
    assert_eq!(
        a.active_device(device(80)).await.unwrap(),
        phone.verifying_key()
    );
    // Reading the same again says the same.
    let again = person.read_by(&a).await;
    assert_eq!((again.record, again.entry), (read.record, read.entry));

    let removal = rtk_identity::DeviceSetRemoval {
        ground: None,
        principal: person.principal,
        device: device(80),
        removed_at: f.clock.now(),
    };
    let removed = DeviceSetChange::Removed {
        removal: Signed::sign(removal, &signer).unwrap(),
        signer: signer.verifying_key(),
    };
    person.changes(&f, removed);
    assert_eq!(person.read_by(&a).await.active, [first].into());
    assert!(a.active_device(device(80)).await.is_err());
}

/// §4.6: the code its owner put in force admits a device, and the one it replaced does not.
#[tokio::test]
async fn the_code_in_force_is_the_one_the_journal_says() {
    let mut f = Fixture::new();
    let a = open(&f).await;
    let (mut person, first) = Person::new(&mut f, &a, 2).await;
    let [second, third] = [(); 2].map(|()| RecoveryCode::generate(&mut f.rng));
    person.replaces_code(&f, &first, &second);
    person.read_by(&a).await;

    let [thief, phone] = [(); 2].map(|()| device_key(&mut f));
    let old = person.recovers(&f, (&first, &third), 80, &thief);
    let refused = a.recover_device(old).await.unwrap_err();
    assert_eq!(refused.outcome(), Outcome::NotAdmitted);
    let new = person.recovers(&f, (&second, &third), 81, &phone);
    a.recover_device(new.clone()).await.unwrap();
    // Before the journal has the recovery, and after it.
    let both: BTreeSet<_> = [person.device(), device(81)].into();
    assert_eq!(person.read_by(&a).await.active, both);
    person.announces(&f, &new, &second);
    let read = person.read_by(&a).await;
    assert_eq!(read.active, both);
    assert_eq!(read.record.recovery_key, Some(third.verifying_key()));
}

/// §4.6. The last usable code stays in force when the next recovery cannot fit.
#[tokio::test]
async fn the_authority_refuses_the_33rd_recovery_before_spending_the_code() {
    let mut f = Fixture::new();
    let a = open(&f).await;
    let (person, mut current) = Person::new(&mut f, &a, 2).await;
    for id in 80..=112 {
        f.clock.advance(DurationMs::from_mins(2));
        let next = RecoveryCode::generate(&mut f.rng);
        let key = device_key(&mut f);
        let admission = person.recovers(&f, (&current, &next), id, &key);
        if id == 112 {
            let before = a.principal(person.principal).await.unwrap();
            let error = a.recover_device(admission).await.unwrap_err();
            assert_eq!(error.outcome(), Outcome::PolicyDenied);
            let reason = error.explanation().unwrap();
            assert!(reason.contains("recoveries") && reason.contains("organization"));
            assert_eq!(a.principal(person.principal).await.unwrap(), before);
            assert_eq!(before.recovery_key, Some(current.verifying_key()));
            break;
        }
        a.recover_device(admission.clone()).await.unwrap();
        a.recover_device(admission).await.unwrap();
        current = next;
    }
}

/// §4.6: a recovery by a code that the journal had replaced before it counts for no member. It counts
/// for nothing here either, and its owner's own code goes on working.
#[tokio::test]
async fn a_recovery_the_journal_overtook_locks_nobody_out() {
    let mut f = Fixture::new();
    let a = open(&f).await;
    let (mut person, first) = Person::new(&mut f, &a, 2).await;
    let [theirs, second, third] = [(); 3].map(|()| RecoveryCode::generate(&mut f.rng));
    let [thief, phone] = [(); 2].map(|()| device_key(&mut f));
    // The authority had not read of the change when the old code was used.
    let old = person.recovers(&f, (&first, &theirs), 80, &thief);
    person.replaces_code(&f, &first, &second);
    a.recover_device(old.clone()).await.unwrap();
    person.announces(&f, &old, &first);
    assert_eq!(person.read_by(&a).await.active, [person.device()].into());

    let new = person.recovers(&f, (&second, &third), 81, &phone);
    a.recover_device(new.clone()).await.unwrap();
    person.announces(&f, &new, &second);
    assert_eq!(
        person.read_by(&a).await.active,
        [person.device(), device(81)].into()
    );
}

/// §4.6: what a recovered device links after somebody objected to its recovery is no device.
#[tokio::test]
async fn a_contested_recovery_links_nothing() {
    let mut f = Fixture::new();
    let a = open(&f).await;
    let (mut person, first) = Person::new(&mut f, &a, 2).await;
    let next = RecoveryCode::generate(&mut f.rng);
    let [thief, before, after] = [(); 3].map(|()| device_key(&mut f));
    let admission = person.recovers(&f, (&first, &next), 80, &thief);
    let record = a.recover_device(admission.clone()).await.unwrap();
    person.announces(&f, &admission, &first);
    person.links(&f, (device(80), &thief), 81, &before);

    let mut set = rtk_identity::DeviceSet::from_initial(
        person.certificate.clone(),
        &person.key.verifying_key(),
        record.first_recovery_key(),
    )
    .unwrap();
    let recovered = &admission.certificate;
    let at = recovered.statement.issued_at;
    let evidence = rtk_identity::DeviceProof::direct(recovered, &thief).unwrap();
    set.admit_certificate(recovered.clone(), &first.verifying_key(), &evidence, at)
        .unwrap();
    set.rotate_recovery_key(
        admission.rotation.clone(),
        admission.device_signature,
        &thief.verifying_key(),
    )
    .unwrap();
    let seen = rtk_identity::replay_recoveries(
        &person.journal,
        person.principal,
        &set,
        Some(&f.root),
        rtk_types::defaults::CONTROLLER_OBJECTION_WINDOW,
        f.clock.now(),
    )
    .unwrap();
    let objection = rtk_identity::DeviceControllerVeto {
        signer: person.key.verifying_key(),
        principal: person.principal,
        change: seen[0].event.as_ref().unwrap().digest().unwrap(),
    };
    let objection = Signed::sign(objection, &person.key).unwrap();
    let objection = IdentityEvent::Record(IdentityRecord::DeviceVeto(objection));
    person.write(&f, objection);
    person.links(&f, (device(80), &thief), 82, &after);
    // What it did before the objection stands, as for every member.
    assert_eq!(
        person.read_by(&a).await.active,
        [person.device(), device(80), device(81)].into()
    );
}

/// §4.1: nobody makes somebody else's device, or its key, their own.
#[tokio::test]
async fn a_device_of_somebody_else_is_passed_over() {
    let mut f = Fixture::new();
    let a = open(&f).await;
    let (mut person, _) = Person::new(&mut f, &a, 2).await;
    let (other, _) = Person::new(&mut f, &a, 5).await;
    let (first, signer) = (person.device(), person.key.clone());
    let own = device_key(&mut f);
    person.links(&f, (first, &signer), 5, &own);
    person.links(&f, (first, &signer), 80, &other.key);
    let own = device_key(&mut f);
    person.links(&f, (first, &signer), 81, &own);
    let read = person.read_by(&a).await;
    assert_eq!(read.active, [first, device(81)].into());
    assert_eq!(
        a.active_device(other.device()).await.unwrap(),
        other.key.verifying_key()
    );
    assert_eq!(other.read_by(&a).await.active, [other.device()].into());
}

/// §12.9: controllers that moved to other keys are the ones a declaration rests on.
#[tokio::test]
async fn controllers_that_moved_are_the_ones_in_force() {
    let mut f = Fixture::new();
    let a = open(&f).await;
    let (mut person, _) = Person::new(&mut f, &a, 2).await;
    let old = f.controllers.remove(&person.principal).unwrap();
    let new = [(); 2].map(|()| SigningKey::generate(&mut f.rng, KeyClass::Controller));
    let material = |key: &SigningKey| KeyMaterial::Ed25519(key.verifying_key());
    let before = person.read_by(&a).await.controllers.unwrap();
    assert!(old.iter().all(|key| before.keys().contains(&material(key))));

    let signers = [[&old[0], &old[1]], [&new[0], &old[1]]];
    for (index, signers) in signers.into_iter().enumerate() {
        let now = f.clock.now();
        let statement = ControllerStatement {
            principal: person.principal,
            body: ControllerStatementBody::ControllerChange {
                base_version: before.version() + index as u64,
                change: ControllerSetChange::ReplaceKey {
                    old: material(&old[index]).id().unwrap(),
                    new: material(&new[index]),
                },
                proposed_at: now,
            },
            signed_at: now,
        };
        let signed = SignedControllerStatement::sign_ed25519(statement, &signers).unwrap();
        person.write(&f, IdentityEvent::Statement(signed));
    }
    let after = person.read_by(&a).await;
    let expected: Vec<_> = new.iter().map(material).collect();
    let set = after.controllers.unwrap();
    assert_eq!(set.keys().len(), expected.len());
    assert!(expected.iter().all(|key| set.keys().contains(key)));
    assert_eq!(after.entry.controller_set, Some(set));
}

/// §12.9: a reveal that one controller key signed is named to the person's custodian once each of
/// their devices had its time to object, for as long as it can be carried out, and never when one did.
#[tokio::test]
async fn only_a_reveal_nobody_objected_to_is_named() {
    let mut f = Fixture::new();
    let a = open(&f).await;
    let (mut person, _) = Person::new(&mut f, &a, 2).await;
    let controllers = f.controllers.remove(&person.principal).unwrap();
    let asked_at = f.clock.now();
    let mut digests = Vec::new();
    for (index, controller) in controllers.iter().enumerate() {
        let statement = ControllerStatement {
            principal: person.principal,
            body: ControllerStatementBody::RevealAllow {
                secret: SecretHandleId::from_bytes([1; 16]),
                decision: [index as u8; 32],
            },
            signed_at: f.clock.now(),
        };
        let signed = SignedControllerStatement::sign_ed25519(statement, &[controller]).unwrap();
        digests.push(signed.digest().unwrap());
        person.write(&f, IdentityEvent::Statement(signed));
    }
    let veto = rtk_identity::DeviceControllerVeto {
        signer: person.key.verifying_key(),
        principal: person.principal,
        change: digests[1],
    };
    let veto = Signed::sign(veto, &person.key).unwrap();
    person.write(&f, IdentityEvent::Record(IdentityRecord::DeviceVeto(veto)));
    assert_eq!(person.read_by(&a).await.settled, []);

    let window = DurationMs::from_hours(72);
    f.clock.advance(window);
    // An objection the broker took at the last moment may still be on its way.
    assert_eq!(person.read_by(&a).await.settled, []);
    f.clock.advance(DurationMs::from_mins(1));
    let settled = rtk_identity::SettledReveal {
        decision: [0; 32],
        at: asked_at.saturating_add(window),
    };
    assert_eq!(person.read_by(&a).await.settled, [settled]);
    f.clock.advance(DurationMs::from_days(2));
    assert_eq!(person.read_by(&a).await.settled, []);
}

/// §4.7: for somebody it revoked, and for nobody else, the authority signs one word, and the broker
/// learns of them from any place of its journal.
#[tokio::test]
async fn whoever_was_revoked_is_named_once() {
    let mut f = Fixture::new();
    let a = open(&f).await;
    let (person, _) = Person::new(&mut f, &a, 2).await;
    let (other, _) = Person::new(&mut f, &a, 5).await;
    assert!(a.expulsion(person.principal).await.is_err());
    assert!(a.revoked_since(0).await.unwrap().1.is_empty());

    let command = f.command(Revoke {
        id: RevocationId::from_bytes([9; 16]),
        target: RevocationTarget::Principal(person.principal),
        compromised_since: None,
    });
    a.revoke(command).await.unwrap();
    let (next, revoked) = a.revoked_since(0).await.unwrap();
    assert_eq!(revoked, [person.principal]);
    assert!(a.revoked_since(next).await.unwrap().1.is_empty());

    let word = a.expulsion(person.principal).await.unwrap();
    f.clock.advance(DurationMs::from_hours(1));
    assert_eq!(a.expulsion(person.principal).await.unwrap(), word);
    let IdentityRecord::Expulsion {
        expulsion,
        authority,
    } = word
    else {
        panic!("an expulsion")
    };
    let said = expulsion.verify(&authority.key).unwrap();
    assert_eq!(
        (said.principal, said.org),
        (person.principal, f.config.statement.org)
    );
    assert!(a.expulsion(other.principal).await.is_err());
    let device = a
        .principal(other.principal)
        .await
        .unwrap()
        .enrollment
        .certificate
        .statement
        .device;
    let target = RevocationTarget::Device {
        principal: other.principal,
        device,
    };
    assert!(a.expulsion_of(other.principal, Some(device)).await.is_err());
    a.revoke(f.command(Revoke {
        id: RevocationId::from_bytes([10; 16]),
        target: target.clone(),
        compromised_since: None,
    }))
    .await
    .unwrap();
    assert_eq!(a.revoked_since(next).await.unwrap().1, [other.principal]);
    assert!(a.expulsion(other.principal).await.is_err());
    let word = a.expulsion_of(other.principal, Some(device)).await.unwrap();
    assert_eq!(
        word,
        a.expulsion_of(other.principal, Some(device)).await.unwrap()
    );
    let IdentityRecord::Expulsion {
        expulsion,
        authority,
    } = word
    else {
        panic!("device expulsion")
    };
    assert_eq!(expulsion.verify(&authority.key).unwrap().target(), target);
    let after = a.follow_journal(person.principal, &person.journal).await;
    assert!(after.is_err());
}

/// A recovery and a link it signed may arrive through different journals.
#[tokio::test]
async fn a_link_waits_for_the_recovered_device_that_signed_it() {
    let mut f = Fixture::new();
    let a = open(&f).await;
    let (mut person, first) = Person::new(&mut f, &a, 2).await;
    let next = RecoveryCode::generate(&mut f.rng);
    let recovered = device_key(&mut f);
    let linked = device_key(&mut f);
    let admission = person.recovers(&f, (&first, &next), 80, &recovered);
    a.recover_device(admission.clone()).await.unwrap();
    person.links(&f, (device(80), &recovered), 81, &linked);
    person.announces(&f, &admission, &first);
    assert_eq!(
        person.read_by(&a).await.active,
        [person.device(), device(80), device(81)].into()
    );
    assert_eq!(
        a.active_device(device(81)).await.unwrap(),
        linked.verifying_key()
    );
}

/// The signer is present before the device being removed.
#[tokio::test]
async fn a_removal_waits_for_the_device_it_names() {
    let mut f = Fixture::new();
    let a = open(&f).await;
    let (mut person, _) = Person::new(&mut f, &a, 2).await;
    let signer = person.key.clone();
    let phone = device_key(&mut f);
    person.links(&f, (person.device(), &signer), 80, &phone);
    let removal = rtk_identity::DeviceSetRemoval {
        ground: None,
        principal: person.principal,
        device: device(80),
        removed_at: f.clock.now(),
    };
    person.changes(
        &f,
        DeviceSetChange::Removed {
            removal: Signed::sign(removal, &signer).unwrap(),
            signer: signer.verifying_key(),
        },
    );
    let link = person.journal.remove(0).event;
    person.journal[0].position = 1;
    assert_eq!(person.read_by(&a).await.active, [person.device()].into());
    person.write(&f, link);
    for _ in 0..2 {
        let read = person.read_by(&a).await;
        assert_eq!(read.active, [person.device()].into());
        assert!(read.record.revoked_devices.contains(&device(80)));
    }
}

#[tokio::test]
async fn a_rotation_waits_for_the_key_that_signed_it() {
    let mut f = Fixture::new();
    let a = open(&f).await;
    let (mut person, _) = Person::new(&mut f, &a, 2).await;
    let first = person.device();
    let second = device_key(&mut f);
    let third = device_key(&mut f);
    f.clock.advance(DurationMs::from_secs(1));
    let rotation = |old: &SigningKey, new: &SigningKey| {
        rtk_identity::DeviceKeyRotation::sign(person.principal, first, old, new, f.clock.now())
            .unwrap()
    };
    let early = rotation(&person.key, &second);
    f.clock.advance(DurationMs::from_secs(1));
    let late = rotation(&second, &third);
    let principal = person.principal;
    person.changes(
        &f,
        DeviceSetChange::KeyRotated {
            principal,
            rotation: late,
        },
    );
    person.read_by(&a).await;
    assert_eq!(
        a.active_device(first).await.unwrap(),
        person.key.verifying_key()
    );
    person.changes(
        &f,
        DeviceSetChange::KeyRotated {
            principal,
            rotation: early,
        },
    );
    let held = person.read_by(&a).await;
    assert_eq!(held.entry.devices[0].device_key, third.verifying_key());
    assert_eq!(a.active_device(first).await.unwrap(), third.verifying_key());
    assert_eq!(person.read_by(&a).await.entry, held.entry);

    // The key in force certifies the device's custodian from then on, and no earlier one does.
    let mut certified = |key: &SigningKey| {
        let certificate = CustodianKeyCertificate {
            device: first,
            custodian_key: X25519Secret::generate(&mut f.rng).public_key(),
            custodian_class: CustodianClass::Sc1,
            issued_at: f.clock.now(),
        };
        Signed::sign(certificate, key).unwrap()
    };
    for earlier in [&person.key, &second] {
        let refused = a.publish_custodian(certified(earlier)).await.unwrap_err();
        assert_eq!(refused.outcome(), Outcome::SignatureInvalid);
    }
    let current = certified(&third);
    a.publish_custodian(current.clone()).await.unwrap();
    let entry = person.read_by(&a).await.entry;
    assert_eq!(entry.custodian_keys, [current.statement]);
}

#[tokio::test]
async fn only_an_operator_can_page_current_members() {
    let mut f = Fixture::new();
    let a = open(&f).await;
    let (one, _) = Person::new(&mut f, &a, 2).await;
    let (two, _) = Person::new(&mut f, &a, 3).await;
    let mut query = f.command(MemberQuery { from: 1 });
    query.statement.action.from = 2;
    assert!(a.members(query).await.is_err());
    let page = a.members(f.command(MemberQuery { from: 1 })).await.unwrap();
    assert_eq!(
        page.members.iter().map(|m| m.principal).collect::<Vec<_>>(),
        [one.principal, two.principal]
    );
    assert_eq!(page.members[1].devices, [two.device()]);
    a.revoke(f.command(Revoke {
        id: RevocationId::from_bytes([8; 16]),
        target: RevocationTarget::Principal(one.principal),
        compromised_since: None,
    }))
    .await
    .unwrap();
    let page = a.members(f.command(MemberQuery { from: 1 })).await.unwrap();
    assert_eq!(
        page.members.iter().map(|m| m.principal).collect::<Vec<_>>(),
        [two.principal]
    );
}

fn first_binding(
    person: &Person,
    code: &RecoveryCode,
    f: &Fixture,
) -> Signed<rtk_identity::RecoveryBinding> {
    Signed::sign(
        rtk_identity::RecoveryBinding {
            principal: person.principal,
            key: code.verifying_key(),
            bound_at: f.clock.now(),
        },
        &person.key,
    )
    .unwrap()
}

/// §4.6. Keep both pieces of evidence while ordinary changes continue.
#[tokio::test]
async fn a_different_first_code_holds_back_only_recovery() {
    let mut f = Fixture::new();
    let a = open(&f).await;
    let (mut person, registered) = Person::new(&mut f, &a, 2).await;
    let owned = first_binding(&person, &registered, &f);
    a.bind_recovery_signer(owned.clone()).await.unwrap();
    let other = RecoveryCode::generate(&mut f.rng);
    let binding = first_binding(&person, &other, &f);
    person.changes(
        &f,
        DeviceSetChange::RecoveryBound {
            binding: binding.clone(),
        },
    );
    let key = person.key.clone();
    let phone = device_key(&mut f);
    person.links(&f, (person.device(), &key), 80, &phone);
    let standing = person.read_by(&a).await;
    assert!(standing.active.contains(&device(80)));
    let removal = rtk_identity::DeviceSetRemoval {
        ground: None,
        principal: person.principal,
        device: device(80),
        removed_at: f.clock.now(),
    };
    person.changes(
        &f,
        DeviceSetChange::Removed {
            removal: Signed::sign(removal, &key).unwrap(),
            signer: key.verifying_key(),
        },
    );
    let next = RecoveryCode::generate(&mut f.rng);
    let new = device_key(&mut f);
    for code in [&registered, &other] {
        let standing = person.read_by(&a).await;
        assert_eq!(standing.active, [person.device()].into());
        assert_eq!(standing.record.recovery_binding.as_ref(), Some(&owned));
        let history = a.device_history(person.principal).await.unwrap();
        assert_eq!(history.journal_binding.as_ref(), Some(&binding));
        let admission = person.recovers(&f, (code, &next), 81, &new);
        assert_eq!(
            a.recover_journaled(admission).await.unwrap_err().outcome(),
            Outcome::NotAdmitted
        );
        assert_eq!(
            a.principal(person.principal).await.unwrap(),
            standing.record
        );
    }
}

#[tokio::test]
async fn a_second_recovery_after_an_ordinary_rotation_uses_the_original_registration() {
    let mut f = Fixture::new();
    let a = open(&f).await;
    let (mut person, registered) = Person::new(&mut f, &a, 2).await;
    let owned = first_binding(&person, &registered, &f);
    a.bind_recovery_signer(owned.clone()).await.unwrap();
    let [second, third, fourth] = [(); 3].map(|()| RecoveryCode::generate(&mut f.rng));
    let first_device = device_key(&mut f);
    let admission = person.recovers(&f, (&registered, &second), 80, &first_device);
    person.read_by(&a).await;
    assert_eq!(
        a.recover_journaled(admission.clone())
            .await
            .unwrap_err()
            .outcome(),
        Outcome::NotAdmitted
    );
    f.clock.advance(DurationMs::from_millis(1));
    let binding = first_binding(&person, &registered, &f);
    person.changes(&f, DeviceSetChange::RecoveryBound { binding });
    person.read_by(&a).await;
    a.recover_journaled(admission.clone()).await.unwrap();
    person.announces(&f, &admission, &registered);
    person.replaces_code(&f, &second, &third);
    let rotated = person.read_by(&a).await;
    assert_eq!(rotated.record.recovery_key, Some(third.verifying_key()));
    assert_eq!(rotated.record.recovery_binding.as_ref(), Some(&owned));
    let second_device = device_key(&mut f);
    let later = person.recovers(&f, (&third, &fourth), 81, &second_device);
    a.recover_journaled(later.clone()).await.unwrap();
    person.announces(&f, &later, &third);
    let after = person.read_by(&a).await;
    assert_eq!(after.record.recoveries.len(), 2);
    assert_eq!(after.record.recovery_key, Some(fourth.verifying_key()));
    assert_eq!(after.record.recovery_binding, Some(owned));
}

/// §4.3, §4.6: a stolen phone links more devices than an identity holds. The authority leaves out those
/// that have no room, as every member does, and goes on reading: its owner still removes the phone and
/// whatever it linked.
#[tokio::test]
async fn a_stolen_device_cannot_end_what_the_authority_reads() {
    let mut f = Fixture::new();
    let a = open(&f).await;
    let (mut person, _) = Person::new(&mut f, &a, 2).await;
    let first = person.device();
    let phone = device_key(&mut f);
    let signer = person.key.clone();
    person.links(&f, (first, &signer), 80, &phone);
    person.read_by(&a).await;
    // Some places are kept for recoveries.
    let limit = rtk_identity::history::DEVICES - rtk_identity::history::RECOVERIES;
    let many = |n: usize| {
        let mut id = [7_u8; 16];
        id[..8].copy_from_slice(&(n as u64).to_be_bytes());
        DeviceId::from_bytes(id)
    };
    for n in 0..limit + 10 {
        let key = device_key(&mut f);
        let certificate = DeviceCertificate {
            device: many(n),
            admitted_by: Admitter::Device(device(80)),
            ..person.new_device(&f, 1, &key)
        };
        let change = {
            let certificate = Signed::sign(certificate, &phone).unwrap();
            DeviceSetChange::Admitted {
                proof: rtk_identity::DeviceProof::direct(&certificate, &key).unwrap(),
                certificate,
                signer: phone.verifying_key(),
            }
        };
        person.changes(&f, change);
    }
    // Its owner and the phone are there already.
    let there = |removed: &[DeviceId]| -> BTreeSet<_> {
        let linked = (0..limit - 2).map(many).chain([first, device(80)]);
        linked.filter(|device| !removed.contains(device)).collect()
    };
    assert_eq!(person.read_by(&a).await.active, there(&[]));

    // One that has no room is removed for good all the same.
    let removed = [device(80), many(0), many(limit + 5)];
    for device in removed {
        let removal = rtk_identity::DeviceSetRemoval {
            ground: None,
            principal: person.principal,
            device,
            removed_at: f.clock.now(),
        };
        let change = DeviceSetChange::Removed {
            removal: Signed::sign(removal, &signer).unwrap(),
            signer: signer.verifying_key(),
        };
        person.changes(&f, change);
    }
    assert_eq!(person.read_by(&a).await.active, there(&removed));
    assert!(a.active_device(device(80)).await.is_err());
}

/// §4.5, §7.6: a device may change its key thousands of times. The authority's own journal, which has
/// what it says of everybody, can be read afterwards, and so it goes on for everybody.
#[tokio::test]
async fn a_long_history_of_one_person_stops_the_authority_for_nobody() {
    let mut f = Fixture::new();
    let a = open(&f).await;
    let (mut person, _) = Person::new(&mut f, &a, 2).await;
    let first = person.device();
    let mut key = person.key.clone();
    f.clock.advance(DurationMs::from_secs(1));
    for _ in 0..4_000 {
        let next = device_key(&mut f);
        let rotation = rtk_identity::DeviceKeyRotation::sign(
            person.principal,
            first,
            &key,
            &next,
            f.clock.now(),
        )
        .unwrap();
        let principal = person.principal;
        let change = DeviceSetChange::KeyRotated {
            principal,
            rotation,
        };
        person.changes(&f, change);
        key = next;
    }
    person.read_by(&a).await;
    assert_eq!(a.active_device(first).await.unwrap(), key.verifying_key());
    let (other, _) = Person::new(&mut f, &a, 3).await;
    assert_eq!(other.read_by(&a).await.active, [other.device()].into());
}

#[tokio::test]
async fn order_review_direct_addition_respects_the_linked_limit() {
    let mut f = Fixture::new();
    let a = open(&f).await;
    let (mut person, _) = Person::new(&mut f, &a, 2).await;
    let first = person.device();
    for n in 1..=991_u64 {
        let key = device_key(&mut f);
        let mut id = [7_u8; 16];
        id[..8].copy_from_slice(&n.to_be_bytes());
        let certificate = DeviceCertificate {
            device: DeviceId::from_bytes(id),
            admitted_by: Admitter::Device(first),
            ..person.new_device(&f, 1, &key)
        };
        let change = {
            let certificate = Signed::sign(certificate, &person.key).unwrap();
            DeviceSetChange::Admitted {
                proof: rtk_identity::DeviceProof::direct(&certificate, &key).unwrap(),
                certificate,
                signer: person.key.verifying_key(),
            }
        };
        person.changes(&f, change);
    }
    let before = person.read_by(&a).await.active;
    assert_eq!(before.len(), 992);
    let key = device_key(&mut f);
    let cert = DeviceCertificate {
        admitted_by: Admitter::Device(first),
        ..person.new_device(&f, 81, &key)
    };
    let cert = Signed::sign(cert, &person.key).unwrap();
    let proof = DeviceAdmissionProof {
        certificate_digest: tagged_digest("ratatoskr.authority.device-certificate", &cert).unwrap(),
    };
    let mut too_many = a.principal(person.principal).await.unwrap();
    too_many.devices.push(cert.clone());
    let other = open(&f).await;
    let adoption = other.adopt_principal(f.command(too_many)).await;
    let result = a.add_device(cert, Signed::sign(proof, &key).unwrap()).await;
    assert_eq!(result.unwrap_err().outcome(), Outcome::NotAdmitted);
    assert_eq!(adoption.unwrap_err().outcome(), Outcome::NotAdmitted);
    assert_eq!(listed(&a, person.principal).await, before);
}

#[tokio::test]
async fn a_removed_devices_late_rotation_reserves_its_key_without_spending_the_code() {
    let mut f = Fixture::new();
    let a = open(&f).await;
    let (mut person, code) = Person::new(&mut f, &a, 2).await;
    let first = person.device();
    let signer = person.key.clone();
    let phone = device_key(&mut f);
    person.links(&f, (first, &signer), 80, &phone);
    let next = device_key(&mut f);
    let rotation = rtk_identity::DeviceKeyRotation::sign(
        person.principal,
        device(80),
        &phone,
        &next,
        f.clock.now(),
    )
    .unwrap();
    let removal = rtk_identity::DeviceSetRemoval {
        ground: None,
        principal: person.principal,
        device: device(80),
        removed_at: f.clock.now(),
    };
    person.changes(
        &f,
        DeviceSetChange::Removed {
            removal: Signed::sign(removal, &signer).unwrap(),
            signer: signer.verifying_key(),
        },
    );
    person.changes(
        &f,
        DeviceSetChange::KeyRotated {
            principal: person.principal,
            rotation,
        },
    );
    assert_eq!(person.read_by(&a).await.active, [first].into());
    let replacement = RecoveryCode::generate(&mut f.rng);
    let reused = person.recovers(&f, (&code, &replacement), 81, &next);
    assert_eq!(
        a.recover_device(reused).await.unwrap_err().outcome(),
        Outcome::DeviceDuplicate
    );
    let fresh = device_key(&mut f);
    let good = person.recovers(&f, (&code, &replacement), 81, &fresh);
    a.recover_device(good).await.unwrap();
    assert_eq!(
        a.active_device(device(81)).await.unwrap(),
        fresh.verifying_key()
    );
}

/// §4.5–§4.6. The first device signed its registration before switching keys.
/// The authority learns of the switch before it receives the private registration.
#[tokio::test]
async fn registration_and_recovery_serialize_after_the_first_device_changed_keys() {
    let mut f = Fixture::new();
    let primary = Arc::new(SqlitePrimaryStore::in_memory().unwrap());
    let journal = Arc::new(SqliteJournalStore::in_memory().unwrap());
    let a = f.open(primary.clone(), journal.clone()).await;
    let (enrollment, key) = f.enroll(&a, 3, PrincipalKind::Agent).await;
    let mut person = Person {
        principal: enrollment.credential.statement.principal_id,
        certificate: enrollment.certificate,
        key,
        journal: Vec::new(),
    };
    let [code, next] = [(); 2].map(|()| RecoveryCode::generate(&mut f.rng));
    let registration = first_binding(&person, &code, &f);
    let changed = device_key(&mut f);
    f.clock.advance(DurationMs::from_secs(1));
    let rotation = rtk_identity::DeviceKeyRotation::sign(
        person.principal,
        person.device(),
        &person.key,
        &changed,
        f.clock.now(),
    )
    .unwrap();
    person.changes(
        &f,
        DeviceSetChange::KeyRotated {
            principal: person.principal,
            rotation,
        },
    );
    person.changes(
        &f,
        DeviceSetChange::RecoveryBound {
            binding: registration.clone(),
        },
    );
    person.read_by(&a).await;
    assert_eq!(
        a.active_device(person.device()).await.unwrap(),
        changed.verifying_key()
    );
    let fresh = device_key(&mut f);
    let admission = person.recovers(&f, (&code, &next), 83, &fresh);
    assert_eq!(
        a.recover_journaled(admission.clone())
            .await
            .unwrap_err()
            .outcome(),
        Outcome::NotAdmitted
    );
    let (registered, attempted) = tokio::join!(
        a.bind_recovery_signer(registration.clone()),
        a.recover_journaled(admission.clone())
    );
    registered.unwrap();
    if let Err(error) = attempted {
        assert_eq!(error.outcome(), Outcome::NotAdmitted);
        assert!(
            a.principal(person.principal)
                .await
                .unwrap()
                .recoveries
                .is_empty()
        );
    }
    // A retry completes the operation in either order and spends the code once.
    a.recover_journaled(admission.clone()).await.unwrap();
    person.announces(&f, &admission, &code);
    person.read_by(&a).await;
    drop(a);
    let reopened = f.open(primary, journal).await;
    let record = person.read_by(&reopened).await.record;
    assert_eq!(record.recovery_binding, Some(registration));
    assert_eq!(record.recoveries.len(), 1);
    assert_eq!(record.recovery_key, Some(next.verifying_key()));
    assert_eq!(
        reopened.active_device(person.device()).await.unwrap(),
        changed.verifying_key()
    );
}

/// §4.6. Repeated replay preserves both choices. The ticket
/// registered the original signer, even though the
/// first device never sent a separate registration request.
#[tokio::test]
async fn the_first_journaled_code_does_not_supersede_a_private_one() {
    let mut f = Fixture::new();
    let a = open(&f).await;
    let (mut person, registered) = Person::new(&mut f, &a, 2).await;
    let code = RecoveryCode::generate(&mut f.rng);
    let binding = first_binding(&person, &code, &f);
    person.changes(
        &f,
        DeviceSetChange::RecoveryBound {
            binding: binding.clone(),
        },
    );
    for _ in 0..2 {
        let record = person.read_by(&a).await.record;
        assert_eq!(record.recovery_key, Some(registered.verifying_key()));
        assert!(record.recovery_binding.is_none());
        let history = a.device_history(person.principal).await.unwrap();
        assert_eq!(history.journal_binding.as_ref(), Some(&binding));
    }
}

/// §20.1. The log must stop endorsing a decision immediately on replay,
/// even while the old device declaration and controller keys still stand.
#[tokio::test]
async fn a_device_that_starts_serving_agents_stops_deciding_in_the_log() {
    let mut f = Fixture::new();
    let a = open(&f).await;
    let (mut person, _) = Person::new(&mut f, &a, 2).await;
    let device = person.device();
    let principal = person.principal;
    let controller = &f.controllers[&principal][0];
    let holding = Signed::sign(
        rtk_identity::ControllerHolding {
            principal,
            device,
            key: controller.verifying_key(),
        },
        controller,
    )
    .unwrap();
    for serves_agents in [false, true, false] {
        let standing = rtk_identity::DeviceStanding {
            principal,
            device,
            host: rtk_identity::HostMark::new(principal, Some(b"phone"), None),
            serves_agents,
            controllers: vec![holding.clone()],
            classes: None,
            at: f.clock.now(),
        };
        let signed = Signed::sign(standing, &person.key).unwrap();
        person.write(
            &f,
            IdentityEvent::Record(IdentityRecord::DeviceStanding(signed)),
        );
        let current = person.read_by(&a).await;
        assert_eq!(
            current
                .entry
                .attributes
                .contains(&rtk_kt::KtAttribute::DecidingDevice(device)),
            person.journal.len() == 1
        );
    }
}

/// §20.1, §25 B3: this authority's entry says of a device that a touch separates a decision on it only
/// while its custodian states that no agent reaches the person there.
#[tokio::test]
async fn the_log_says_where_a_touch_counts_while_the_custodian_does() {
    let mut f = Fixture::new();
    let a = open(&f).await;
    let (mut person, _) = Person::new(&mut f, &a, 2).await;
    let (principal, device) = (person.principal, person.device());
    let custodian = SigningKey::generate(&mut f.rng, KeyClass::Device);
    let custodian_key = rtk_crypto::X25519Public::from_bytes([8; 32]);
    for (class, apart, counts) in [
        (rtk_types::CustodianClass::Sc2, false, false),
        (rtk_types::CustodianClass::Sc2, true, true),
        // It takes its word back, and one that agents could be never gave a word that counts.
        (rtk_types::CustodianClass::Sc2, false, false),
        (rtk_types::CustodianClass::Sc3, true, false),
    ] {
        let certificate = rtk_proto::CustodianKeyCertificate {
            device,
            custodian_key,
            custodian_class: class,
            issued_at: f.clock.now(),
        };
        let apart = apart.then(|| {
            let word = rtk_identity::AgentsApart {
                custodian: custodian_key,
            };
            Signed::sign(word, &custodian).unwrap()
        });
        let stated = rtk_identity::DeviceCustodian {
            principal,
            certificate: Signed::sign(certificate, &person.key).unwrap(),
            statement_key: custodian.verifying_key(),
            earlier: Vec::new(),
            conformance: [9; 32],
            apart,
        };
        let signed = Signed::sign(stated, &person.key).unwrap();
        person.write(&f, IdentityEvent::Record(IdentityRecord::Custodian(signed)));
        let current = person.read_by(&a).await;
        assert_eq!(
            current
                .entry
                .attributes
                .contains(&rtk_kt::KtAttribute::TouchDevice(device)),
            counts,
            "{class:?}"
        );
        f.clock.advance(DurationMs::from_mins(1));
    }
}
