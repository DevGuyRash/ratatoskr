//! What a broker keeps of its org's trust (§18.6), and what its key transparency log names of the
//! people in it (§4.6), against somebody who is connected and means harm. Both stores.

mod common;

use common::*;
use rtk_broker::wire::{
    AuthorityAck, IdentityLog, IdentityLogRead, IdentityReceipt, IdentitySubmit, KtCurrent,
    KtPublication, KtPublish, KtPublished, KtRead, OrgRootRead, OrgRootSubmit, OrgRoots,
    RelayedSend, kt_entry_digest,
};
use rtk_crypto::{KeyClass, OsRng, SigningKey};
use rtk_identity::{
    DEVICE_SET_RECOVERY_KEY_ROTATION, IdentityAuthorityKeyCertificate, IdentityEvent,
    IdentityRecord, OrgRootRotation, OrgRootStatement, OrgSigners, RecoveryAnnouncement,
    RecoveryCode, RecoveryKeyRotation, RootCompromiseStatement, SignedOrgRootRotation, SpentCode,
};
use rtk_proto::{Admitter, DeviceCertificate, PrincipalKind, Signed};
use rtk_types::{
    ClientClass, DeviceId, DurationMs, KeyCustody, Outcome, PrincipalId, SpaceId, Timestamp,
};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

on_both! {
    altered_copies_of_a_rotation_displace_nothing => altered_copies;
    a_broker_pinned_ahead_hands_on_the_rotations_before => pinned_ahead;
    an_invented_past_of_a_root_stays_small => invented_past;
    a_clock_set_back_brings_no_retired_root_back => clock_set_back;
    a_broker_that_cannot_rebuild_its_trust_does_not_start => broken_succession;
    a_recovered_device_is_listed_only_once_it_is_announced => announced_first;
    an_authority_publishes_a_recovered_device_only_once_it_is_announced => published_after;
    a_device_heard_of_through_somebody_else_is_listed => relayed_first;
    a_busy_authority_ends_no_session => busy_authority;
}

/// The org's signers, two of whom must agree.
fn signers() -> (Vec<SigningKey>, OrgSigners) {
    let keys: Vec<_> = (0..3)
        .map(|_| SigningKey::generate(&mut OsRng, KeyClass::IdentityAuthority))
        .collect();
    let set = OrgSigners::new(keys.iter().map(SigningKey::verifying_key).collect(), 2).unwrap();
    (keys, set)
}

/// The rotation from `old` to a new root at `generation`, complete, and that root.
fn rotation(
    env: &Env,
    old: &SigningKey,
    generation: u64,
    signers: &(Vec<SigningKey>, OrgSigners),
) -> (SignedOrgRootRotation, SigningKey) {
    let root = SigningKey::generate(&mut OsRng, KeyClass::OrgRoot);
    (rotation_to(env, old, &root, generation, signers), root)
}

fn rotation_to(
    env: &Env,
    old: &SigningKey,
    root: &SigningKey,
    generation: u64,
    (keys, set): &(Vec<SigningKey>, OrgSigners),
) -> SignedOrgRootRotation {
    let held = &env.org.anchor.authorities[0];
    let authority = IdentityAuthorityKeyCertificate::sign(
        env.org.id,
        held.key,
        held.issued_at,
        held.expiry,
        root,
    )
    .unwrap();
    let mut rotation = SignedOrgRootRotation::sign(
        OrgRootRotation {
            org: env.org.id,
            old_root: old.verifying_key(),
            new_root: root.verifying_key(),
            generation,
            issued_at: now(),
            agreed_by: set.clone(),
            signers: set.clone(),
            authorities: vec![authority],
        },
        old,
        root,
    )
    .unwrap();
    for key in &keys[..2] {
        rotation.add_signer(key).unwrap();
    }
    rotation
}

fn said(rotation: &SignedOrgRootRotation) -> OrgRootStatement {
    OrgRootStatement::Rotation {
        rotation: rotation.clone(),
    }
}

async fn submit(client: &mut Client, statement: OrgRootStatement) -> Result<AuthorityAck, Outcome> {
    open_or_refusal(&client.call(&OrgRootSubmit { statement }).await)
}

async fn kept(client: &mut Client, env: &Env) -> Vec<OrgRootStatement> {
    let read = OrgRootRead { org: env.org.id };
    let held: OrgRoots = open_or_refusal(&client.call(&read).await).unwrap();
    held.statements
}

/// Anybody connected can send a public statement on, whole or altered, as often as they like.
async fn altered_copies(mut env: Env) {
    let signers = signers();
    env.org.anchor.signers = Some(signers.1.clone());
    let broker = env.start(Start::default()).await;
    let alice = env.org.identity();
    let mut client = Client::connect(broker.addr, &env.ca, &alice).await;
    let (genuine, root) = rotation(&env, &env.org.root, 1, &signers);
    // Somebody is faster than the operator, with more signatures than anybody has to read. That
    // takes no place, so the operator's is held as it is.
    let named = &genuine.signer_signatures;
    let outsider = SigningKey::generate(&mut OsRng, KeyClass::IdentityAuthority);
    let mut signed = genuine.clone();
    signed.add_signer(&outsider).unwrap();
    let stranger = signed.signer_signatures[2];
    for padding in [
        vec![named[0]; 65],
        vec![named[0]],
        vec![stranger],
        // One of the signers, with a signature of somebody else's.
        vec![(signers.0[2].verifying_key(), named[0].1)],
    ] {
        let mut padded = genuine.clone();
        padded.signer_signatures.extend(padding);
        submit(&mut client, said(&padded)).await.unwrap_err();
        assert!(kept(&mut client, &env).await.is_empty());
    }
    submit(&mut client, said(&genuine)).await.unwrap();
    assert_eq!(kept(&mut client, &env).await, [said(&genuine)]);

    let copies: Vec<_> = (1..=33)
        .map(|n| {
            let mut copy = genuine.clone();
            let again = copy.signer_signatures[n % 2];
            copy.signer_signatures.extend(vec![again; n]);
            said(&copy)
        })
        .chain([{
            let mut stripped = genuine.clone();
            stripped.signer_signatures.clear();
            said(&stripped)
        }])
        .collect();
    for copy in &copies {
        let _ = submit(&mut client, copy.clone()).await;
    }
    assert_eq!(kept(&mut client, &env).await, [said(&genuine)]);

    // The new root is stolen, and its declaration outlasts the same flood.
    let found = now().as_millis();
    let declare = |since: u64, key: &SigningKey| {
        OrgRootStatement::Compromise(
            Signed::sign(
                RootCompromiseStatement {
                    org: env.org.id,
                    root: root.verifying_key(),
                    compromised_since: Timestamp::from_millis(since),
                },
                key,
            )
            .unwrap(),
        )
    };
    submit(&mut client, declare(found, &root)).await.unwrap();
    // They find out that it was stolen a day before. The earlier date counts, if the root says it.
    let declared = declare(found - 86_400_000, &root);
    submit(&mut client, declare(found - 86_400_001, &env.org.root))
        .await
        .unwrap_err();
    submit(&mut client, declared.clone()).await.unwrap();
    submit(&mut client, declare(found - 1, &root))
        .await
        .unwrap_err();
    for copy in copies {
        let _ = submit(&mut client, copy).await;
    }
    let held = [said(&genuine), declared];
    assert_eq!(kept(&mut client, &env).await, held);
    let stranger = |env: &Env| env.org.device_of_class(principal(), ClientClass::Native);
    let refused = |addr| {
        let id = stranger(&env);
        let ca = &env.ca;
        async move {
            Client::establish(addr, ca, &id, Binding::Exporter)
                .await
                .err()
        }
    };
    assert_eq!(refused(broker.addr).await, Some(Outcome::PolicyInputStale));
    drop(client);
    broker.stop().await;
    // It is what the journal holds, too.
    let broker = env.start(Start::default()).await;
    assert_eq!(refused(broker.addr).await, Some(Outcome::PolicyInputStale));
    broker.stop().await;
}

fn principal() -> PrincipalId {
    PrincipalId::from_bytes(random16())
}

/// The operator pinned the newest root before this broker saw how the org came to it. Members who
/// pin an earlier one still find the way, one rotation after another.
async fn pinned_ahead(mut env: Env) {
    let signers = signers();
    let (first, second_root) = rotation(&env, &env.org.root, 1, &signers);
    let (second, third_root) = rotation(&env, &second_root, 2, &signers);
    env.org.anchor.root = third_root.verifying_key();
    env.org.anchor.generation = 2;
    env.org.anchor.signers = Some(signers.1.clone());
    env.org.anchor.authorities = second.rotation.authorities.clone();
    env.org.anchor.namespace = None;
    let broker = env.start(Start::default()).await;
    let alice = env.org.identity();
    let mut client = Client::connect(broker.addr, &env.ca, &alice).await;

    // A root of somebody's own that claims to lead here.
    let own = SigningKey::generate(&mut OsRng, KeyClass::OrgRoot);
    let (mut forged, _) = rotation(&env, &own, 2, &signers);
    forged.rotation.new_root = third_root.verifying_key();
    submit(&mut client, said(&forged)).await.unwrap_err();
    // The first leads nowhere this broker knows, until it has the second.
    submit(&mut client, said(&first)).await.unwrap_err();
    submit(&mut client, said(&second)).await.unwrap();
    // Whoever kept the second root's key invents how the org came to it. That neither keeps the
    // genuine rotation out nor goes on for ever.
    let invented = |env: &Env| {
        let own = SigningKey::generate(&mut OsRng, KeyClass::OrgRoot);
        rotation_to(env, &own, &second_root, 1, &signers)
    };
    submit(&mut client, said(&invented(&env))).await.unwrap();
    submit(&mut client, said(&first)).await.unwrap();
    for _ in 0..8 {
        let _ = submit(&mut client, said(&invented(&env))).await;
    }
    let held = kept(&mut client, &env).await;
    assert!(held.contains(&said(&first)));
    assert_eq!(held.last(), Some(&said(&second)));
    assert_eq!(held.len(), 5);
    drop(client);
    broker.stop().await;
}

/// Each invented rotation starts at a root of its inventor's own, which can have a past again. All
/// of it together stays within what a member reads: four rotations for each generation.
async fn invented_past(mut env: Env) {
    let signers = signers();
    let (second, third_root) = rotation(&env, &env.org.root, 2, &signers);
    let (third, fourth_root) = rotation(&env, &third_root, 3, &signers);
    env.org.anchor.root = fourth_root.verifying_key();
    env.org.anchor.generation = 3;
    env.org.anchor.signers = Some(signers.1.clone());
    env.org.anchor.authorities = third.rotation.authorities.clone();
    env.org.anchor.namespace = None;
    let broker = env.start(Start::default()).await;
    let alice = env.org.identity();
    let mut client = Client::connect(broker.addr, &env.ca, &alice).await;
    submit(&mut client, said(&third)).await.unwrap();

    // Four ways into the third root, and four into each root that these start from.
    let mut roots = Vec::new();
    for _ in 0..4 {
        let own = SigningKey::generate(&mut OsRng, KeyClass::OrgRoot);
        let invented = rotation_to(&env, &own, &third_root, 2, &signers);
        submit(&mut client, said(&invented)).await.unwrap();
        roots.push(own);
    }
    let mut taken = 0;
    for root in roots.iter().flat_map(|root| [root; 4]) {
        let own = SigningKey::generate(&mut OsRng, KeyClass::OrgRoot);
        let invented = rotation_to(&env, &own, root, 1, &signers);
        taken += usize::from(submit(&mut client, said(&invented)).await.is_ok());
    }
    assert_eq!(taken, 4);
    assert_eq!(kept(&mut client, &env).await.len(), 1 + 4 + 4);
    // The genuine one came too late, as the follow-ups say.
    submit(&mut client, said(&second)).await.unwrap_err();
    drop(client);
    broker.stop().await;
}

/// `root` declares itself stolen since the beginning: only the root in force is heard.
fn declared_by(env: &Env, root: &SigningKey) -> OrgRootStatement {
    OrgRootStatement::Compromise(
        Signed::sign(
            RootCompromiseStatement {
                org: env.org.id,
                root: root.verifying_key(),
                compromised_since: Timestamp::UNIX_EPOCH,
            },
            root,
        )
        .unwrap(),
    )
}

/// The host's clock ran ahead and is corrected to before the rotation was signed. Whoever kept the
/// retired root then still has no say.
async fn clock_set_back(mut env: Env) {
    let signers = signers();
    env.org.anchor.signers = Some(signers.1.clone());
    let at = |time: Timestamp| Start {
        clock: Some(Arc::new(rtk_env::ManualClock::new(time))),
        ..Start::default()
    };
    let ahead = now().saturating_add(DurationMs::from_hours(1));
    let broker = env.start(at(ahead)).await;
    let alice = env.org.identity();
    let mut client = Client::connect(broker.addr, &env.ca, &alice).await;
    let (genuine, root) = rotation(&env, &env.org.root, 1, &signers);
    submit(&mut client, said(&genuine)).await.unwrap();
    drop(client);
    broker.stop().await;

    let earlier = genuine.rotation.issued_at.as_millis() - 3_600_000;
    let broker = env.start(at(Timestamp::from_millis(earlier))).await;
    let mut client = Client::connect(broker.addr, &env.ca, &alice).await;
    // It says so itself, for a member to compare with the root they know.
    let read = OrgRootRead { org: env.org.id };
    let held: OrgRoots = open_or_refusal(&client.call(&read).await).unwrap();
    assert_eq!((held.root, held.generation), (root.verifying_key(), 1));
    assert!(!held.compromised);
    submit(&mut client, declared_by(&env, &env.org.root))
        .await
        .unwrap_err();
    submit(&mut client, declared_by(&env, &root)).await.unwrap();
    drop(client);
    broker.stop().await;
}

/// A broker whose operator put an older pin back, and that never saw how the org left that root,
/// says so and does not start. Pinning another root on purpose is no such case.
async fn broken_succession(mut env: Env) {
    let signers = signers();
    env.org.anchor.signers = Some(signers.1.clone());
    let older = env.org.anchor.clone();
    let (first, second_root) = rotation(&env, &env.org.root, 1, &signers);
    let (second, third_root) = rotation(&env, &second_root, 2, &signers);
    let pinned = |root: &SigningKey, generation, by: &SignedOrgRootRotation| {
        let mut anchor = older.clone();
        anchor.root = root.verifying_key();
        anchor.generation = generation;
        anchor.authorities = by.rotation.authorities.clone();
        anchor.namespace = None;
        anchor
    };
    let start = |anchor: &rtk_broker::wire::TrustAnchor| Start {
        trust: Some(vec![anchor.clone()]),
        ..Start::default()
    };
    let present = pinned(&second_root, 1, &first);
    let broker = env.start(start(&present)).await;
    let alice = env.org.identity();
    let mut client = Client::connect(broker.addr, &env.ca, &alice).await;
    submit(&mut client, said(&second)).await.unwrap();
    drop(client);
    broker.stop().await;

    let Err(refused) = env.try_start(start(&older)).await else {
        panic!("a broker started on a root its org gave up")
    };
    let refused = refused.to_string();
    assert!(refused.contains(&env.org.id.to_string()), "{refused}");
    assert!(refused.contains("older"), "{refused}");

    // The pin it had leads on to the root in force.
    let broker = env.start(start(&present)).await;
    let mut client = Client::connect(broker.addr, &env.ca, &alice).await;
    submit(&mut client, declared_by(&env, &third_root))
        .await
        .unwrap();
    drop(client);
    broker.stop().await;

    // The third root is stolen, and the operator pins one made without it.
    let (by, fresh) = rotation(&env, &third_root, 3, &signers);
    let broker = env.start(start(&pinned(&fresh, 3, &by))).await;
    Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    broker.stop().await;
}

/// A device a code of `principal` admits, and its announcement.
fn recovered(env: &Env, principal: PrincipalId) -> (Identity, IdentityRecord) {
    let [code, next] = [(); 2].map(|()| RecoveryCode::generate(&mut OsRng));
    recovered_with(env, principal, &code, &next)
}

/// The device that `code` admits to `principal`, and its announcement, which brings `next`.
fn recovered_with(
    env: &Env,
    principal: PrincipalId,
    code: &RecoveryCode,
    next: &RecoveryCode,
) -> (Identity, IdentityRecord) {
    let key = SigningKey::generate(&mut OsRng, KeyClass::Device);
    let certificate = DeviceCertificate {
        device: DeviceId::from_bytes(random16()),
        principal,
        device_key: key.verifying_key(),
        client_class: ClientClass::Native,
        key_custody: KeyCustody::PrincipalHeld,
        admitted_by: Admitter::RecoverySigner(principal),
        issued_at: now(),
    };
    let certificate = Signed {
        signature: code.sign(&certificate).unwrap(),
        statement: certificate,
    };
    let record = announcement(&certificate, &key, code, next);
    let identity = Identity {
        principal,
        device: certificate.statement.device,
        key,
        certificate,
        credential: env.org.credential(principal, PrincipalKind::Human),
    };
    (identity, record)
}

fn announcement(
    certificate: &Signed<DeviceCertificate>,
    key: &SigningKey,
    code: &RecoveryCode,
    next: &RecoveryCode,
) -> IdentityRecord {
    let rotation = RecoveryKeyRotation {
        principal: certificate.statement.principal,
        new_key: next.verifying_key(),
        rotated_at: certificate.statement.issued_at,
    };
    IdentityRecord::Recovery {
        announcement: Signed::sign(RecoveryAnnouncement::recovered(&certificate.statement), key)
            .unwrap(),
        authority: None,
        certificate: Some(certificate.clone()),
        controllers: None,
        code: Some(SpentCode {
            signer: code.verifying_key(),
            device_signature: key
                .sign(DEVICE_SET_RECOVERY_KEY_ROTATION, &rotation)
                .unwrap(),
            rotation: Signed {
                signature: code.sign(&rotation).unwrap(),
                statement: rotation,
            },
        }),
    }
}

/// An org's authority beside the broker that lists whatever the test gives it.
#[derive(Default)]
struct Beside {
    lists: Mutex<Option<(rtk_kt::KtEntry, Vec<IdentityRecord>)>>,
    authority: Mutex<Option<IdentityAuthorityKeyCertificate>>,
    busy: AtomicBool,
}
impl rtk_broker::DeviceCodeService for Beside {
    fn active(
        &self,
        _: PrincipalId,
        _: DeviceId,
    ) -> rtk_broker::Pending<'_, rtk_broker::BrokerResult<bool>> {
        Box::pin(async {
            if self.busy.load(Ordering::SeqCst) {
                Err(rtk_broker::BrokerError::Overloaded {
                    retry_after: DurationMs::from_secs(1),
                })
            } else {
                Ok(true)
            }
        })
    }
    fn listing(
        &self,
        _: PrincipalId,
        device: DeviceId,
    ) -> rtk_broker::Pending<'_, rtk_broker::BrokerResult<Option<rtk_broker::Listing>>> {
        let authority = self.authority.lock().unwrap().clone();
        let lists = self.lists.lock().unwrap().clone();
        Box::pin(async move {
            Ok(authority
                .zip(lists)
                .map(|(authority, (entry, recoveries))| rtk_broker::Listing {
                    authority,
                    device,
                    entry,
                    recoveries,
                }))
        })
    }
    fn exchange(
        &self,
        _: std::net::IpAddr,
        _: bytes::Bytes,
    ) -> rtk_broker::Pending<'_, rtk_broker::BrokerResult<rtk_broker::DeviceCodeReply>> {
        Box::pin(async { Err(rtk_broker::BrokerError::refused(Outcome::TargetUnavailable)) })
    }
    fn follow(
        &self,
        _: PrincipalId,
        _: rtk_broker::JournalPage,
    ) -> rtk_broker::Pending<'_, rtk_broker::BrokerResult<Option<rtk_broker::Followed>>> {
        Box::pin(async { Ok(None) })
    }
    fn revoked(
        &self,
        from: u64,
    ) -> rtk_broker::Pending<'_, rtk_broker::BrokerResult<(u64, Vec<PrincipalId>)>> {
        Box::pin(async move { Ok((from, vec![])) })
    }
}

/// A broker beside `Beside`: its address, and what stops it.
async fn with_authority(
    env: &Env,
) -> (
    std::net::SocketAddr,
    std::pin::Pin<Box<dyn Future<Output = ()>>>,
    Arc<Beside>,
) {
    let state = env.path("beside");
    let path = write_config(env, &state, "");
    let config = rtk_broker::BrokerConfig::load(&path).unwrap();
    let beside = Arc::new(Beside::default());
    *beside.authority.lock().unwrap() = Some(env.org.anchor.authorities[0].clone());
    let broker = rtk_broker::launch_with_enrollment(&config, false, Some(beside.clone()))
        .await
        .unwrap();
    let address = broker.local_addr;
    (address, Box::pin(async { broker.shutdown().await }), beside)
}

/// The announcements in the journal of `client`'s principal, by device.
async fn announced(client: &mut Client) -> Vec<DeviceId> {
    let read = IdentityLogRead {
        principal: client.id.principal,
        after: 0,
        authority: None,
        space: None,
        org: None,
    };
    let log: IdentityLog = open_or_refusal(&client.call(&read).await).unwrap();
    log.entries
        .iter()
        .filter_map(|entry| match IdentityEvent::from_authority(&entry.event) {
            Ok(Some(IdentityEvent::Record(IdentityRecord::Recovery {
                certificate: Some(certificate),
                ..
            }))) => Some(certificate.statement.device),
            _ => None,
        })
        .collect()
}

/// §4.6: whatever its authority answers, the broker names no recovered device whose announcement
/// is missing: not the one that connects, and not another one that comes along in the same entry.
async fn announced_first(env: Env) {
    let (address, stop, beside) = with_authority(&env).await;
    let connect = |id: Identity| {
        let (addr, ca) = (address, &env.ca);
        async move { Client::establish(addr, ca, &id, Binding::Exporter).await }
    };
    // Each time for somebody else, since what is journaled stays.
    let two = || {
        let principal = principal();
        let codes = [(); 3].map(|()| RecoveryCode::generate(&mut OsRng));
        let (silent, first) = recovered_with(&env, principal, &codes[0], &codes[1]);
        let (open, second) = recovered_with(&env, principal, &codes[1], &codes[2]);
        let entry = kt_entry_of(
            principal,
            &open.credential,
            &[&silent.certificate, &open.certificate],
        );
        (silent, first, open, second, entry)
    };
    for given in 0..3 {
        let (_, first, open, second, entry) = two();
        let given = match given {
            0 => vec![],
            1 => vec![first],
            _ => vec![second],
        };
        *beside.lists.lock().unwrap() = Some((entry, given));
        assert_eq!(connect(open).await.err(), Some(Outcome::PolicyDenied));
    }
    let (silent, first, open, second, entry) = two();
    *beside.lists.lock().unwrap() = Some((entry, vec![first, second]));
    let mut client = connect(open.clone()).await.unwrap();
    let mut heard = announced(&mut client).await;
    heard.sort();
    heard.dedup();
    let mut both = vec![silent.device, open.device];
    both.sort();
    assert_eq!(heard, both);
    drop(client);
    stop.await;
}

/// §4.6: the same for a daemon that is its org's authority and publishes for its members.
async fn published_after(env: Env) {
    let broker = env.start(Start::default()).await;
    let authority = env.org.identity();
    let mut client = Client::connect(broker.addr, &env.ca, &authority).await;
    let person = principal();
    let (device, record) = recovered(&env, person);
    let first = env.org.device_of(person);
    let publish = |entry: &rtk_kt::KtEntry, previous, journal| KtPublish {
        publication: env.org.sign_kt(KtPublication {
            org: env.org.id,
            entry: entry.clone(),
            previous,
            journal,
            issued_at: now(),
        }),
    };
    let before = kt_entry_of(person, &device.credential, &[&first.certificate]);
    let _: KtPublished = open_or_refusal(&client.call(&publish(&before, None, 0)).await).unwrap();
    let previous = Some(kt_entry_digest(&before).unwrap());
    let after = kt_entry_of(
        person,
        &device.credential,
        &[&first.certificate, &device.certificate],
    );
    assert_eq!(
        refused(&client.call(&publish(&after, previous, 0)).await),
        Outcome::PolicyDenied
    );
    let submit = |record: &IdentityRecord| IdentitySubmit {
        event: IdentityEvent::Record(record.clone())
            .to_authority()
            .unwrap(),
        authority: Some(env.org.authority_access(person, now())),
    };
    // One dated ahead would never open the objection window. It is refused before it takes its
    // place in the journal, so the same one is taken once its time has come.
    let mut ahead = device.certificate.clone();
    ahead.statement.issued_at = now().saturating_add(DurationMs::from_mins(5));
    let code = RecoveryCode::generate(&mut OsRng);
    ahead.signature = code.sign(&ahead.statement).unwrap();
    let ahead = announcement(&ahead, &device.key, &code, &code);
    assert_eq!(
        refused(&client.call(&submit(&ahead)).await),
        Outcome::PolicyDenied
    );
    let receipt: IdentityReceipt = open_or_refusal(&client.call(&submit(&record)).await).unwrap();
    let position = receipt.receipt.statement.position;
    let _: KtPublished =
        open_or_refusal(&client.call(&publish(&after, previous, position)).await).unwrap();
    drop(client);
    broker.stop().await;
}

/// A member that was offline gives its message to somebody else (§5.1), and this broker never saw the
/// device before. Its authority is asked then as well, and lists it.
async fn relayed_first(env: Env) {
    let (address, stop, beside) = with_authority(&env).await;
    let mut client = Client::connect(address, &env.ca, &env.org.identity()).await;
    let person = principal();
    let (device, record) = recovered(&env, person);
    let space = SpaceId::from_bytes(random16());
    let written = message(&device, space, 1, &Spec::text(), b"written on the train");
    let relayed = RelayedSend {
        message: Signed::sign(written, &device.key).unwrap(),
        certificate: device.certificate.clone(),
        credential: device.credential.clone(),
    };
    // The authority knows nothing of it.
    let outcome = refused(&client.call(&relayed).await);
    assert_eq!(outcome, Outcome::NotAdmitted);
    let entry = kt_entry_of(person, &device.credential, &[&device.certificate]);
    *beside.lists.lock().unwrap() = Some((entry.clone(), vec![record]));
    // It counts as its sender's now. The space it names is nobody's.
    let outcome = refused(&client.call(&relayed).await);
    assert_ne!(outcome, Outcome::NotAdmitted);
    let read = KtRead { principal: person };
    let listed: KtCurrent = open_or_refusal(&client.call(&read).await).unwrap();
    assert_eq!(listed.entry, Some(entry));
    drop(client);
    stop.await;
}

/// The authority answers one question at a time, and anybody can make the broker ask. That it is
/// busy says nothing about who is connected.
async fn busy_authority(env: Env) {
    let (address, stop, beside) = with_authority(&env).await;
    let alice = env.org.identity();
    let mut client = Client::connect(address, &env.ca, &alice).await;
    beside.busy.store(true, Ordering::SeqCst);
    tokio::time::sleep(std::time::Duration::from_millis(2_500)).await;
    beside.busy.store(false, Ordering::SeqCst);
    assert!(kept(&mut client, &env).await.is_empty());
    drop(client);
    stop.await;
}
