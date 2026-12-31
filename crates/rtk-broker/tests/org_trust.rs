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
use rtk_proto::{Admitter, AuthorityEvent, DeviceCertificate, PrincipalKind, Signed};
use rtk_types::{
    ClientClass, DeviceId, DurationMs, KeyCustody, Outcome, PrincipalId, SpaceId, Timestamp,
};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

on_both! {
    an_approved_listing_survives_rotation_of_its_root => approved_before;
    a_presented_renewal_survives_a_broker_restart => durable_renewal;
    altered_copies_of_a_rotation_displace_nothing => altered_copies;
    a_broker_pinned_ahead_hands_on_the_rotations_before => pinned_ahead;
    a_backup_from_before_a_rotation_follows_it_from_the_journal => restored_before_rotation;
    an_invented_past_of_a_root_stays_small => invented_past;
    a_clock_set_back_brings_no_retired_root_back => clock_set_back;
    a_broker_that_cannot_rebuild_its_trust_does_not_start => broken_succession;
    a_recovered_device_is_listed_only_once_it_is_announced => announced_first;
    an_authority_publishes_a_recovered_device_only_once_it_is_announced => published_after;
    a_device_heard_of_through_somebody_else_is_listed => relayed_first;
    a_busy_authority_ends_no_session => busy_authority;
    the_feeds_state_the_head_of_the_log_people_pinned => log_of_the_authority;
    a_partners_member_needs_no_word_of_the_authority => partners_member;
    who_lost_their_standing_goes_though_a_journal_is_away => standing_apart;
    the_authority_is_handed_every_change_of_a_journal => handed_over;
    a_failed_expulsion_does_not_block_later_pages_after_restart => later_pages;
    whoever_the_authority_revoked_is_put_out_once => put_out;
}

async fn approved_before(mut env: Env) {
    let signers = signers();
    env.org.anchor.signers = Some(signers.1.clone());
    let approved = env.org.identity();
    let (addr, stop, beside) = with_authority(&env).await;
    let mut operator = Client::connect(addr, &env.ca, &env.org.identity()).await;
    let (step, _) = rotation(&env, &env.org.root, 1, &signers);
    submit(&mut operator, said(&step)).await.unwrap();
    let entry = kt_entry_of(
        approved.principal,
        &approved.credential,
        &[&approved.certificate],
    );
    *beside.lists.lock().unwrap() = Some((entry, Vec::new()));
    Client::connect(addr, &env.ca, &approved)
        .await
        .close()
        .await;
    operator.close().await;
    stop.await;
}

async fn durable_renewal(mut env: Env) {
    let renewed = env.org.anchor.authorities[0].clone();
    env.org.anchor.authorities[0] = IdentityAuthorityKeyCertificate::sign(
        env.org.id,
        renewed.key,
        Timestamp::UNIX_EPOCH,
        Timestamp::from_millis(1),
        &env.org.root,
    )
    .unwrap();
    let broker = env.start(Start::default()).await;
    let member = env.org.identity();
    assert!(
        Client::establish(broker.addr, &env.ca, &member, Binding::Exporter)
            .await
            .is_err()
    );
    Client::establish_offer(
        broker.addr,
        &env.ca,
        &member,
        Binding::Exporter,
        None,
        offer(),
        Some(rtk_codec::to_vec(&renewed).unwrap()),
    )
    .await
    .unwrap()
    .close()
    .await;
    broker.stop().await;
    let broker = env.start(Start::default()).await;
    Client::connect(broker.addr, &env.ca, &member)
        .await
        .close()
        .await;
    broker.stop().await;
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

/// §19: a backup from before the organization changed its root still pins the old one. The journal
/// holds the signed rotation, so the restored broker stands on the new root before it serves.
async fn restored_before_rotation(env: Env) {
    let signers = signers();
    let (first, _) = rotation(&env, &env.org.root, 1, &signers);
    let broker = env.start(Start::default()).await;
    let alice = env.org.identity();
    Client::connect(broker.addr, &env.ca, &alice)
        .await
        .close()
        .await;
    broker.stop().await;
    let backup = snapshot_primary(&env, "before_rotation").await;
    let broker = env.start(Start::default()).await;
    let mut client = Client::connect(broker.addr, &env.ca, &alice).await;
    submit(&mut client, said(&first)).await.unwrap();
    drop(client);
    broker.stop().await;

    let broker = env
        .start_with(&backup, env.seed, Start::default(), None)
        .await;
    assert_eq!(broker.mode, rtk_broker::ServingMode::Serving);
    let mut client = Client::connect(broker.addr, &env.ca, &alice).await;
    let read = OrgRootRead { org: env.org.id };
    let held: OrgRoots = open_or_refusal(&client.call(&read).await).unwrap();
    assert_eq!(held.root, first.rotation.new_root);
    assert_eq!(held.statements, vec![said(&first)]);
    drop(client);
    broker.stop().await;
}

/// A retired root and an unrelated quorum cannot displace a genuine transition.
async fn invented_past(mut env: Env) {
    let stranger = signers();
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

    // The retired key holder cannot appoint a quorum, even when naming
    // the genuine successor quorum and signing with both root keys.
    for _ in 0..8 {
        let own = SigningKey::generate(&mut OsRng, KeyClass::OrgRoot);
        let mut words = rotation_to(&env, &own, &third_root, 2, &stranger).rotation;
        words.signers = signers.1.clone().after(&stranger.1).unwrap();
        let mut invented = SignedOrgRootRotation::sign(words, &own, &third_root).unwrap();
        for key in &stranger.0[..2] {
            invented.add_signer(key).unwrap();
        }
        submit(&mut client, said(&invented)).await.unwrap_err();
    }
    submit(&mut client, said(&second)).await.unwrap();
    assert_eq!(kept(&mut client, &env).await, [said(&second), said(&third)]);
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
    recovered_with(env, principal, &code, &next, now())
}

/// The device that `code` admits to `principal`, and its announcement, which brings `next`.
fn recovered_with(
    env: &Env,
    principal: PrincipalId,
    code: &RecoveryCode,
    next: &RecoveryCode,
    issued_at: Timestamp,
) -> (Identity, IdentityRecord) {
    let key = SigningKey::generate(&mut OsRng, KeyClass::Device);
    let certificate = DeviceCertificate {
        device: DeviceId::from_bytes(random16()),
        principal,
        device_key: key.verifying_key(),
        client_class: ClientClass::Native,
        key_custody: KeyCustody::PrincipalHeld,
        admitted_by: Admitter::RecoverySigner(principal),
        issued_at,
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
        role: None,
        controllers: None,
        backup_key: None,
        principal: certificate.statement.principal,
        new_key: next.verifying_key(),
        rotated_at: certificate.statement.issued_at,
        old_key: None,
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
    /// Nobody has standing any more, and what takes a journal gets no answer.
    gone: AtomicBool,
    stuck: AtomicBool,
    failing: Mutex<Option<(PrincipalId, usize)>>,
    /// How far it read the journals of the principals it enrolled, and what they held.
    journals: Mutex<BTreeMap<PrincipalId, (u64, Vec<AuthorityEvent>)>>,
    /// Whom it revoked, with what it says of them.
    revoked: Mutex<Option<(rtk_kt::KtEntry, rtk_broker::Expelled)>>,
    /// The checkpoint of its log, while it states one.
    checkpoint: Mutex<Option<rtk_kt::CheckpointNote>>,
    /// Whom it did not enroll.
    strangers: Mutex<BTreeSet<PrincipalId>>,
}
impl rtk_broker::DeviceCodeService for Beside {
    fn active(
        &self,
        principal: PrincipalId,
        _: DeviceId,
    ) -> rtk_broker::Pending<'_, rtk_broker::BrokerResult<Option<bool>>> {
        let stranger = self.strangers.lock().unwrap().contains(&principal);
        Box::pin(async move {
            if self.busy.load(Ordering::SeqCst) {
                Err(rtk_broker::BrokerError::Overloaded {
                    retry_after: DurationMs::from_secs(1),
                })
            } else {
                Ok((!stranger).then(|| !self.gone.load(Ordering::SeqCst)))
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
        principal: PrincipalId,
        page: rtk_broker::JournalPage,
    ) -> rtk_broker::Pending<'_, rtk_broker::BrokerResult<Option<rtk_broker::Followed>>> {
        if let Some((failed, attempts)) = self.failing.lock().unwrap().as_mut()
            && *failed == principal
        {
            *attempts += 1;
            return Box::pin(async {
                Err(rtk_broker::BrokerError::refused(Outcome::TargetUnavailable))
            });
        }
        let revoked = self.revoked.lock().unwrap().clone();
        let authority = self.authority.lock().unwrap().clone();
        let news = revoked
            .filter(|(entry, _)| entry.principal == principal)
            .map(|(entry, expelled)| rtk_broker::Followed {
                through: page.head,
                news: Some(rtk_broker::News {
                    authority: authority.unwrap(),
                    entry,
                    recoveries: vec![],
                    declarations: vec![],
                    expelled: vec![expelled],
                }),
                status: None,
            });
        let followed = news.or_else(|| {
            let mut journals = self.journals.lock().unwrap();
            let (read, events) = journals.get_mut(&principal)?;
            if page.after == *read {
                *read = page.through;
                events.extend(page.entries.into_iter().map(|(_, _, event)| event));
            }
            Some(rtk_broker::Followed {
                through: *read,
                news: None,
                status: None,
            })
        });
        Box::pin(async move { Ok(followed) })
    }
    fn transparency(
        &self,
        query: rtk_broker::TransparencyQuery,
    ) -> rtk_broker::Pending<'_, rtk_broker::BrokerResult<Option<Vec<u8>>>> {
        let note = self.checkpoint.lock().unwrap().clone();
        Box::pin(async move {
            match (query, note) {
                (rtk_broker::TransparencyQuery::Checkpoint, Some(note)) => {
                    Ok(Some(note.as_bytes().to_vec()))
                }
                _ => Err(rtk_broker::BrokerError::refused(Outcome::TargetUnavailable)),
            }
        })
    }
    fn revoked(
        &self,
        from: u64,
    ) -> rtk_broker::Pending<'_, rtk_broker::BrokerResult<(u64, Vec<PrincipalId>)>> {
        if self.stuck.load(Ordering::SeqCst) {
            return Box::pin(std::future::pending());
        }
        let mut start = 0;
        if let Some((failed, _)) = *self.failing.lock().unwrap() {
            if from == 0 {
                return Box::pin(async move { Ok((128, vec![failed])) });
            }
            start = 128;
        }
        let revoked = self.revoked.lock().unwrap();
        let answer = match &*revoked {
            Some((entry, _)) if from == start => (start + 1, vec![entry.principal]),
            _ => (from, vec![]),
        };
        Box::pin(async move { Ok(answer) })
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
    let beside = Arc::new(Beside::default());
    *beside.authority.lock().unwrap() = Some(env.org.anchor.authorities[0].clone());
    let (address, stop) = started_beside(env, &beside).await;
    (address, stop, beside)
}

/// The same broker, also after an earlier run of it stopped.
async fn started_beside(
    env: &Env,
    beside: &Arc<Beside>,
) -> (
    std::net::SocketAddr,
    std::pin::Pin<Box<dyn Future<Output = ()>>>,
) {
    let state = env.path("beside");
    let path = write_config(env, &state, "");
    let config = rtk_broker::BrokerConfig::load(&path).unwrap();
    let broker = rtk_broker::launch_with_enrollment(&config, false, Some(beside.clone()))
        .await
        .unwrap();
    let address = broker.local_addr;
    (address, Box::pin(async { broker.shutdown().await }))
}

/// §5.1: people beside an authority pinned its log. The broker has another one of its own, whose head
/// would look to them like a step back, so their feeds name that of the authority or none.
async fn log_of_the_authority(env: Env) {
    let state = env.path("beside");
    broker_directory(&state);
    private_file(&state.join("broker.seed"), &env.seed);
    let key = rtk_broker::BrokerKeys::from_seed(&env.seed, "rtk.broker.kt").unwrap();
    let (address, stop, beside) = with_authority(&env).await;
    let mut client = Client::connect(address, &env.ca, &env.org.identity()).await;
    let leaves = [b"one".to_vec(), b"two".to_vec()];
    let note = cosigned_log("rtk.authority.test/kt/1", &leaves, &log_key(3)).note;
    for stated in [Some(note), None] {
        *beside.checkpoint.lock().unwrap() = stated.clone();
        let read = feeds(&mut client, &key.verifying_key(), &[], &[])
            .await
            .unwrap();
        let feeds = read.feeds.expect("everything was read").statement;
        assert!(feeds.revocation_head.is_some() && feeds.burn_head.is_some());
        let head = feeds.kt_head.map(|head| (head.tree_size, head.root_hash));
        let pinned = stated.map(|note| (note.head().size, note.head().root));
        assert_eq!(head, pinned);
        assert_eq!(feeds.kt_at.is_some(), pinned.is_some());
    }
    drop(client);
    stop.await;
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
        // Successive spends must advance the code's own clock, even when
        // generating both certificates takes less than one millisecond.
        let second_at = now();
        let first_at = second_at.checked_sub(DurationMs::from_millis(1)).unwrap();
        let (silent, first) = recovered_with(&env, principal, &codes[0], &codes[1], first_at);
        let (open, second) = recovered_with(&env, principal, &codes[1], &codes[2], second_at);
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

/// §18.1: the authority of the org beside the broker enrolled nobody of a partner's, and that says
/// nothing against them. Of its own org it has to know whoever connects.
async fn partners_member(env: Env) {
    let ca = peers::PeerCa::new();
    let partner = Org::new(false);
    let site = peers::Site::main(&env, &ca, "a.peers.test", env.org.id, "a.example");
    let there = peers::Site::other(&env, &ca, "b.peers.test", partner.id, "b.example").await;
    let anchors = [&env.org.anchor, &partner.anchor];
    let path = site.config(&env, &ca, &[there.as_peer(&ca)], &anchors, "");
    let config = rtk_broker::BrokerConfig::load(&path).unwrap();
    let beside = Arc::new(Beside::default());
    *beside.authority.lock().unwrap() = Some(env.org.anchor.authorities[0].clone());
    let (alice, bob, unknown) = (env.org.identity(), partner.identity(), env.org.identity());
    *beside.strangers.lock().unwrap() = [bob.principal, unknown.principal].into();
    let here = rtk_broker::launch_with_enrollment(&config, false, Some(beside.clone()))
        .await
        .unwrap();
    let options = Start {
        trust: Some(anchors.map(Clone::clone).into()),
        ..Start::default()
    };
    let away = there.start(&env, vec![site.as_peer(&ca)], options).await;
    peers::wait_peered(&away, site.id()).await;

    let mut alice = Client::connect(here.local_addr, &env.ca, &alice).await;
    let mut bob = Client::connect(away.addr, &env.ca, &bob).await;
    let (space, _) = space_with(&mut alice, &mut [&mut bob]).await;
    send_text(&mut bob, space, 1, b"at once").await;
    // The broker looks at everybody who is connected each second.
    tokio::time::sleep(std::time::Duration::from_millis(2_500)).await;
    send_text(&mut bob, space, 1, b"later").await;

    // space_with adds the device without a journal permission. The admission
    // has no home to consult. A directory miss must not let us take its claim.
    let request = request_and_claim(&mut bob, space, rtk_types::EffectClass::E3).await;
    let takeover = Spec::claim(
        request,
        rtk_proto::StateChange::Claim,
        rtk_types::Generation(2),
    );
    let reply = alice
        .call(&message(&alice.id, space, 1, &takeover, b"take over"))
        .await;
    assert_eq!(refused(&reply), Outcome::Fenced);

    let refused = Client::establish(here.local_addr, &env.ca, &unknown, Binding::Exporter).await;
    assert_eq!(refused.err(), Some(Outcome::PolicyDenied));
    // Alice was accepted here as a local agent. Her directory now reports no record.
    beside.strangers.lock().unwrap().insert(alice.id.principal);
    let ended = alice.ended(std::time::Duration::from_secs(7)).await;
    assert_eq!(ended, Some(Some(Outcome::PolicyDenied)));
    drop(alice);
    bob.close().await;
    away.stop().await;
    here.shutdown().await;
}

/// Putting out whom the authority revoked takes the journals, which may be somebody else's and away.
/// Whose standing ended meanwhile is disconnected all the same.
async fn standing_apart(env: Env) {
    let (address, stop, beside) = with_authority(&env).await;
    let alice = env.org.identity();
    beside.stuck.store(true, Ordering::SeqCst);
    let mut client = Client::connect(address, &env.ca, &alice).await;
    // The broker asks every five seconds whom it has to put out.
    let open = client.ended(std::time::Duration::from_secs(7)).await;
    assert_eq!(open, None);
    beside.gone.store(true, Ordering::SeqCst);
    let ended = client.ended(std::time::Duration::from_secs(10)).await;
    assert_eq!(ended, Some(Some(Outcome::PolicyDenied)));
    drop(client);
    stop.await;
}

/// What a device states of itself: enough for an entry in its principal's journal.
fn stated(device: &Identity, host: &[u8]) -> AuthorityEvent {
    let standing = rtk_identity::DeviceStanding {
        principal: device.principal,
        device: device.device,
        host: rtk_identity::HostMark::new(device.principal, Some(host), None),
        serves_agents: false,
        controllers: Vec::new(),
        classes: None,
        at: now(),
    };
    let standing = Signed::sign(standing, &device.key).unwrap();
    IdentityEvent::Record(IdentityRecord::DeviceStanding(standing))
        .to_authority()
        .unwrap()
}

/// §4.1, §12.9: what a device journals has reached its org's authority when the broker answers, from
/// the beginning of the journal and once, also where the authority forgot it.
async fn handed_over(env: Env) {
    let (address, stop, beside) = with_authority(&env).await;
    let alice = env.org.identity();
    let mut client = Client::connect(address, &env.ca, &alice).await;
    let events = [stated(&alice, b"one"), stated(&alice, b"two")];
    let submit = |event: &AuthorityEvent| IdentitySubmit {
        event: event.clone(),
        authority: None,
    };
    let read = |beside: &Beside| -> Vec<AuthorityEvent> {
        let journals = beside.journals.lock().unwrap();
        journals[&alice.principal].1.clone()
    };
    // Nothing is handed over of somebody it did not enroll, and their own change stands.
    let _: IdentityReceipt = open_or_refusal(&client.call(&submit(&events[0])).await).unwrap();
    beside
        .journals
        .lock()
        .unwrap()
        .insert(alice.principal, Default::default());
    let _: IdentityReceipt = open_or_refusal(&client.call(&submit(&events[1])).await).unwrap();
    assert_eq!(read(&beside), events);
    let _: IdentityReceipt = open_or_refusal(&client.call(&submit(&events[1])).await).unwrap();
    assert_eq!(read(&beside), events);
    // It started again, and remembers nothing.
    beside
        .journals
        .lock()
        .unwrap()
        .insert(alice.principal, Default::default());
    let _: IdentityReceipt = open_or_refusal(&client.call(&submit(&events[0])).await).unwrap();
    assert_eq!(read(&beside), events);
    drop(client);
    stop.await;
}

/// §4.7: the sessions of somebody the org's authority revoked end, and the word on which the members
/// of its spaces remove it stands in its journal once, however often the broker starts.
async fn put_out(env: Env) {
    let (address, stop, beside) = with_authority(&env).await;
    let (alice, bob) = (env.org.identity(), env.org.identity());
    let mut revoked = Client::connect(address, &env.ca, &alice).await;
    let mut other = Client::connect(address, &env.ca, &bob).await;
    let expulsion = env.org.sign_as_authority(rtk_identity::Expulsion {
        device: None,
        principal: alice.principal,
        org: env.org.id,
        at: now(),
    });
    let record = IdentityRecord::Expulsion {
        expulsion,
        authority: env.org.anchor.authorities[0].clone(),
    };
    let expected = IdentityEvent::Record(record.clone())
        .to_authority()
        .unwrap();
    let entry = kt_entry_of(alice.principal, &alice.credential, &[]);
    *beside.revoked.lock().unwrap() = Some((entry.clone(), (alice.credential.clone(), record)));
    let ended = revoked.ended(std::time::Duration::from_secs(60)).await;
    assert_eq!(ended, Some(Some(Outcome::PolicyDenied)));

    let words = async |client: &mut Client| {
        let read = IdentityLogRead {
            principal: alice.principal,
            after: 0,
            authority: Some(env.org.authority_access(alice.principal, now())),
            space: None,
            org: None,
        };
        let log: IdentityLog = open_or_refusal(&client.call(&read).await).unwrap();
        log.entries
            .iter()
            .filter(|held| held.event == expected)
            .count()
    };
    // The sessions end first, and the word follows.
    let mut waited = 0;
    while words(&mut other).await == 0 {
        assert!(waited < 60, "the word on the revoked member is journaled");
        waited += 1;
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
    let read = KtRead {
        principal: alice.principal,
    };
    let listed: KtCurrent = open_or_refusal(&other.call(&read).await).unwrap();
    assert_eq!(listed.entry, Some(entry));
    drop(other);
    stop.await;

    let (address, stop) = started_beside(&env, &beside).await;
    let refused = Client::establish(address, &env.ca, &alice, Binding::Exporter).await;
    // The log lists no device of it any more, and is asked first.
    assert_eq!(refused.err(), Some(Outcome::NotAdmitted));
    let mut other = Client::connect(address, &env.ca, &bob).await;
    // Longer than a round in which the broker asks from the beginning.
    tokio::time::sleep(std::time::Duration::from_secs(7)).await;
    assert_eq!(words(&mut other).await, 1);
    drop(other);
    stop.await;
}

/// §4.7: only the feed names these offline members. A new second page on each
/// start makes a previously committed expulsion insufficient proof of progress.
async fn later_pages(env: Env) {
    let beside = Arc::new(Beside::default());
    let authority = env.org.anchor.authorities[0].clone();
    *beside.authority.lock().unwrap() = Some(authority.clone());
    let failed = principal();
    let observer = env.org.identity();
    for _ in 0..2 {
        *beside.failing.lock().unwrap() = Some((failed, 0));
        let member = env.org.identity();
        let principal = member.principal;
        let record = IdentityRecord::Expulsion {
            expulsion: env.org.sign_as_authority(rtk_identity::Expulsion {
                device: None,
                principal,
                org: env.org.id,
                at: now(),
            }),
            authority: authority.clone(),
        };
        let expected = IdentityEvent::Record(record.clone())
            .to_authority()
            .unwrap();
        let entry = kt_entry_of(principal, &member.credential, &[]);
        *beside.revoked.lock().unwrap() = Some((entry, (member.credential, record)));
        let (address, stop) = started_beside(&env, &beside).await;
        let mut other = Client::connect(address, &env.ca, &observer).await;
        tokio::time::timeout(std::time::Duration::from_secs(45), async {
            loop {
                tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                if beside.failing.lock().unwrap().unwrap().1 < 2 {
                    continue;
                }
                let read = IdentityLogRead {
                    principal,
                    after: 0,
                    authority: Some(env.org.authority_access(principal, now())),
                    space: None,
                    org: None,
                };
                let log: IdentityLog = open_or_refusal(&other.call(&read).await).unwrap();
                if log.entries.iter().any(|held| held.event == expected) {
                    break;
                }
            }
        })
        .await
        .expect("first principal retried and second expulsion journaled");
        drop(other);
        stop.await;
    }
}
